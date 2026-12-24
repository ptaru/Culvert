import CryptoKit
import Foundation
import Network

/// A WireGuard tunnel to a single server. It moves IP packets between its caller, usually a packet tunnel
/// provider, and a UDP socket, and follows network changes.
///
/// It does not configure the system: addresses, routes and DNS are up to the caller.
public final class Tunnel: @unchecked Sendable {
    // All state is confined to `queue`.

    public struct Configuration: Sendable {
        public var privateKey: Curve25519.KeyAgreement.PrivateKey
        public var peerPublicKey: Curve25519.KeyAgreement.PublicKey
        /// An additional secret of 32 bytes that both ends know, if the server uses one.
        public var presharedKey: SymmetricKey?
        /// The server's IP address. Resolve a hostname before starting the tunnel, as looking it up later
        /// blocks the tunnel and may itself need the tunnel.
        public var host: String
        public var port: UInt16
        /// The MTU of the tunnel's network interface.
        public var maxPacketSize = 1420
        /// How long the tunnel may be silent before it sends an empty message, which keeps it reachable
        /// through NATs and firewalls. `nil` sends nothing while idle.
        public var persistentKeepalive: Duration? = .seconds(25)
        /// Whether IPv6 packets may pass through the tunnel. Otherwise they are dropped in both directions,
        /// which keeps them from bypassing the VPN if the server only supports IPv4.
        public var allowsIPv6 = true

        public init(
            privateKey: Curve25519.KeyAgreement.PrivateKey,
            peerPublicKey: Curve25519.KeyAgreement.PublicKey,
            host: String,
            port: UInt16
        ) {
            self.privateKey = privateKey
            self.peerPublicKey = peerPublicKey
            self.host = host
            self.port = port
        }
    }

    public enum ConfigurationError: Error {
        /// A preshared key must have 32 bytes.
        case invalidPresharedKey
    }

    /// Encrypted bytes, including handshakes and keepalives.
    public struct Statistics: Sendable {
        public let receivedBytes: UInt64
        public let sentBytes: UInt64
    }

    private static let maxDatagramSize = 65_535
    /// Lets other work run during a long download, and bounds the size of a batch.
    private static let maxDatagramsPerRead = 256

    private enum Constants {
        static let minNewSocketDelay: Duration = .seconds(1)
        static let maxNewSocketDelay: Duration = .seconds(30)
        static let maxTimerLeeway: Duration = .seconds(2)
    }

    private let queue = DispatchQueue(label: "Culvert.Tunnel", qos: .userInitiated)
    private let peer: Peer
    private let host: String
    private let port: UInt16
    private let writePackets: @Sendable ([Data], [NSNumber]) -> Void
    private let log: @Sendable (String) -> Void

    private let buffer = UnsafeMutableRawBufferPointer.allocate(byteCount: maxDatagramSize, alignment: 16)
    private var descriptor: Int32?
    private var readSource: DispatchSourceRead?
    private var timer: DispatchSourceTimer?
    private var pathMonitor: NWPathMonitor?
    /// When to try a new socket, as the current one failed or there is none.
    private var newSocketAt: ContinuousClock.Instant?
    private var newSocketDelay = Constants.minNewSocketDelay
    /// When the timer fires next.
    private var timerDeadline: ContinuousClock.Instant?
    private var lastError: String?

    /// - Parameters:
    ///   - writePackets: Receives decrypted IP packets and the protocol family of each. Pass them on to
    ///     `NEPacketTunnelFlow.writePackets(_:withProtocols:)`.
    ///   - log: Receives messages about the connection. They contain the server's address, but no keys.
    public init(
        configuration: Configuration,
        writePackets: @escaping @Sendable ([Data], [NSNumber]) -> Void,
        log: @escaping @Sendable (String) -> Void = { _ in }
    ) throws {
        peer = try Peer(configuration: configuration)
        host = configuration.host
        port = configuration.port
        self.writePackets = writePackets
        self.log = log
    }

    deinit {
        readSource?.cancel()
        timer?.cancel()
        pathMonitor?.cancel()
        buffer.deallocate()
    }

    /// Connects, and stays connected until `stop` is called.
    public func start() {
        queue.async { [self] in
            guard timer == nil else {
                return
            }
            let timer = DispatchSource.makeTimerSource(queue: queue)
            timer.setEventHandler { [weak self] in
                self?.tick()
            }
            self.timer = timer
            timer.resume()

            // Reports the current path right away, which opens the first socket.
            let pathMonitor = NWPathMonitor()
            pathMonitor.pathUpdateHandler = { [weak self] path in
                self?.log("Network: \(path.status), \(path.availableInterfaces.map(\.name).joined(separator: ", "))")
                self?.reconnect()
            }
            self.pathMonitor = pathMonitor
            pathMonitor.start(queue: queue)
        }
    }

    /// Returns once nothing runs anymore.
    public func stop() async {
        await withCheckedContinuation { continuation in
            queue.async { [self] in
                timer?.cancel()
                timer = nil
                timerDeadline = nil
                pathMonitor?.cancel()
                pathMonitor = nil
                closeSocket()
                continuation.resume()
            }
        }
    }

    /// Continues with a new socket. Call it after the device woke up, as timers stand still during sleep.
    public func resume() {
        queue.async { [self] in
            if timer != nil {
                reconnect()
            }
        }
    }

    /// Encrypts and sends IP packets. Calls `completion` when more can be handled.
    public func send(_ packets: [Data], completion: @escaping @Sendable () -> Void) {
        queue.async { [self] in
            if timer != nil {
                process(peer.send(packets, now: .now))
            }
            completion()
        }
    }

    public func statistics() async -> Statistics {
        await withCheckedContinuation { continuation in
            queue.async { [self] in
                continuation.resume(
                    returning: Statistics(receivedBytes: peer.receivedBytes, sentBytes: peer.sentBytes)
                )
            }
        }
    }
}

private extension Tunnel {
    func reconnect() {
        newSocketDelay = Constants.minNewSocketDelay
        openSocket()
        process(peer.connect(now: .now))
    }

    func tick() {
        timerDeadline = nil
        if let newSocketAt, newSocketAt <= .now {
            openSocket()
            if descriptor != nil {
                // Tell the server the new address, or it keeps sending to the old one.
                process(peer.connect(now: .now))
            }
        }
        process(peer.tick(now: .now))
    }

    /// Sets the timer to the next time something is due, so that nothing runs while the tunnel is idle.
    func updateTimer() {
        let now = ContinuousClock.now
        guard let timer, let deadline = [peer.nextDeadline(now: now), newSocketAt].compactMap({ $0 }).min() else {
            return
        }
        // Traffic keeps moving the deadline back. Setting the timer again only once it fired is cheaper.
        // If it is long overdue, the device slept, which delays timers.
        if let timerDeadline, timerDeadline <= deadline, now - timerDeadline < Constants.maxTimerLeeway * 2 {
            return
        }
        timerDeadline = max(deadline, now)
        let delay = max(deadline - now, .zero)
        // The leeway lets the system wake up once for several timers.
        timer.schedule(
            deadline: .now() + delay.timeInterval,
            leeway: .milliseconds(Int(min(delay / 10, Constants.maxTimerLeeway).timeInterval * 1000))
        )
    }

    func scheduleNewSocket() {
        guard newSocketAt == nil else {
            return
        }
        newSocketAt = .now + newSocketDelay
        newSocketDelay = min(newSocketDelay * 2, Constants.maxNewSocketDelay)
        updateTimer()
    }

    func process(_ output: Peer.Output) {
        for event in output.events {
            switch event {
            case .handshakeStarted:
                log("Sending a handshake to \(host):\(port).")
            case .handshakeCompleted:
                log("Handshake completed.")
            case .serverBusy:
                log("The server is busy and asked to repeat the handshake.")
            }
        }
        output.datagrams.forEach(sendDatagram)
        if !output.packets.isEmpty {
            writePackets(
                output.packets,
                output.packets.map { NSNumber(value: $0.ipVersion == 6 ? AF_INET6 : AF_INET) }
            )
        }
        updateTimer()
    }

    func sendDatagram(_ datagram: Data) {
        guard let descriptor else {
            return
        }
        let result = datagram.withUnsafeBytes { Darwin.send(descriptor, $0.baseAddress, $0.count, 0) }
        if result < 0 {
            handleSocketError(errno)
        }
    }

    func readDatagrams() {
        guard let descriptor else {
            return
        }
        var datagrams: [Data] = []
        while datagrams.count < Self.maxDatagramsPerRead {
            let count = recv(descriptor, buffer.baseAddress, buffer.count, 0)
            guard count >= 0 else {
                handleSocketError(errno)
                break
            }
            datagrams.append(Data(bytes: buffer.baseAddress!, count: count))
        }
        if datagrams.count == Self.maxDatagramsPerRead, datagrams.allSatisfy(\.isEmpty) {
            // This is how a socket behaves that the system broke, and it would go on forever.
            closeSocket()
            scheduleNewSocket()
        } else if datagrams.contains(where: { !$0.isEmpty }) {
            lastError = nil
            newSocketDelay = Constants.minNewSocketDelay
            process(peer.receive(datagrams, now: .now))
        }
    }

    func handleSocketError(_ code: Int32) {
        switch code {
        case EAGAIN, EINTR, ENOBUFS, EMSGSIZE:
            // Nothing to read, or a packet was lost, which its protocol handles.
            return
        case ECONNREFUSED:
            // The server's port is closed, or something claims so. The handshake timer tries again.
            break
        default:
            scheduleNewSocket()
        }
        logError("Network error: \(String(cString: strerror(code))).")
    }

    /// Logs an error only once while it repeats.
    func logError(_ message: String) {
        if lastError != message {
            lastError = message
            log(message)
        }
    }

    func openSocket() {
        closeSocket()
        newSocketAt = nil

        // Not a DNS lookup: this maps the address on IPv6-only networks.
        var hints = addrinfo()
        hints.ai_socktype = SOCK_DGRAM
        var addresses: UnsafeMutablePointer<addrinfo>?
        let result = getaddrinfo(host, String(port), &hints, &addresses)
        guard result == 0, let address = addresses?.pointee else {
            logError("The server address cannot be used: \(String(cString: gai_strerror(result))).")
            scheduleNewSocket()
            return
        }
        defer {
            freeaddrinfo(addresses)
        }

        let descriptor = socket(address.ai_family, SOCK_DGRAM, 0)
        guard descriptor >= 0 else {
            handleSocketError(errno)
            scheduleNewSocket()
            return
        }
        // The system breaks sockets when the network changes. Without this, sending on one ends the process.
        var isEnabled: Int32 = 1
        setsockopt(
            descriptor, SOL_SOCKET, SO_NOSIGPIPE, &isEnabled, socklen_t(MemoryLayout.size(ofValue: isEnabled))
        )
        // Room for bursts. The system may allow less.
        var size: Int32 = 4 << 20
        setsockopt(descriptor, SOL_SOCKET, SO_RCVBUF, &size, socklen_t(MemoryLayout.size(ofValue: size)))
        setsockopt(descriptor, SOL_SOCKET, SO_SNDBUF, &size, socklen_t(MemoryLayout.size(ofValue: size)))
        guard fcntl(descriptor, F_SETFL, O_NONBLOCK) == 0,
              Darwin.connect(descriptor, address.ai_addr, address.ai_addrlen) == 0 else {
            handleSocketError(errno)
            scheduleNewSocket()
            close(descriptor)
            return
        }

        let readSource = DispatchSource.makeReadSource(fileDescriptor: descriptor, queue: queue)
        readSource.setEventHandler { [weak self] in
            self?.readDatagrams()
        }
        readSource.setCancelHandler {
            close(descriptor)
        }
        self.descriptor = descriptor
        self.readSource = readSource
        readSource.resume()
    }

    func closeSocket() {
        // The source closes the descriptor once it no longer uses it.
        readSource?.cancel()
        readSource = nil
        descriptor = nil
    }
}

private extension Duration {
    var timeInterval: TimeInterval {
        TimeInterval(components.seconds) + TimeInterval(components.attoseconds) / 1e18
    }
}
