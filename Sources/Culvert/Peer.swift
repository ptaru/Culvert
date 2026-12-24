import CryptoKit
import Foundation

/// The WireGuard protocol towards a single server, without any I/O: callers pass in packets, datagrams
/// and the time, and get back what to send. Not thread-safe.
///
/// Handshakes, session rotation and timers follow the WireGuard paper, https://www.wireguard.com/papers/wireguard.pdf.
/// Unlike there, handshakes are retried for as long as the tunnel is up.
final class Peer {
    struct Output {
        /// Encrypted messages for the server.
        var datagrams: [Data] = []
        /// Decrypted IP packets for the system.
        var packets: [Data] = []
        var events: [Event] = []
    }

    enum Event: Equatable {
        case handshakeStarted
        case handshakeCompleted
        case serverBusy
    }

    enum Constants {
        static let rekeyAfterMessages: UInt64 = 1 << 60
        static let rekeyAfterTime: Duration = .seconds(120)
        static let rejectAfterTime: Duration = .seconds(180)
        static let rekeyTimeout: Duration = .seconds(5)
        static let keepaliveTimeout: Duration = .seconds(10)
        static let cookieLifetime: Duration = .seconds(120)
        static let maxQueuedPackets = 256
    }

    private(set) var receivedBytes: UInt64 = 0
    private(set) var sentBytes: UInt64 = 0

    private let identity: Identity
    private let maxPacketSize: Int
    private let allowsIPv6: Bool
    private let persistentKeepalive: Duration?

    private var current: Session?
    /// Still decrypts packets that were on their way when the session was replaced.
    private var previous: Session?
    /// Answered by us. It becomes current when the peer proves that it has the keys by using them.
    private var next: Session?

    private var initiation: Initiation?
    private var retryAt: ContinuousClock.Instant?
    private var lastInitiationAt: ContinuousClock.Instant?
    private var cookie: (value: Data, receivedAt: ContinuousClock.Instant)?
    private var lastPeerTimestamp: Data?
    private var lastResponseAt: ContinuousClock.Instant?

    private var queuedPackets: [Data] = []
    private var lastTrafficAt: ContinuousClock.Instant?
    /// When data was sent that the server has not reacted to yet.
    private var unansweredSince: ContinuousClock.Instant?
    /// When data was received that nothing has been sent for yet.
    private var unacknowledgedSince: ContinuousClock.Instant?

    init(configuration: Tunnel.Configuration) throws {
        identity = try Identity(
            privateKey: configuration.privateKey,
            peerPublicKey: configuration.peerPublicKey,
            presharedKey: configuration.presharedKey
        )
        maxPacketSize = configuration.maxPacketSize
        allowsIPv6 = configuration.allowsIPv6
        // As in WireGuard's configuration files, zero turns it off as well.
        persistentKeepalive = configuration.persistentKeepalive.flatMap { $0 > .zero ? $0 : nil }
    }

    // MARK: Input

    /// Connects, or tells the server the new address after a network change.
    func connect(now: ContinuousClock.Instant) -> Output {
        var output = Output()
        if usableSession(now: now) != nil {
            seal([Data()], now: now, to: &output)
        } else {
            startHandshake(now: now, to: &output)
        }
        return output
    }

    /// Encrypts IP packets. They wait for the handshake if there is no session.
    func send(_ packets: [Data], now: ContinuousClock.Instant) -> Output {
        var output = Output()
        let packets = packets.filter(isAllowed)
        guard !packets.isEmpty else {
            return output
        }
        if usableSession(now: now) != nil {
            seal(packets, now: now, to: &output)
        } else {
            queuedPackets = (queuedPackets + packets).suffix(Constants.maxQueuedPackets)
            requestHandshake(now: now, to: &output)
        }
        return output
    }

    /// Handles messages from the server. Invalid ones are ignored, as anyone can send them.
    func receive(_ datagrams: [Data], now: ContinuousClock.Instant) -> Output {
        var output = Output()
        // Data messages that follow each other are decrypted together.
        var dataMessages: [Data] = []
        for datagram in datagrams where datagram.count >= 4 {
            let type: UInt32 = datagram.littleEndian(at: 0)
            if type == Message.data {
                dataMessages.append(datagram)
                continue
            }
            receiveData(dataMessages, now: now, to: &output)
            dataMessages = []
            switch type {
            case Message.response:
                try? receiveResponse(datagram, now: now, to: &output)
            case Message.initiation:
                try? receiveInitiation(datagram, now: now, to: &output)
            case Message.cookieReply:
                if let value = try? initiation?.cookie(from: datagram) {
                    cookie = (value, now)
                    output.events.append(.serverBusy)
                }
            default:
                break
            }
        }
        receiveData(dataMessages, now: now, to: &output)
        return output
    }

    /// When `tick` has something to do, unless anything is sent or received before.
    func nextDeadline(now: ContinuousClock.Instant) -> ContinuousClock.Instant? {
        var deadlines = [current, previous, next].compactMap { $0.map { $0.createdAt + Constants.rejectAfterTime } }
        if let retryAt {
            deadlines.append(retryAt)
        }
        if let unansweredSince {
            deadlines.append(unansweredSince + Constants.keepaliveTimeout + Constants.rekeyTimeout)
        }
        if let unacknowledgedSince {
            deadlines.append(unacknowledgedSince + Constants.keepaliveTimeout)
        }
        // Without a session there is nothing to keep alive while a handshake is running.
        if let persistentKeepalive, usableSession(now: now) != nil || retryAt == nil {
            deadlines.append(lastTrafficAt.map { $0 + persistentKeepalive } ?? now)
        }
        return deadlines.min()
    }

    /// Runs everything that is due. Call it at `nextDeadline`. Calling it more often does no harm.
    func tick(now: ContinuousClock.Instant) -> Output {
        var output = Output()
        for session in [current, previous, next] {
            if let session, now - session.createdAt >= Constants.rejectAfterTime {
                forget(session)
            }
        }
        if let retryAt, now >= retryAt {
            startHandshake(now: now, to: &output)
        }
        if let unansweredSince,
           now - unansweredSince >= Constants.keepaliveTimeout + Constants.rekeyTimeout {
            self.unansweredSince = nil
            requestHandshake(now: now, to: &output)
        }
        let needsAcknowledgement = unacknowledgedSince.map { now - $0 >= Constants.keepaliveTimeout } ?? false
        let isIdle = persistentKeepalive.map { interval in
            lastTrafficAt.map { now - $0 >= interval } ?? true
        } ?? false
        if needsAcknowledgement || isIdle {
            unacknowledgedSince = nil
            if usableSession(now: now) != nil {
                seal([Data()], now: now, to: &output)
            } else {
                requestHandshake(now: now, to: &output)
            }
        }
        return output
    }
}

private extension Peer {
    func isAllowed(_ packet: Data) -> Bool {
        packet.ipVersion == 4 || (allowsIPv6 && packet.ipVersion == 6)
    }

    // MARK: Sending

    func usableSession(now: ContinuousClock.Instant) -> Session? {
        guard let current,
              now - current.createdAt < Constants.rejectAfterTime,
              current.sendCounter < Session.maxCounter else {
            return nil
        }
        return current
    }

    func seal(_ packets: [Data], now: ContinuousClock.Instant, to output: inout Output) {
        guard let session = usableSession(now: now) else {
            return
        }
        for message in session.seal(packets, maxSize: maxPacketSize) {
            emit(message, now: now, to: &output)
        }
        unacknowledgedSince = nil
        if unansweredSince == nil, packets.contains(where: { !$0.isEmpty }) {
            unansweredSince = now
        }
        // Only the side that started the session renews it, or both would at the same time.
        if session.sendCounter >= Constants.rekeyAfterMessages
            || (session.isInitiator && now - session.createdAt >= Constants.rekeyAfterTime) {
            requestHandshake(now: now, to: &output)
        }
    }

    func emit(_ message: Data, now: ContinuousClock.Instant, to output: inout Output) {
        sentBytes += UInt64(message.count)
        lastTrafficAt = now
        output.datagrams.append(message)
    }

    func sendQueuedPackets(now: ContinuousClock.Instant, to output: inout Output) {
        let packets = queuedPackets
        queuedPackets = []
        seal(packets, now: now, to: &output)
    }

    /// Starts a handshake unless one is running, and not sooner than allowed.
    func requestHandshake(now: ContinuousClock.Instant, to output: inout Output) {
        guard retryAt == nil else {
            return
        }
        if let lastInitiationAt, now - lastInitiationAt < Constants.rekeyTimeout {
            retryAt = lastInitiationAt + Constants.rekeyTimeout
        } else {
            startHandshake(now: now, to: &output)
        }
    }

    func startHandshake(now: ContinuousClock.Instant, to output: inout Output) {
        if let cookie, now - cookie.receivedAt >= Constants.cookieLifetime {
            self.cookie = nil
        }
        lastInitiationAt = now
        // The jitter keeps both ends from starting over at the same time again and again.
        retryAt = now + Constants.rekeyTimeout + .milliseconds(Int.random(in: 0...333))
        guard let initiation = try? Initiation(identity: identity, cookie: cookie?.value) else {
            return
        }
        self.initiation = initiation
        output.events.append(.handshakeStarted)
        emit(initiation.message, now: now, to: &output)
    }

    // MARK: Receiving

    func didReceive(_ message: Data, now: ContinuousClock.Instant) {
        receivedBytes += UInt64(message.count)
        lastTrafficAt = now
        unansweredSince = nil
    }

    func receiveResponse(_ message: Data, now: ContinuousClock.Instant, to output: inout Output) throws {
        guard let session = try initiation?.session(from: message, now: now) else {
            return
        }
        didReceive(message, now: now)
        previous = current
        current = session
        next = nil
        initiation = nil
        retryAt = nil
        output.events.append(.handshakeCompleted)
        if queuedPackets.isEmpty {
            // The server may not use the session before it has received something in it.
            seal([Data()], now: now, to: &output)
        } else {
            sendQueuedPackets(now: now, to: &output)
        }
    }

    func receiveInitiation(_ message: Data, now: ContinuousClock.Instant, to output: inout Output) throws {
        // Answering is expensive, so limit how often anyone can cause it.
        if let lastResponseAt, now - lastResponseAt < .milliseconds(20) {
            return
        }
        lastResponseAt = now
        let response = try Response(to: message, identity: identity, cookie: cookie?.value, now: now)
        // An older timestamp means that someone repeats a recorded handshake.
        if let lastPeerTimestamp, !lastPeerTimestamp.lexicographicallyPrecedes(response.timestamp) {
            return
        }
        lastPeerTimestamp = response.timestamp
        didReceive(message, now: now)
        next = response.session
        emit(response.message, now: now, to: &output)
    }

    func receiveData(_ messages: [Data], now: ContinuousClock.Instant, to output: inout Output) {
        let sessions = [current, previous, next].compactMap { $0 }.filter {
            now - $0.createdAt < Constants.rejectAfterTime
        }
        let opened = messages.concurrentMap { message -> (session: Session, counter: UInt64, packet: Data)? in
            guard message.count >= Message.dataHeaderSize + Message.tagSize else {
                return nil
            }
            let index: UInt32 = message.littleEndian(at: 4)
            guard let session = sessions.first(where: { $0.localIndex == index }),
                  let (counter, packet) = try? session.open(message) else {
                return nil
            }
            return (session, counter, packet)
        }
        for case (let message, let (session, counter, packet)?) in zip(messages, opened) where session.accept(counter) {
            didReceive(message, now: now)
            receivePacket(packet, in: session, now: now, to: &output)
        }
    }

    func receivePacket(
        _ plaintext: Data,
        in session: Session,
        now: ContinuousClock.Instant,
        to output: inout Output
    ) {
        if session === next {
            previous = current
            current = session
            next = nil
            initiation = nil
            retryAt = nil
            output.events.append(.handshakeCompleted)
            sendQueuedPackets(now: now, to: &output)
        }
        // Renew in time even if there is nothing to send that would do it.
        let renewalAge = Constants.rejectAfterTime - Constants.keepaliveTimeout - Constants.rekeyTimeout
        if session === current, session.isInitiator, now - session.createdAt >= renewalAge {
            requestHandshake(now: now, to: &output)
        }
        guard !plaintext.isEmpty else {
            return
        }
        if unacknowledgedSince == nil {
            unacknowledgedSince = now
        }
        if isAllowed(plaintext), let packet = plaintext.unpaddedIPPacket {
            output.packets.append(packet)
        }
    }

    func forget(_ session: Session) {
        if session === current {
            current = nil
        } else if session === previous {
            previous = nil
        } else if session === next {
            next = nil
        }
    }
}

extension Data {
    /// 4 or 6, or `nil` if this is no IP packet.
    var ipVersion: Int? {
        switch first.map({ $0 >> 4 }) {
        case 4 where count >= 20:
            return 4
        case 6 where count >= 40:
            return 6
        default:
            return nil
        }
    }

    /// The packet without the padding that was added for encryption, or `nil` if its length is invalid.
    var unpaddedIPPacket: Data? {
        guard let ipVersion else {
            return nil
        }
        func length(at offset: Int) -> Int {
            Int(self[startIndex + offset]) << 8 | Int(self[startIndex + offset + 1])
        }
        // IPv4 states the length of the whole packet, IPv6 that of everything after the header.
        let headerSize = ipVersion == 4 ? 20 : 40
        let packetSize = ipVersion == 4 ? length(at: 2) : headerSize + length(at: 4)
        return (headerSize...count).contains(packetSize) ? prefix(packetSize) : nil
    }
}
