import CryptoKit
import XCTest
@testable import Culvert

/// Two peers talk to each other directly, and the clock only moves when a test says so.
final class PeerTests: XCTestCase {
    private typealias Constants = Peer.Constants

    private var client: Peer!
    private var server: Peer!
    private var now = ContinuousClock.now
    private var received: (client: [Data], server: [Data]) = ([], [])
    private var events: [Peer.Event] = []

    override func setUpWithError() throws {
        try makePeers()
    }

    func testExchangesPacketsOfAnySize() {
        deliver(fromClient: client.connect(now: now))
        XCTAssertGreaterThan(client.receivedBytes, 0)

        let packets = [20, 21, 31, 32, 33, 1000, 1419, 1420].map { packet(size: $0) }
        deliver(fromClient: client.send(packets, now: now))
        deliver(fromServer: server.send(packets, now: now))

        XCTAssertEqual(received.server, packets)
        XCTAssertEqual(received.client, packets)
    }

    func testPacketsWaitForHandshake() {
        let packets = (0..<3).map { packet(size: 100 + $0) }
        let output = client.send(packets, now: now)
        XCTAssertEqual(output.datagrams.count, 1)
        XCTAssertEqual(output.datagrams[0].count, Message.initiationSize)

        deliver(fromClient: output)

        XCTAssertEqual(received.server, packets)
    }

    func testLostHandshakeIsRepeated() {
        _ = client.connect(now: now)
        now += .seconds(4)
        XCTAssertTrue(client.tick(now: now).datagrams.isEmpty)
        now += .seconds(2)

        deliver(fromClient: client.tick(now: now))

        XCTAssertEqual(events, [.handshakeStarted, .handshakeCompleted, .handshakeCompleted])
    }

    func testSessionIsRenewedWithoutLosingPackets() {
        deliver(fromClient: client.connect(now: now))
        events = []
        var sent: [Data] = []
        for second in 0..<600 {
            now += .seconds(1)
            sent.append(packet(size: 100 + second))
            deliver(fromClient: client.send([sent.last!], now: now))
            tick()
        }
        XCTAssertEqual(received.server, sent)
        // Every 2 minutes, by the side that started the first one.
        XCTAssertEqual(events.filter { $0 == .handshakeStarted }.count, 5)
    }

    func testIdleTunnelStaysConnected() {
        deliver(fromClient: client.connect(now: now))
        for _ in 0..<20 {
            let before = client.receivedBytes
            for _ in 0..<180 {
                now += .seconds(1)
                tick()
            }
            // The app treats 180 seconds of silence as a dead server.
            XCTAssertGreaterThan(client.receivedBytes, before)
        }
    }

    func testReconnectsAfterServerForgotSession() {
        deliver(fromClient: client.connect(now: now))
        let request = client.send([packet(size: 100)], now: now)
        XCTAssertEqual(request.datagrams.count, 1)

        now += .seconds(14)
        XCTAssertFalse(client.tick(now: now).events.contains(.handshakeStarted))
        now += .seconds(1)
        XCTAssertTrue(client.tick(now: now).events.contains(.handshakeStarted))
    }

    func testReconnectsAfterLongSleep() {
        deliver(fromClient: client.connect(now: now))
        now += .seconds(8 * 60 * 60)

        let output = client.connect(now: now)

        XCTAssertEqual(output.events, [.handshakeStarted])
        deliver(fromClient: output)
        deliver(fromClient: client.send([packet(size: 50)], now: now))
        XCTAssertEqual(received.server.count, 1)
    }

    func testServerCanStartHandshake() {
        deliver(fromServer: server.send([packet(size: 80)], now: now))
        XCTAssertEqual(received.client.count, 1)
        deliver(fromClient: client.send([packet(size: 90)], now: now))
        XCTAssertEqual(received.server.count, 1)
    }

    func testReplayedAndAlteredMessagesAreIgnored() {
        deliver(fromClient: client.connect(now: now))
        let datagram = client.send([packet(size: 100)], now: now).datagrams[0]
        var altered = datagram
        altered[20] ^= 1

        XCTAssertTrue(server.receive([altered], now: now).packets.isEmpty)
        XCTAssertEqual(server.receive([datagram], now: now).packets.count, 1)
        XCTAssertTrue(server.receive([datagram], now: now).packets.isEmpty)
    }

    func testReplayedHandshakeIsIgnored() {
        let initiation = client.connect(now: now).datagrams[0]
        XCTAssertEqual(server.receive([initiation], now: now).datagrams.count, 1)
        now += .seconds(1)
        XCTAssertTrue(server.receive([initiation], now: now).datagrams.isEmpty)
    }

    func testGarbageIsIgnored() {
        _ = client.connect(now: now)
        for type in UInt8(0)...5 {
            for size in [0, 1, 4, 16, 31, 32, 64, 92, 148, 1500] {
                var datagram = Data((0..<size).map { _ in UInt8.random(in: 0...255) })
                if size >= 4 {
                    datagram.replaceSubrange(0..<4, with: [type, 0, 0, 0])
                }
                let output = client.receive([datagram], now: now)
                XCTAssertTrue(output.packets.isEmpty && output.datagrams.isEmpty)
            }
        }
    }

    func testExchangesIPv6Packets() {
        deliver(fromClient: client.connect(now: now))
        let packets = [40, 41, 1000, 1419, 1420].map { ipv6Packet(size: $0) }
        deliver(fromClient: client.send(packets, now: now))
        deliver(fromServer: server.send(packets, now: now))
        XCTAssertEqual(received.server, packets)
        XCTAssertEqual(received.client, packets)
    }

    func testIPv6CanBeDropped() throws {
        try makePeers(client: { $0.allowsIPv6 = false })
        deliver(fromClient: client.connect(now: now))
        XCTAssertTrue(client.send([ipv6Packet(size: 100)], now: now).datagrams.isEmpty)
        deliver(fromServer: server.send([ipv6Packet(size: 100), packet(size: 100)], now: now))
        XCTAssertEqual(received.client, [packet(size: 100)])
    }

    func testPacketsWithInvalidLengthAreDropped() {
        deliver(fromClient: client.connect(now: now))
        var tooLong = ipv6Packet(size: 100)
        tooLong[4] = 0xFF
        var tooShort = packet(size: 100)
        tooShort[2] = 0
        tooShort[3] = 19
        deliver(fromClient: client.send([tooLong, tooShort, Data([0x60]), Data(count: 50)], now: now))
        XCTAssertTrue(received.server.isEmpty)
    }

    func testPresharedKey() throws {
        let key = SymmetricKey(size: .bits256)
        try makePeers(client: { $0.presharedKey = key }, server: { $0.presharedKey = key })
        deliver(fromClient: client.send([packet(size: 100)], now: now))
        XCTAssertEqual(received.server.count, 1)
    }

    func testDifferentPresharedKeysDoNotConnect() throws {
        for clientKey in [nil, SymmetricKey(size: .bits256)] {
            events = []
            try makePeers(
                client: { $0.presharedKey = clientKey }, server: { $0.presharedKey = SymmetricKey(size: .bits256) }
            )
            deliver(fromClient: client.send([packet(size: 100)], now: now))
            XCTAssertFalse(events.contains(.handshakeCompleted))
            XCTAssertTrue(received.server.isEmpty)
        }
    }

    func testPresharedKeyOfWrongSizeIsRefused() {
        XCTAssertThrowsError(try makePeers(client: { $0.presharedKey = SymmetricKey(size: .bits128) }))
    }

    func testKeepaliveCanBeTurnedOff() throws {
        for keepalive in [nil, Duration.zero] {
            try makePeers(client: { $0.persistentKeepalive = keepalive })
            deliver(fromClient: client.connect(now: now))
            for _ in 0..<600 {
                now += .seconds(1)
                XCTAssertTrue(client.tick(now: now).datagrams.isEmpty)
            }
            // It still connects again when there is something to send.
            received.server = []
            deliver(fromClient: client.send([packet(size: 100)], now: now))
            XCTAssertEqual(received.server.count, 1)
        }
    }

    /// Runs both ends only at the times they ask for.
    func testWakesOnlyWhenNeeded() throws {
        try makePeers(server: { $0.persistentKeepalive = nil })
        deliver(fromClient: client.connect(now: now))
        let end = now + .seconds(3600)
        var wakeUps = 0
        while let deadline = [client, server].compactMap({ $0.nextDeadline(now: now) }).min(), deadline < end {
            XCTAssertGreaterThan(deadline, now)
            now = max(now, deadline)
            tick()
            wakeUps += 1
        }
        // A keepalive every 25 seconds, and a few times per session to renew it and to forget the old one.
        XCTAssertLessThan(wakeUps, 3600 / 25 + 3600 / 120 * 5)
        deliver(fromClient: client.send([packet(size: 100)], now: now))
        XCTAssertEqual(received.server.count, 1)
    }

    func testUnreachableServerDoesNotCauseConstantWakeUps() throws {
        for keepalive in [nil, Duration.seconds(1), .seconds(25)] {
            try makePeers(client: { $0.persistentKeepalive = keepalive })
            let start = now
            _ = client.connect(now: now)
            _ = client.send([packet(size: 100)], now: now)
            var handshakes = 0
            while let deadline = client.nextDeadline(now: now), deadline < start + .seconds(600) {
                XCTAssertGreaterThan(deadline, now)
                now = deadline
                handshakes += client.tick(now: now).datagrams.count
            }
            XCTAssertTrue((100...120).contains(handshakes), "\(handshakes)")
        }
    }

    func testLargeBatchesKeepTheirOrder() {
        deliver(fromClient: client.connect(now: now))
        let packets = (0..<1000).map { packet(size: 100 + $0) }
        let output = client.send(packets, now: now)
        XCTAssertEqual(output.datagrams.count, packets.count)
        // Damaged and repeated messages in between must not affect the others.
        var datagrams = output.datagrams
        datagrams[500][30] ^= 1
        datagrams.insert(datagrams[10], at: 11)
        datagrams.append(datagrams[20])

        let received = server.receive(datagrams, now: now).packets

        XCTAssertEqual(received, packets.enumerated().filter { $0.offset != 500 }.map(\.element))
        XCTAssertTrue(server.receive(output.datagrams, now: now).packets == [packets[500]])
    }

    // MARK: Helpers

    private func makePeers(
        client configureClient: (inout Tunnel.Configuration) -> Void = { _ in },
        server configureServer: (inout Tunnel.Configuration) -> Void = { _ in }
    ) throws {
        let clientKey = Curve25519.KeyAgreement.PrivateKey()
        let serverKey = Curve25519.KeyAgreement.PrivateKey()
        var clientConfiguration = Tunnel.Configuration(
            privateKey: clientKey, peerPublicKey: serverKey.publicKey, host: "", port: 0
        )
        var serverConfiguration = Tunnel.Configuration(
            privateKey: serverKey, peerPublicKey: clientKey.publicKey, host: "", port: 0
        )
        configureClient(&clientConfiguration)
        configureServer(&serverConfiguration)
        client = try Peer(configuration: clientConfiguration)
        server = try Peer(configuration: serverConfiguration)
    }

    private func ipv6Packet(size: Int) -> Data {
        var packet = packet(size: size)
        packet[0] = 0x60
        packet[4] = UInt8((size - 40) >> 8)
        packet[5] = UInt8((size - 40) & 0xFF)
        return packet
    }

    private func packet(size: Int) -> Data {
        var packet = Data((0..<size).map { UInt8(truncatingIfNeeded: $0) })
        packet[0] = 0x45
        packet[2] = UInt8(size >> 8)
        packet[3] = UInt8(size & 0xFF)
        return packet
    }

    private func tick() {
        deliver(fromClient: client.tick(now: now))
        deliver(fromServer: server.tick(now: now))
    }

    private func deliver(fromClient output: Peer.Output) {
        events += output.events
        received.client += output.packets
        if !output.datagrams.isEmpty {
            deliver(fromServer: server.receive(output.datagrams, now: now))
        }
    }

    private func deliver(fromServer output: Peer.Output) {
        events += output.events
        received.server += output.packets
        if !output.datagrams.isEmpty {
            deliver(fromClient: client.receive(output.datagrams, now: now))
        }
    }
}

final class TunnelTests: XCTestCase {
    /// macOS breaks the sockets of the old network when switching to another one. Sending on such a
    /// socket raises SIGPIPE, which ends the process unless it is suppressed.
    func testSurvivesBrokenSocket() async throws {
        let server = try LocalServer()
        defer {
            server.close()
        }
        let tunnel = try Tunnel(
            configuration: .init(
                privateKey: .init(),
                peerPublicKey: Curve25519.KeyAgreement.PrivateKey().publicKey,
                host: "127.0.0.1",
                port: server.port
            ),
            writePackets: { _, _ in }
        )
        tunnel.start()
        let firstSender = try await server.nextSender()

        XCTAssertGreaterThan(server.breakClientSockets(), 0)

        // The tunnel finds out when it sends the next handshake, and continues with a new socket.
        var sender = try await server.nextSender()
        while sender == firstSender {
            sender = try await server.nextSender()
        }
        await tunnel.stop()
    }
}

private final class LocalServer {
    let port: UInt16
    private let descriptor: Int32

    init() throws {
        descriptor = socket(AF_INET, SOCK_DGRAM, 0)
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let descriptor = descriptor
        let result = withUnsafeMutablePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(descriptor, $0, length) == 0 && getsockname(descriptor, $0, &length) == 0
            }
        }
        port = UInt16(bigEndian: address.sin_port)
        guard result, fcntl(descriptor, F_SETFL, O_NONBLOCK) == 0 else {
            throw POSIXError(.EADDRNOTAVAIL)
        }
    }

    func close() {
        Darwin.close(descriptor)
    }

    /// Waits for a message and returns the port it came from.
    func nextSender() async throws -> UInt16 {
        for _ in 0..<1000 {
            var buffer = [UInt8](repeating: 0, count: 2048)
            var address = sockaddr_in()
            var length = socklen_t(MemoryLayout<sockaddr_in>.size)
            let count = withUnsafeMutablePointer(to: &address) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    recvfrom(descriptor, &buffer, buffer.count, 0, $0, &length)
                }
            }
            if count > 0 {
                return UInt16(bigEndian: address.sin_port)
            }
            try await Task.sleep(for: .milliseconds(10))
        }
        throw POSIXError(.ETIMEDOUT)
    }

    /// Breaks every socket of this process that is connected to the server, and returns their number.
    func breakClientSockets() -> Int {
        (0..<1024).filter { (candidate: Int32) in
            var address = sockaddr_in()
            var length = socklen_t(MemoryLayout<sockaddr_in>.size)
            let result = withUnsafeMutablePointer(to: &address) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getpeername(candidate, $0, &length) }
            }
            return result == 0 && address.sin_family == sa_family_t(AF_INET)
                && UInt16(bigEndian: address.sin_port) == port && shutdown(candidate, SHUT_RDWR) == 0
        }.count
    }
}

final class PrimitivesTests: XCTestCase {
    func testBLAKE2s() {
        XCTAssertEqual(
            BLAKE2s.hash(Data("abc".utf8)).hex,
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
        )
        // The other values come from Python's hashlib.
        XCTAssertEqual(
            BLAKE2s.hash(Data(0..<100), Data(100..<200)).hex,
            "6d244e1a06ce4ef578dd0f63aff0936706735119ca9c8d22d86c801414ab9741"
        )
        XCTAssertEqual(
            BLAKE2s.mac(key: Data(0..<32), Data(0..<128)).hex,
            "8c09f698d03eaf88abf69f8147865ef6"
        )
        XCTAssertEqual(
            BLAKE2s.hmac(key: Data(repeating: 0x6B, count: 40), Data("message".utf8)).hex,
            "4bef60449402ff6adfc71d292a5c0b0e6c20ca106d596da1d9abc16e66edd8d6"
        )
    }

    /// From draft-irtf-cfrg-xchacha, section 2.2.1.
    func testHChaCha20() {
        let nonce = Data([0, 0, 0, 9, 0, 0, 0, 0x4A, 0, 0, 0, 0, 0x31, 0x41, 0x59, 0x27])
        XCTAssertEqual(
            Primitives.hChaCha20(key: Data(0..<32), nonce: nonce).hex,
            "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc"
        )
    }

    func testTimestampsIncrease() {
        let date = Date(timeIntervalSince1970: 1_700_000_000.25)
        XCTAssertEqual(Primitives.timestamp(date).hex, "400000006553f10a0ee6b280")
        XCTAssertTrue(
            Primitives.timestamp(date).lexicographicallyPrecedes(
                Primitives.timestamp(date.addingTimeInterval(0.001))
            )
        )
    }

    func testReplayWindow() {
        var window = ReplayWindow()
        for counter: UInt64 in [0, 5, 3, 200, 199] {
            XCTAssertTrue(window.canAccept(counter))
            window.accept(counter)
            XCTAssertFalse(window.canAccept(counter))
        }
        XCTAssertTrue(window.canAccept(4))

        window.accept(100_000)
        XCTAssertFalse(window.canAccept(100_000 - ReplayWindow.size))
        // Nothing may be left over from the counters that used the same storage before.
        for counter in (100_000 - ReplayWindow.size + 1)..<100_000 {
            XCTAssertTrue(window.canAccept(counter))
        }
    }
}

private extension Data {
    var hex: String {
        map { String(format: "%02x", $0) }.joined()
    }
}
