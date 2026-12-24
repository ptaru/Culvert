#if os(macOS)
import CryptoKit
import XCTest
import Culvert

/// Pings the official Go implementation through a tunnel. See the README for how to run these tests.
final class InteroperabilityTests: XCTestCase {
    private var serverPath = ""

    override func setUpWithError() throws {
        guard let path = ProcessInfo.processInfo.environment["CULVERT_TEST_SERVER"] else {
            throw XCTSkip("CULVERT_TEST_SERVER is not set.")
        }
        serverPath = path
    }

    func testIPv4AndIPv6() async throws {
        try await checkPings(host: "127.0.0.1", usesPresharedKey: false)
    }

    func testServerReachedOverIPv6() async throws {
        try await checkPings(host: "::1", usesPresharedKey: false)
    }

    func testPresharedKey() async throws {
        try await checkPings(host: "127.0.0.1", usesPresharedKey: true)
    }

    func testMissingPresharedKeyIsRefused() async throws {
        let server = try TestServer(path: serverPath, usesPresharedKey: true)
        defer { server.stop() }
        let client = try Client(server: server, host: "127.0.0.1", presharedKey: nil)
        client.tunnel.start()
        await client.send([Ping(sequence: 1, size: 100, isIPv6: false)])
        try await Task.sleep(for: .seconds(2))
        XCTAssertEqual(client.replies.count, 0)
        await client.tunnel.stop()
    }

    /// Sessions are renewed after 2 minutes and end after 3, so this one takes longer than that.
    func testRenewsSession() async throws {
        guard ProcessInfo.processInfo.environment["CULVERT_LONG_TESTS"] != nil else {
            throw XCTSkip("CULVERT_LONG_TESTS is not set.")
        }
        let server = try TestServer(path: serverPath, usesPresharedKey: true)
        defer { server.stop() }
        let client = try Client(server: server, host: "127.0.0.1", presharedKey: server.presharedKey)
        client.tunnel.start()
        for second in 0..<200 {
            await client.send([Ping(sequence: UInt16(second), size: 200, isIPv6: second % 2 == 1)])
            try await Task.sleep(for: .seconds(1))
        }
        XCTAssertEqual(client.replies.count, 200)
        XCTAssertEqual(client.completedHandshakes, 2)
        await client.tunnel.stop()
    }

    private func checkPings(host: String, usesPresharedKey: Bool) async throws {
        let server = try TestServer(path: serverPath, usesPresharedKey: usesPresharedKey)
        defer { server.stop() }
        let client = try Client(
            server: server, host: host, presharedKey: usesPresharedKey ? server.presharedKey : nil
        )
        client.tunnel.start()
        let sizes = [48, 49, 63, 64, 65, 500, 1000, 1419, 1420]
        let pings = [false, true].flatMap { isIPv6 in
            sizes.enumerated().map { Ping(sequence: UInt16($0), size: $1, isIPv6: isIPv6) }
        }
        await client.send(pings)
        for _ in 0..<100 where client.replies.count < pings.count {
            try await Task.sleep(for: .milliseconds(50))
        }
        XCTAssertEqual(client.replies, Set(pings.map(\.expectedReply)))
        await client.tunnel.stop()
    }
}

private final class Client: @unchecked Sendable {
    private(set) var tunnel: Tunnel!
    private let lock = NSLock()
    private var receivedReplies: Set<Data> = []
    private var messages: [String] = []

    /// The contents of the pings that came back, each after its IP version.
    var replies: Set<Data> { lock.withLock { receivedReplies } }
    var completedHandshakes: Int { lock.withLock { messages.filter { $0 == "Handshake completed." }.count } }

    init(server: TestServer, host: String, presharedKey: SymmetricKey?) throws {
        var configuration = Tunnel.Configuration(
            privateKey: server.clientKey, peerPublicKey: server.publicKey, host: host, port: server.port
        )
        configuration.presharedKey = presharedKey
        tunnel = try Tunnel(
            configuration: configuration,
            writePackets: { [weak self] packets, protocols in
                self?.lock.withLock {
                    for (packet, family) in zip(packets, protocols) {
                        if let reply = Ping.reply(in: packet, isIPv6: family.int32Value == AF_INET6) {
                            self?.receivedReplies.insert(reply)
                        }
                    }
                }
            },
            log: { [weak self] message in
                self?.lock.withLock { self?.messages.append(message) }
            }
        )
    }

    func send(_ pings: [Ping]) async {
        await withCheckedContinuation { continuation in
            tunnel.send(pings.map(\.packet)) { continuation.resume() }
        }
    }
}

private struct Ping {
    let sequence: UInt16
    let size: Int
    let isIPv6: Bool

    private var body: Data {
        let headerSize = isIPv6 ? 40 : 20
        let identifier: [UInt8] = [0x12, 0x34, UInt8(sequence >> 8), UInt8(sequence & 0xFF)]
        return Data(identifier) + Data((0..<(size - headerSize - 8)).map { UInt8(truncatingIfNeeded: $0 * 7) })
    }

    var expectedReply: Data {
        Data([isIPv6 ? 6 : 4]) + body
    }

    var packet: Data {
        var message = Data([isIPv6 ? 128 : 8, 0, 0, 0]) + body
        let client = Data([0xFD, 0x09] + [UInt8](repeating: 0, count: 13) + [2])
        let server = Data([0xFD, 0x09] + [UInt8](repeating: 0, count: 13) + [1])
        // Only ICMPv6 includes the addresses, the length and the protocol in its checksum.
        let length = Data([UInt8(message.count >> 8), UInt8(message.count & 0xFF)])
        let checksum = Self.checksum(isIPv6 ? client + server + Data([0, 0]) + length + Data([0, 0, 0, 58]) + message : message)
        message.replaceSubrange(2..<4, with: checksum)
        if isIPv6 {
            return Data([0x60, 0, 0, 0]) + length + Data([58, 64]) + client + server + message
        }
        var header = Data([0x45, 0, UInt8(size >> 8), UInt8(size & 0xFF), 0, 0, 0, 0, 64, 1, 0, 0, 10, 9, 0, 2, 10, 9, 0, 1])
        header.replaceSubrange(10..<12, with: Self.checksum(header))
        return header + message
    }

    static func reply(in packet: Data, isIPv6: Bool) -> Data? {
        let packet = Data(packet)
        let headerSize = isIPv6 ? 40 : 20
        guard packet.count >= headerSize + 8, packet[0] >> 4 == (isIPv6 ? 6 : 4),
              packet[headerSize] == (isIPv6 ? 129 : 0) else {
            return nil
        }
        return Data([isIPv6 ? 6 : 4]) + packet.dropFirst(headerSize + 4)
    }

    private static func checksum(_ data: Data) -> Data {
        var sum: UInt32 = 0
        for (index, byte) in data.enumerated() {
            sum += index % 2 == 0 ? UInt32(byte) << 8 : UInt32(byte)
        }
        while sum > 0xFFFF {
            sum = (sum & 0xFFFF) + (sum >> 16)
        }
        return Data([UInt8(~sum >> 8 & 0xFF), UInt8(~sum & 0xFF)])
    }
}

/// The program in `Interoperability`, which prints the keys it made up.
private final class TestServer {
    private struct Description: Decodable {
        let port: UInt16
        let clientKey: String
        let serverPublicKey: String
        let presharedKey: String
    }

    let port: UInt16
    let clientKey: Curve25519.KeyAgreement.PrivateKey
    let publicKey: Curve25519.KeyAgreement.PublicKey
    let presharedKey: SymmetricKey
    private let process = Process()
    private let input = Pipe()

    init(path: String, usesPresharedKey: Bool) throws {
        let output = Pipe()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = usesPresharedKey ? ["-psk"] : []
        process.standardInput = input
        process.standardOutput = output
        try process.run()
        let description = try JSONDecoder().decode(Description.self, from: output.fileHandleForReading.availableData)
        port = description.port
        clientKey = try .init(rawRepresentation: Data(hex: description.clientKey))
        publicKey = try .init(rawRepresentation: Data(hex: description.serverPublicKey))
        presharedKey = SymmetricKey(data: Data(hex: description.presharedKey))
    }

    /// The server exits once its input ends.
    func stop() {
        try? input.fileHandleForWriting.close()
    }
}

private extension Data {
    init(hex: String) {
        self.init(stride(from: 0, to: hex.count, by: 2).map { offset in
            let start = hex.index(hex.startIndex, offsetBy: offset)
            return UInt8(hex[start..<hex.index(start, offsetBy: 2)], radix: 16)!
        })
    }
}
#endif
