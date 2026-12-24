import CryptoKit
import Foundation

/// The keys and counters of one completed handshake. Only the keys may be used on several threads.
final class Session: @unchecked Sendable {
    static let maxCounter = UInt64.max - (1 << 13)

    let localIndex: UInt32
    let isInitiator: Bool
    let createdAt: ContinuousClock.Instant
    private(set) var sendCounter: UInt64 = 0

    private let remoteIndex: UInt32
    private let sendKey: SymmetricKey
    private let receiveKey: SymmetricKey
    private var replayWindow = ReplayWindow()

    init(
        localIndex: UInt32,
        remoteIndex: UInt32,
        sendKey: SymmetricKey,
        receiveKey: SymmetricKey,
        isInitiator: Bool,
        createdAt: ContinuousClock.Instant
    ) {
        self.localIndex = localIndex
        self.remoteIndex = remoteIndex
        self.sendKey = sendKey
        self.receiveKey = receiveKey
        self.isInitiator = isInitiator
        self.createdAt = createdAt
    }

    /// Encrypts packets, or keepalives if they are empty. The caller makes sure that enough counters are left.
    func seal(_ packets: [Data], maxSize: Int) -> [Data] {
        let firstCounter = sendCounter
        sendCounter += UInt64(packets.count)
        let numberedPackets = zip(firstCounter..., packets).map { (counter: $0, packet: $1) }
        return numberedPackets.concurrentMap { [sendKey, remoteIndex] in
            try? Self.seal($0.packet, counter: $0.counter, key: sendKey, remoteIndex: remoteIndex, maxSize: maxSize)
        }.compactMap { $0 }
    }

    /// Decrypts a message that may still turn out to be a repeated one, see `accept`. Safe to call on any thread.
    func open(_ message: Data) throws -> (counter: UInt64, packet: Data) {
        let counter: UInt64 = message.littleEndian(at: 8)
        guard counter < Self.maxCounter else {
            throw ProtocolError.invalidMessage
        }
        let box = try ChaChaPoly.SealedBox(
            nonce: Primitives.nonce(counter),
            ciphertext: message.dropFirst(Message.dataHeaderSize).dropLast(Message.tagSize),
            tag: message.suffix(Message.tagSize)
        )
        return (counter, try ChaChaPoly.open(box, using: receiveKey))
    }

    /// Returns whether a counter is new. Only call this after decryption proved that it is genuine.
    func accept(_ counter: UInt64) -> Bool {
        guard replayWindow.canAccept(counter) else {
            return false
        }
        replayWindow.accept(counter)
        return true
    }

    private static func seal(
        _ packet: Data,
        counter: UInt64,
        key: SymmetricKey,
        remoteIndex: UInt32,
        maxSize: Int
    ) throws -> Data {
        // Padding hides the exact size, but must not make the packet too large for the network.
        let paddedCount = max(packet.count, min((packet.count + 15) & ~15, maxSize))
        var plaintext = packet
        plaintext.append(Data(count: paddedCount - packet.count))
        let box = try ChaChaPoly.seal(plaintext, using: key, nonce: Primitives.nonce(counter))

        var message = Data(capacity: Message.dataHeaderSize + paddedCount + Message.tagSize)
        message.append(littleEndian: Message.data)
        message.append(littleEndian: remoteIndex)
        message.append(littleEndian: counter)
        message.append(box.ciphertext)
        message.append(box.tag)
        return message
    }
}

/// Remembers which counters were received, tolerating reordered packets (RFC 6479).
struct ReplayWindow {
    private static let wordCount: UInt64 = 128
    /// One word less than stored, as the newest word is only partly used.
    static let size = (wordCount - 1) * 64

    private var words = [UInt64](repeating: 0, count: Int(wordCount))
    private var newest: UInt64 = 0

    func canAccept(_ counter: UInt64) -> Bool {
        if counter > newest {
            return true
        }
        return newest - counter < Self.size && words[index(counter)] & bit(counter) == 0
    }

    mutating func accept(_ counter: UInt64) {
        if counter > newest {
            let skippedWords = min(counter / 64 - newest / 64, Self.wordCount)
            for offset in 0..<skippedWords {
                words[Int((counter / 64 - offset) % Self.wordCount)] = 0
            }
            newest = counter
        }
        words[index(counter)] |= bit(counter)
    }

    private func index(_ counter: UInt64) -> Int {
        Int(counter / 64 % Self.wordCount)
    }

    private func bit(_ counter: UInt64) -> UInt64 {
        1 << (counter % 64)
    }
}
