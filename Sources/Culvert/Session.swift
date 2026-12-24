import CryptoKit
import Foundation

/// The keys and counters of one completed handshake.
final class Session {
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

    /// Encrypts a packet, or a keepalive if it is empty.
    func seal(_ packet: Data, maxSize: Int) throws -> Data {
        // Padding hides the exact size, but must not make the packet too large for the network.
        let paddedCount = max(packet.count, min((packet.count + 15) & ~15, maxSize))
        var plaintext = packet
        plaintext.append(Data(count: paddedCount - packet.count))
        let box = try ChaChaPoly.seal(plaintext, using: sendKey, nonce: Primitives.nonce(sendCounter))

        var message = Data(capacity: Message.dataHeaderSize + paddedCount + Message.tagSize)
        message.append(littleEndian: Message.data)
        message.append(littleEndian: remoteIndex)
        message.append(littleEndian: sendCounter)
        message.append(box.ciphertext)
        message.append(box.tag)
        sendCounter += 1
        return message
    }

    /// Decrypts a message, refusing one that was already received.
    func open(_ message: Data) throws -> Data {
        let counter: UInt64 = message.littleEndian(at: 8)
        guard counter < Self.maxCounter, replayWindow.canAccept(counter) else {
            throw ProtocolError.invalidMessage
        }
        let box = try ChaChaPoly.SealedBox(
            nonce: Primitives.nonce(counter),
            ciphertext: message.dropFirst(Message.dataHeaderSize).dropLast(Message.tagSize),
            tag: message.suffix(Message.tagSize)
        )
        let packet = try ChaChaPoly.open(box, using: receiveKey)
        // Only now is the counter known to be genuine.
        replayWindow.accept(counter)
        return packet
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
