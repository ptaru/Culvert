import CryptoKit
import Foundation

enum Message {
    static let initiation: UInt32 = 1
    static let response: UInt32 = 2
    static let cookieReply: UInt32 = 3
    static let data: UInt32 = 4

    static let initiationSize = 148
    static let responseSize = 92
    static let cookieReplySize = 64
    static let dataHeaderSize = 16
    static let tagSize = 16
}

/// The keys of both ends, which stay the same for the life of the tunnel.
struct Identity {
    let privateKey: Curve25519.KeyAgreement.PrivateKey
    let publicKey: Data
    let peerPublicKey: Curve25519.KeyAgreement.PublicKey

    /// Not using one is the same as using one of zeros.
    let presharedKey: Data

    init(
        privateKey: Curve25519.KeyAgreement.PrivateKey,
        peerPublicKey: Curve25519.KeyAgreement.PublicKey,
        presharedKey: SymmetricKey?
    ) throws {
        self.privateKey = privateKey
        self.publicKey = privateKey.publicKey.rawRepresentation
        self.peerPublicKey = peerPublicKey
        self.presharedKey = presharedKey?.withUnsafeBytes { Data($0) } ?? Data(count: 32)
        guard self.presharedKey.count == 32 else {
            throw Tunnel.ConfigurationError.invalidPresharedKey
        }
    }

    /// Appends both MACs: the first proves knowledge of the receiver's public key, the second that a
    /// busy server's cookie was received.
    func authenticate(_ message: Data, cookie: Data?) -> Data {
        var message = message
        let key = BLAKE2s.hash(Data("mac1----".utf8), peerPublicKey.rawRepresentation)
        message += BLAKE2s.mac(key: key, message)
        message += cookie.map { BLAKE2s.mac(key: $0, message) } ?? Data(count: 16)
        return message
    }

    func hasValidMAC(_ message: Data) -> Bool {
        let macOffset = message.count - 32
        let key = BLAKE2s.hash(Data("mac1----".utf8), publicKey)
        let expected = BLAKE2s.mac(key: key, message.bytes(0..<macOffset))
        return zip(expected, message.bytes(macOffset..<(macOffset + 16))).reduce(0) { $0 | ($1.0 ^ $1.1) } == 0
    }
}

/// The running hash and key of a Noise_IKpsk2 handshake.
private struct NoiseState {
    private(set) var hash: Data
    private(set) var chainingKey: Data

    init(responderPublicKey: Data) {
        chainingKey = BLAKE2s.hash(Data("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s".utf8))
        hash = BLAKE2s.hash(chainingKey, Data("WireGuard v1 zx2c4 Jason@zx2c4.com".utf8))
        mix(hash: responderPublicKey)
    }

    mutating func mix(hash data: Data) {
        hash = BLAKE2s.hash(hash, data)
    }

    mutating func mix(key input: Data) {
        chainingKey = Primitives.deriveKeys(1, chainingKey: chainingKey, input: input)[0]
    }

    mutating func mix(ephemeral publicKey: Data) {
        mix(key: publicKey)
        mix(hash: publicKey)
    }

    mutating func seal(_ plaintext: Data, secret: Data) throws -> Data {
        let keys = Primitives.deriveKeys(2, chainingKey: chainingKey, input: secret)
        chainingKey = keys[0]
        let sealed = try Primitives.seal(plaintext, key: keys[1], authenticating: hash)
        mix(hash: sealed)
        return sealed
    }

    mutating func open(_ sealed: Data, secret: Data) throws -> Data {
        let keys = Primitives.deriveKeys(2, chainingKey: chainingKey, input: secret)
        chainingKey = keys[0]
        let plaintext = try Primitives.open(sealed, key: keys[1], authenticating: hash)
        mix(hash: sealed)
        return plaintext
    }

    mutating func mix(presharedKey: Data) -> Data {
        let keys = Primitives.deriveKeys(3, chainingKey: chainingKey, input: presharedKey)
        chainingKey = keys[0]
        mix(hash: keys[1])
        return keys[2]
    }

    func transportKeys() -> (initiator: SymmetricKey, responder: SymmetricKey) {
        let keys = Primitives.deriveKeys(2, chainingKey: chainingKey, input: Data())
        return (SymmetricKey(data: keys[0]), SymmetricKey(data: keys[1]))
    }
}

/// A handshake this side started and that awaits its response.
struct Initiation {
    let localIndex: UInt32
    /// The complete message, including MACs.
    let message: Data

    private let identity: Identity
    private let ephemeralKey: Curve25519.KeyAgreement.PrivateKey
    private let state: NoiseState

    init(identity: Identity, cookie: Data?, date: Date = Date()) throws {
        let ephemeralKey = Curve25519.KeyAgreement.PrivateKey()
        let ephemeralPublicKey = ephemeralKey.publicKey.rawRepresentation
        let localIndex = UInt32.random(in: .min ... .max)
        var state = NoiseState(responderPublicKey: identity.peerPublicKey.rawRepresentation)

        var message = Data()
        message.append(littleEndian: Message.initiation)
        message.append(littleEndian: localIndex)
        message += ephemeralPublicKey
        state.mix(ephemeral: ephemeralPublicKey)
        message += try state.seal(
            identity.publicKey,
            secret: Primitives.sharedSecret(ephemeralKey, identity.peerPublicKey)
        )
        message += try state.seal(
            Primitives.timestamp(date),
            secret: Primitives.sharedSecret(identity.privateKey, identity.peerPublicKey)
        )

        self.identity = identity
        self.localIndex = localIndex
        self.ephemeralKey = ephemeralKey
        self.state = state
        self.message = identity.authenticate(message, cookie: cookie)
    }

    /// Completes the handshake with the peer's response.
    func session(from response: Data, now: ContinuousClock.Instant) throws -> Session {
        guard response.count == Message.responseSize,
              response.littleEndian(at: 8) == localIndex,
              identity.hasValidMAC(response) else {
            throw ProtocolError.invalidMessage
        }
        let ephemeral = response.bytes(12..<44)
        let peerEphemeralKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: ephemeral)
        var state = state
        state.mix(ephemeral: ephemeral)
        state.mix(key: try Primitives.sharedSecret(ephemeralKey, peerEphemeralKey))
        state.mix(key: try Primitives.sharedSecret(identity.privateKey, peerEphemeralKey))
        let key = state.mix(presharedKey: identity.presharedKey)
        _ = try Primitives.open(response.bytes(44..<60), key: key, authenticating: state.hash)

        let keys = state.transportKeys()
        return Session(
            localIndex: localIndex,
            remoteIndex: response.littleEndian(at: 4),
            sendKey: keys.initiator,
            receiveKey: keys.responder,
            isInitiator: true,
            createdAt: now
        )
    }

    /// Reads the cookie a busy server demands to see in the next attempt.
    func cookie(from reply: Data) throws -> Data {
        guard reply.count == Message.cookieReplySize, reply.littleEndian(at: 4) == localIndex else {
            throw ProtocolError.invalidMessage
        }
        return try Primitives.openExtended(
            reply.bytes(32..<64),
            key: BLAKE2s.hash(Data("cookie--".utf8), identity.peerPublicKey.rawRepresentation),
            nonce: reply.bytes(8..<32),
            authenticating: message.bytes(116..<132)
        )
    }
}

/// The answer to a handshake the peer started.
struct Response {
    let session: Session
    let message: Data
    let timestamp: Data

    init(to initiation: Data, identity: Identity, cookie: Data?, now: ContinuousClock.Instant) throws {
        guard initiation.count == Message.initiationSize, identity.hasValidMAC(initiation) else {
            throw ProtocolError.invalidMessage
        }
        let ephemeral = initiation.bytes(8..<40)
        let peerEphemeralKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: ephemeral)
        var state = NoiseState(responderPublicKey: identity.publicKey)
        state.mix(ephemeral: ephemeral)
        let peerPublicKey = try state.open(
            initiation.bytes(40..<88),
            secret: Primitives.sharedSecret(identity.privateKey, peerEphemeralKey)
        )
        guard peerPublicKey == identity.peerPublicKey.rawRepresentation else {
            throw ProtocolError.invalidMessage
        }
        timestamp = try state.open(
            initiation.bytes(88..<116),
            secret: Primitives.sharedSecret(identity.privateKey, identity.peerPublicKey)
        )

        let ephemeralKey = Curve25519.KeyAgreement.PrivateKey()
        let ephemeralPublicKey = ephemeralKey.publicKey.rawRepresentation
        let localIndex = UInt32.random(in: .min ... .max)
        let remoteIndex: UInt32 = initiation.littleEndian(at: 4)
        var message = Data()
        message.append(littleEndian: Message.response)
        message.append(littleEndian: localIndex)
        message.append(littleEndian: remoteIndex)
        message += ephemeralPublicKey
        state.mix(ephemeral: ephemeralPublicKey)
        state.mix(key: try Primitives.sharedSecret(ephemeralKey, peerEphemeralKey))
        state.mix(key: try Primitives.sharedSecret(ephemeralKey, identity.peerPublicKey))
        let key = state.mix(presharedKey: identity.presharedKey)
        message += try Primitives.seal(Data(), key: key, authenticating: state.hash)
        self.message = identity.authenticate(message, cookie: cookie)

        let keys = state.transportKeys()
        session = Session(
            localIndex: localIndex,
            remoteIndex: remoteIndex,
            sendKey: keys.responder,
            receiveKey: keys.initiator,
            isInitiator: false,
            createdAt: now
        )
    }
}
