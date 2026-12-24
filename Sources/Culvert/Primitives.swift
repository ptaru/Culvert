import CryptoKit
import Foundation

/// The primitives of the WireGuard paper (section 5.4) on top of CryptoKit and BLAKE2s.
enum Primitives {
    /// HKDF with BLAKE2s: returns `count` keys derived from `input` and the chaining key.
    static func deriveKeys(_ count: Int, chainingKey: Data, input: Data) -> [Data] {
        let secret = BLAKE2s.hmac(key: chainingKey, input)
        var keys: [Data] = []
        for index in 1...count {
            keys.append(BLAKE2s.hmac(key: secret, (keys.last ?? Data()) + [UInt8(index)]))
        }
        return keys
    }

    static func sharedSecret(
        _ privateKey: Curve25519.KeyAgreement.PrivateKey,
        _ publicKey: Curve25519.KeyAgreement.PublicKey
    ) throws -> Data {
        let secret = try privateKey.sharedSecretFromKeyAgreement(with: publicKey).withUnsafeBytes { Data($0) }
        guard secret.contains(where: { $0 != 0 }) else {
            throw ProtocolError.invalidMessage
        }
        return secret
    }

    static func nonce(_ counter: UInt64) throws -> ChaChaPoly.Nonce {
        var bytes = Data(count: 4)
        bytes.append(littleEndian: counter)
        return try ChaChaPoly.Nonce(data: bytes)
    }

    /// Handshake keys are used once, so their nonce is always 0.
    static func seal(_ plaintext: Data, key: Data, authenticating hash: Data) throws -> Data {
        let box = try ChaChaPoly.seal(
            plaintext, using: SymmetricKey(data: key), nonce: nonce(0), authenticating: hash
        )
        return box.ciphertext + box.tag
    }

    static func open(_ sealed: Data, key: Data, authenticating hash: Data) throws -> Data {
        try open(sealed, key: key, nonce: nonce(0), authenticating: hash)
    }

    /// XChaCha20-Poly1305, only used for cookies.
    static func openExtended(_ sealed: Data, key: Data, nonce: Data, authenticating data: Data) throws -> Data {
        try open(
            sealed,
            key: hChaCha20(key: key, nonce: nonce.bytes(0..<16)),
            nonce: ChaChaPoly.Nonce(data: Data(count: 4) + nonce.bytes(16..<24)),
            authenticating: data
        )
    }

    static func hChaCha20(key: Data, nonce: Data) -> Data {
        var s: [UInt32] = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
        s += (0..<8).map { key.littleEndian(at: $0 * 4) }
        s += (0..<4).map { nonce.littleEndian(at: $0 * 4) }

        func quarterRound(_ a: Int, _ b: Int, _ c: Int, _ d: Int) {
            s[a] = s[a] &+ s[b]
            s[d] = (s[d] ^ s[a]).rotatedRight(by: 16)
            s[c] = s[c] &+ s[d]
            s[b] = (s[b] ^ s[c]).rotatedRight(by: 20)
            s[a] = s[a] &+ s[b]
            s[d] = (s[d] ^ s[a]).rotatedRight(by: 24)
            s[c] = s[c] &+ s[d]
            s[b] = (s[b] ^ s[c]).rotatedRight(by: 25)
        }

        for _ in 0..<10 {
            quarterRound(0, 4, 8, 12)
            quarterRound(1, 5, 9, 13)
            quarterRound(2, 6, 10, 14)
            quarterRound(3, 7, 11, 15)
            quarterRound(0, 5, 10, 15)
            quarterRound(1, 6, 11, 12)
            quarterRound(2, 7, 8, 13)
            quarterRound(3, 4, 9, 14)
        }

        var output = Data()
        (s[0..<4] + s[12..<16]).forEach { output.append(littleEndian: $0) }
        return output
    }

    /// The time in TAI64N format. Servers only accept handshakes with increasing timestamps.
    static func timestamp(_ date: Date = Date()) -> Data {
        let seconds = date.timeIntervalSince1970.rounded(.down)
        let nanoseconds = UInt32((date.timeIntervalSince1970 - seconds) * 1_000_000_000)
        var bytes = Data()
        bytes.append(littleEndian: (0x4000_0000_0000_000A + UInt64(seconds)).byteSwapped)
        bytes.append(littleEndian: min(nanoseconds, 999_999_999).byteSwapped)
        return bytes
    }

    private static func open(
        _ sealed: Data,
        key: Data,
        nonce: ChaChaPoly.Nonce,
        authenticating data: Data
    ) throws -> Data {
        guard sealed.count >= 16 else {
            throw ProtocolError.invalidMessage
        }
        let box = try ChaChaPoly.SealedBox(
            nonce: nonce, ciphertext: sealed.dropLast(16), tag: sealed.suffix(16)
        )
        return try ChaChaPoly.open(box, using: SymmetricKey(data: key), authenticating: data)
    }
}

enum ProtocolError: Error {
    case invalidMessage
}
