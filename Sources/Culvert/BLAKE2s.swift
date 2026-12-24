import Foundation

/// BLAKE2s (RFC 7693), the one primitive WireGuard needs that CryptoKit lacks.
struct BLAKE2s {
    static let blockSize = 64

    private static let iv: [UInt32] = [
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19
    ]

    private static let sigma: [[Int]] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0]
    ]

    static func hash(_ parts: Data...) -> Data {
        digest(parts, key: Data(), length: 32)
    }

    /// The keyed variant WireGuard uses for its packet MACs.
    static func mac(key: Data, _ message: Data) -> Data {
        digest([message], key: key, length: 16)
    }

    static func hmac(key: Data, _ message: Data) -> Data {
        var block = [UInt8](key.count > blockSize ? hash(key) : key)
        block += [UInt8](repeating: 0, count: blockSize - block.count)
        let inner = hash(Data(block.map { $0 ^ 0x36 }), message)
        return hash(Data(block.map { $0 ^ 0x5C }), inner)
    }

    private static func digest(_ parts: [Data], key: Data, length: Int) -> Data {
        precondition(key.count <= 32 && (1...32).contains(length))
        var message = [UInt8]()
        if !key.isEmpty {
            message += key
            message += [UInt8](repeating: 0, count: blockSize - key.count)
        }
        parts.forEach { message += $0 }

        var state = iv
        state[0] ^= 0x0101_0000 ^ UInt32(key.count << 8) ^ UInt32(length)

        // The last block is marked as such, so a full one is not followed by an empty one.
        let blockCount = max(1, (message.count + blockSize - 1) / blockSize)
        let messageLength = message.count
        message += [UInt8](repeating: 0, count: blockCount * blockSize - messageLength)
        for index in 0..<blockCount {
            let isLast = index == blockCount - 1
            compress(
                &state,
                block: message[(index * blockSize)..<((index + 1) * blockSize)],
                byteCount: UInt64(isLast ? messageLength : (index + 1) * blockSize),
                isLast: isLast
            )
        }

        var output = Data()
        state.forEach { output.append(littleEndian: $0) }
        return output.prefix(length)
    }

    private static func compress(
        _ state: inout [UInt32],
        block: ArraySlice<UInt8>,
        byteCount: UInt64,
        isLast: Bool
    ) {
        let words = (0..<16).map { word in
            (0..<4).reduce(UInt32(0)) { $0 | UInt32(block[block.startIndex + word * 4 + $1]) << (8 * $1) }
        }
        var v = state + iv
        v[12] ^= UInt32(truncatingIfNeeded: byteCount)
        v[13] ^= UInt32(truncatingIfNeeded: byteCount >> 32)
        if isLast {
            v[14] = ~v[14]
        }

        func mix(_ a: Int, _ b: Int, _ c: Int, _ d: Int, _ x: UInt32, _ y: UInt32) {
            v[a] = v[a] &+ v[b] &+ x
            v[d] = (v[d] ^ v[a]).rotatedRight(by: 16)
            v[c] = v[c] &+ v[d]
            v[b] = (v[b] ^ v[c]).rotatedRight(by: 12)
            v[a] = v[a] &+ v[b] &+ y
            v[d] = (v[d] ^ v[a]).rotatedRight(by: 8)
            v[c] = v[c] &+ v[d]
            v[b] = (v[b] ^ v[c]).rotatedRight(by: 7)
        }

        for s in sigma {
            mix(0, 4, 8, 12, words[s[0]], words[s[1]])
            mix(1, 5, 9, 13, words[s[2]], words[s[3]])
            mix(2, 6, 10, 14, words[s[4]], words[s[5]])
            mix(3, 7, 11, 15, words[s[6]], words[s[7]])
            mix(0, 5, 10, 15, words[s[8]], words[s[9]])
            mix(1, 6, 11, 12, words[s[10]], words[s[11]])
            mix(2, 7, 8, 13, words[s[12]], words[s[13]])
            mix(3, 4, 9, 14, words[s[14]], words[s[15]])
        }
        for index in 0..<8 {
            state[index] ^= v[index] ^ v[index + 8]
        }
    }
}

extension UInt32 {
    func rotatedRight(by count: UInt32) -> UInt32 {
        (self >> count) | (self << (32 - count))
    }
}

extension Data {
    mutating func append<T: FixedWidthInteger>(littleEndian value: T) {
        Swift.withUnsafeBytes(of: value.littleEndian) { append(contentsOf: $0) }
    }

    /// Reads an integer at an offset from the start of the data, which must be long enough.
    func littleEndian<T: FixedWidthInteger>(at offset: Int, as _: T.Type = T.self) -> T {
        withUnsafeBytes { T(littleEndian: $0.loadUnaligned(fromByteOffset: offset, as: T.self)) }
    }

    /// Bytes at offsets from the start of the data, which must be long enough.
    func bytes(_ range: Range<Int>) -> Data {
        subdata(in: (startIndex + range.lowerBound)..<(startIndex + range.upperBound))
    }
}
