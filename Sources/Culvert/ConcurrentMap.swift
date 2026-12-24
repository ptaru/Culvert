import Foundation

extension Array where Element: Sendable {
    /// How many elements one core handles at a time.
    static var concurrentChunkSize: Int { 16 }

    /// Like `map`, but uses several cores if there are enough elements to be worth it. Only for work that
    /// takes at least a few microseconds per element, such as encrypting a packet.
    func concurrentMap<Result: Sendable>(_ transform: @Sendable (Element) -> Result) -> [Result] {
        let chunkSize = Self.concurrentChunkSize
        guard count >= 2 * chunkSize else {
            return map(transform)
        }
        let chunkCount = (count + chunkSize - 1) / chunkSize
        var chunks = [[Result]](repeating: [], count: chunkCount)
        chunks.withUnsafeMutableBufferPointer { buffer in
            // Every iteration writes to its own element.
            nonisolated(unsafe) let buffer = buffer
            DispatchQueue.concurrentPerform(iterations: chunkCount) { index in
                let start = index * chunkSize
                buffer[index] = self[start..<Swift.min(start + chunkSize, count)].map(transform)
            }
        }
        return chunks.flatMap { $0 }
    }
}
