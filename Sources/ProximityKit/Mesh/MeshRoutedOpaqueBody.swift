import Foundation

/// A small item's body as plain bytes: a message's text, a JSON snippet, whatever its two apps agreed on.
///
/// For a ``MeshRoutedLedgerJudge`` (or a projection handler) that needs no body of its own. **The bytes are
/// data**: ProximityKit reads none of them, and an app must never run them.
///
/// Framed as every routed body is (``MeshRoutedItemBodyFormat``): a header that holds the item's id alone, then
/// the bytes, raw, to the end.
public nonisolated struct MeshRoutedOpaqueBody: Equatable, Sendable, MeshRoutedBody {

    /// The header: the id the origin signed, inside the seal too, so a body cannot be moved to another item.
    private struct Header: Codable {
        let id: UUID
    }

    /// The most bytes a header may be, far above the one key it has.
    private static let maximumHeaderBytes = 256

    /// The item's id, which must be the one it is sent under.
    public let routedItemID: UUID

    /// The app's bytes.
    public let bytes: Data

    /// A body.
    ///
    /// - Parameters:
    ///   - itemID: The id the item is sent under.
    ///   - bytes: The app's bytes.
    public init(itemID: UUID, bytes: Data) {
        routedItemID = itemID
        self.bytes = bytes
    }

    /// Reads a body from an opened item.
    ///
    /// - Parameter bytes: The item's plaintext.
    /// - Throws: ``MeshRoutedItemSealError/malformed`` for anything that is not one.
    public init(decoding bytes: Data) throws {
        let width = MeshRoutedItemBodyFormat.headerLengthPrefixByteCount
        guard bytes.count >= width else { throw MeshRoutedItemSealError.malformed }
        // R2: eight bytes.
        let length = bytes.prefix(width).reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
        guard length <= UInt64(Self.maximumHeaderBytes), length <= UInt64(bytes.count - width) else {
            throw MeshRoutedItemSealError.malformed
        }
        let framed = bytes.dropFirst(width)
        do {
            routedItemID = try MeshRoutedItemBodyFormat.headerDecoder()
                .decode(Header.self, from: Data(framed.prefix(Int(length)))).id
        } catch {
            throw MeshRoutedItemSealError.malformed
        }
        self.bytes = Data(framed.dropFirst(Int(length)))
    }

    /// The body as ``MeshNetworkManager/originateRoutedItem(body:typeToken:itemID:audience:now:)`` takes it.
    ///
    /// - Returns: The framed bytes.
    /// - Throws: What encoding the header throws.
    public func encoded() throws -> Data {
        var writer = CanonicalByteWriter()
        writer.appendLengthPrefixed(try MeshRoutedItemBodyFormat.headerEncoder().encode(Header(id: routedItemID)))
        return writer.bytes + bytes
    }
}
