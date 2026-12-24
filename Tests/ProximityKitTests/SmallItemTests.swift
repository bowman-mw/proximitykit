import Foundation
@testable import ProximityKit
import Testing

/// A judged small item: its ceiling, which an app can only lower, and the body of plain bytes.
struct SmallItemTests {

    /// A row of one cap and one final ack.
    private func row(_ cap: UInt64, _ ack: MeshRoutedAckStage) -> MeshRoutedTypeEntry {
        MeshRoutedTypeEntry(
            token: "pktest.routed.note.v1", maxItemByteCount: cap, destinations: .singleRecipient,
            relayRetention: .originRetainsUntilDeparture, finalAck: ack, expiry: .meshHardDeadlinePlusGrace,
            contentScope: .persistent)
    }

    /// A judge's row keeps a smaller cap and is cut to the ceiling, and no other row is; the heart row 0.4.x
    /// accepted, 553 bytes, is under it.
    @Test func anAppCanOnlyLowerTheCeiling() {
        let ceiling = MeshRoutedTypeEntry.smallItemCeilingBytes
        #expect(ceiling == 65_536)
        #expect(row(553, .foregroundDecryptAndLedgerCommit).maxItemByteCount == 553)
        #expect(row(ceiling + 1, .foregroundDecryptAndLedgerCommit).maxItemByteCount == ceiling)
        #expect(row(ceiling + 1, .durableRecipientStorage).maxItemByteCount == ceiling + 1)
        let registry = MeshRoutedTypeRegistry(entries: [row(.max, .foregroundDecryptAndLedgerCommit)])
        #expect(registry.maxItemByteCount == ceiling, "a cut row is registered, not dropped")
    }

    /// A row under a token the namespace reserves is dropped, and widens nothing; the same row is registered
    /// when nothing is reserved.
    @Test func aRowUnderAReservedTokenIsDropped() {
        let entry = row(553, .durableRecipientStorage)
        let refusing = MeshRoutedTypeRegistry(entries: [entry], reserved: [entry.token])
        #expect(refusing.entry(for: entry.token) == nil && refusing.maxItemByteCount == 0)
        #expect(MeshRoutedTypeRegistry(entries: [entry], reserved: ["pktest.other.v1"]).tokens == [entry.token])
    }

    /// Plain bytes come back as they went, an empty body included, over a frozen framing.
    @Test func plainBytesComeBackAsTheyWent() throws {
        let id = try #require(UUID(uuidString: "00000000-0000-4000-8000-000000000001"))
        // R2: two bodies.
        for bytes in [Data(), Data(#"{"rm":"-rf"}"#.utf8)] {
            let framed = try MeshRoutedOpaqueBody(itemID: id, bytes: bytes).encoded()
            let header = Data(#"{"id":"00000000-0000-4000-8000-000000000001"}"#.utf8)
            #expect(framed == Data([0, 0, 0, 0, 0, 0, 0, UInt8(header.count)]) + header + bytes)
            let read = try MeshRoutedOpaqueBody(decoding: framed)
            #expect(read.routedItemID == id && read.bytes == bytes)
        }
    }

    /// Nothing that is not a body is read as one: short, a length past the end or past the bound, no id.
    @Test func whatIsNotABodyIsRefused() {
        let long = Data([0, 0, 0, 0, 0, 0, 2, 0]) + Data(repeating: 0x20, count: 600)
        let samples = [Data(), Data([1, 2, 3]), Data(repeating: 0xff, count: 9), long, Data([0, 0, 0, 0, 0, 0, 0, 2, 0x7b, 0x7d])]
        // R2: bounded by the samples.
        for sample in samples {
            #expect(throws: MeshRoutedItemSealError.malformed) { try MeshRoutedOpaqueBody(decoding: sample) }
        }
    }
}
