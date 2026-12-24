import Foundation

/// What a peer sent the app before this side let the peer in, kept until this side answers.
///
/// Bounded twice, since the sender is somebody nobody here has said yes to: ``maximumCount`` payloads, and
/// ``maximumBytes`` of them together, though the first is always kept: it is one message the policy's own size
/// let through. One over either bound is not kept, and is counted.
///
/// It ends once, at the answer or with the connection, and then writes one `proximity.heldPayloads` line if it
/// ever held anything: how many were delivered, and how many were not.
nonisolated struct HeldPeerPayloads {

    /// One verified payload, as it will be handed over.
    struct Item {
        let envelope: ProximityIdentityEnvelope
        let plaintext: Data
    }

    /// The most payloads kept for one answer.
    static let maximumCount = 8

    /// The most bytes kept for one answer, past the first payload.
    static let maximumBytes = 1024 * 1024

    /// What waits, in the order it arrived.
    private(set) var items: [Item] = []
    /// How many did not fit.
    private var refused = 0

    /// Keeps `plaintext`, or counts it as refused past the bounds.
    mutating func add(_ envelope: ProximityIdentityEnvelope, plaintext: Data) {
        let bytes = items.reduce(plaintext.count) { $0 + $1.plaintext.count }
        guard items.isEmpty || (items.count < Self.maximumCount && bytes <= Self.maximumBytes) else {
            refused += 1
            return
        }
        items.append(Item(envelope: envelope, plaintext: plaintext))
    }

    /// Ends the wait and forgets everything.
    ///
    /// - Parameter key: The signing key of the peer that was let in, or nil when nobody was.
    /// - Returns: What that peer sent, in order. Empty for nil.
    mutating func settle(signedBy key: Data?) -> [Item] {
        guard !items.isEmpty else { return [] }
        let delivered = items.filter { $0.envelope.senderSigningPublicKey == key }
        ProximityAudit.log("proximity.heldPayloads", context: [
            "delivered": String(delivered.count), "discarded": String(items.count - delivered.count + refused)
        ])
        self = HeldPeerPayloads()
        return delivered
    }
}
