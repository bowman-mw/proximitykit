import Foundation

/// Dwell gate over a stream of distance samples: fires once the peer has stayed inside a
/// ``ProximityTapHold`` for its whole time and a minimum sample count.
///
/// ``ProximityCoordinator`` runs two instances, over its rule's trainer-mode tap and over the friend-mode
/// connect hold that turns physical closeness into session consent, and the tap rendezvous runs one per
/// link. The hold is always the host's (``ProximityHost/proximityTapRule``); this type has none of its own.
/// Stateful and single-peer: any sample outside the hold's distance resets the dwell clock, and callers
/// `reset()` between sessions. `ingest` returns `true` exactly when the commit condition is currently
/// satisfied. A refused hold never fires and is logged once, here.
public final class ProximityCommitDetector {
    /// Readings the hold must contain, so two stray ones a second apart never count as staying near.
    static let minimumSamples = 3

    private var thresholdEntryTime: Date?
    private var closeSampleCount = 0
    private let hold: ProximityTapHold

    /// A detector over `hold`.
    ///
    /// - Parameter hold: How near, and for how long.
    public init(hold: ProximityTapHold) {
        self.hold = hold
        if !hold.isUsable { ProximityAudit.log("proximity.tapHold.refused", context: [:]) }
    }

    public func ingest(distanceMeters: Double, at timestamp: Date) -> Bool {
        guard hold.contains(distanceMeters) else {
            reset()
            return false
        }

        if thresholdEntryTime == nil {
            thresholdEntryTime = timestamp
        }
        closeSampleCount += 1

        guard closeSampleCount >= Self.minimumSamples,
              let thresholdEntryTime,
              timestamp.timeIntervalSince(thresholdEntryTime) >= hold.seconds else {
            return false
        }

        return true
    }

    public func reset() {
        thresholdEntryTime = nil
        closeSampleCount = 0
    }
}
