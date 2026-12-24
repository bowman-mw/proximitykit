import Foundation

/// How near two phones must come, and for how long, before closeness counts as a yes.
///
/// The app picks both numbers; ProximityKit only bounds them, because closeness stands for consent. A
/// distance over ``maximumDistanceMeters`` is cut to it. A value that is not finite or not above zero, or
/// a hold longer than ``maximumSeconds``, is refused: the hold is then not ``isUsable``, no reading is ever
/// inside it, and a connection it gates never commits by closeness (a manual or QR commit still works).
/// ProximityKit logs `proximity.tapHold.refused` for each connection built over a refused hold.
public nonisolated struct ProximityTapHold: Hashable, Sendable {

    /// The farthest a hold may reach, in metres. A larger finite distance is cut to this.
    public static let maximumDistanceMeters = 1.0

    /// The longest a hold may last, in seconds. A longer one is refused, not shortened: a shorter hold
    /// would ask less of the person than the app meant to.
    ///
    /// It stays a second under the coordinator's fixed closeness evidence window
    /// (`ProximityCoordinator.peerHeartbeatCommitEvidenceWindow`, three seconds), so that window never
    /// has to grow to fit an app's hold.
    public static let maximumSeconds = 2.0

    /// How near, in metres: a reading below it is inside the hold. Zero when the hold was refused.
    public let distanceMeters: Double

    /// How long the phones stay that near, in seconds. Zero when the hold was refused.
    public let seconds: Double

    /// A hold of `seconds` within `distanceMeters`, bounded as the type describes.
    ///
    /// - Parameters:
    ///   - distanceMeters: How near, in metres.
    ///   - seconds: How long, in seconds.
    public init(distanceMeters: Double, seconds: Double) {
        let isSound = distanceMeters.isFinite && distanceMeters > 0
            && seconds.isFinite && seconds > 0 && seconds <= Self.maximumSeconds
        self.distanceMeters = isSound ? min(distanceMeters, Self.maximumDistanceMeters) : 0
        self.seconds = isSound ? seconds : 0
    }

    /// Whether the hold can ever complete: false when its values were refused.
    public var isUsable: Bool { distanceMeters > 0 && seconds > 0 }

    /// Whether a reading is inside the hold. Always false for a refused hold.
    ///
    /// - Parameter meters: One distance reading, in metres.
    /// - Returns: Whether it is below ``distanceMeters``.
    public func contains(_ meters: Double) -> Bool {
        isUsable && meters < distanceMeters
    }
}

/// The app's answer to "how close is close enough": the holds a connection's ranging is judged by.
///
/// A host states it once, as ``ProximityHost/proximityTapRule``; ProximityKit has no value of its own. It
/// is read once per connection and never sent to the peer. **Each phone measures for itself, by its own
/// app's rule**, so two phones with different rules connect by closeness only where both are satisfied:
/// - in the tap rendezvous, each phone reveals itself only after its own full hold, so the nearer distance
///   and the longer hold decide;
/// - in the friend mesh, the phone whose hold completes first tells the other, which then commits only if
///   its own ranging read the peer inside its own distance in the last three seconds. The nearer distance
///   decides; the other phone's hold may still be running.
public nonisolated struct ProximityTapRule: Hashable, Sendable {

    /// What connects two people: the friend mesh's commit and the tap rendezvous alike.
    public let connect: ProximityTapHold

    /// The tap that starts a trainer-mode session, meant to be tighter than ``connect``: near touching.
    public let trainerTap: ProximityTapHold

    /// A rule of these two holds.
    ///
    /// - Parameters:
    ///   - connect: What connects two people.
    ///   - trainerTap: The trainer mode's tap.
    public init(connect: ProximityTapHold, trainerTap: ProximityTapHold) {
        self.connect = connect
        self.trainerTap = trainerTap
    }
}
