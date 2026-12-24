import Foundation

/// What an app decides about its mesh: how its connections behave, and how long it waits for people.
///
/// The app's own choices, stated once (``ProximityHost/proximityMesh``) and read once, when a
/// ``MeshNetworkManager`` is built. **No field has a default.** ProximityKit keeps each wait inside a stated range,
/// because a wait of nothing ends a session as it starts and one of hours keeps radios on for nobody. None of it is
/// sent to anybody, and two phones may differ.
public nonisolated struct ProximityMeshSettings: Sendable {

    /// The range both waits are kept in, in seconds: half a minute to an hour.
    public static let waitSeconds: ClosedRange<TimeInterval> = 30...3_600

    /// How each connection behaves: what lets a peer in, how near and for how long where that is closeness, whether a
    /// lost link comes back, and how large a message it takes.
    ///
    /// Under ``ProximityConnectionPolicy/Confirmation/onceVerified`` a mesh links every phone of the namespace in
    /// radio range with nobody's say, which is rarely what a mesh wants.
    public let policy: ProximityConnectionPolicy

    /// How long a session with nobody in it keeps searching before it ends, in seconds. An app that arms a clock of
    /// its own for a fresh search (``MeshNetworkManager/endSessionAfterDiscoveryTimeout()``) reads it here.
    public let searchGiveUpSeconds: TimeInterval

    /// How long a request to join waits for this person's answer before it is declined, in seconds.
    public let joinRequestSeconds: TimeInterval

    /// Settings.
    ///
    /// - Parameters:
    ///   - policy: How each connection behaves.
    ///   - searchGiveUpSeconds: How long an empty session searches, kept inside ``waitSeconds``.
    ///   - joinRequestSeconds: How long a join request waits, kept inside ``waitSeconds``.
    public init(
        policy: ProximityConnectionPolicy, searchGiveUpSeconds: TimeInterval, joinRequestSeconds: TimeInterval
    ) {
        self.policy = policy
        self.searchGiveUpSeconds = Self.bounded(searchGiveUpSeconds)
        self.joinRequestSeconds = Self.bounded(joinRequestSeconds)
    }

    /// `seconds` inside ``waitSeconds``; a value that is no number is the shortest wait.
    private static func bounded(_ seconds: TimeInterval) -> TimeInterval {
        seconds.isNaN ? waitSeconds.lowerBound : min(max(seconds, waitSeconds.lowerBound), waitSeconds.upperBound)
    }
}
