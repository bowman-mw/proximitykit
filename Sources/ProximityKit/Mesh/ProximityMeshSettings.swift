import Foundation

/// What an app decides about its mesh: how its connections behave, how long it waits for people, and what a mesh is called.
///
/// The app's own choices, stated once (``ProximityHost/proximityMesh``) and read once, when a
/// ``MeshNetworkManager`` is built. **No field has a default.** ProximityKit keeps each wait inside a stated range,
/// because a wait of nothing ends a session as it starts and one of hours keeps radios on for nobody. Only the
/// name is ever sent, and two phones may differ.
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

    /// What a mesh this device starts is called when nobody named it, asked once for each. **Everybody nearby can read
    /// it**, on the open mesh's radio, so it must say nothing about the person: a word or two at random is the usual
    /// answer. Kept to one line of at most ``MeshNetworkManager/maxMeshNameLength`` characters.
    public let newMeshName: @MainActor @Sendable () -> String

    /// Settings.
    ///
    /// - Parameters:
    ///   - policy: How each connection behaves.
    ///   - searchGiveUpSeconds: How long an empty session searches, kept inside ``waitSeconds``.
    ///   - joinRequestSeconds: How long a join request waits, kept inside ``waitSeconds``.
    ///   - newMeshName: What a mesh nobody named is called.
    public init(
        policy: ProximityConnectionPolicy, searchGiveUpSeconds: TimeInterval, joinRequestSeconds: TimeInterval,
        newMeshName: @escaping @MainActor @Sendable () -> String
    ) {
        self.policy = policy
        self.searchGiveUpSeconds = Self.bounded(searchGiveUpSeconds)
        self.joinRequestSeconds = Self.bounded(joinRequestSeconds)
        self.newMeshName = newMeshName
    }

    /// `seconds` inside ``waitSeconds``; a value that is no number is the shortest wait.
    private static func bounded(_ seconds: TimeInterval) -> TimeInterval {
        seconds.isNaN ? waitSeconds.lowerBound : min(max(seconds, waitSeconds.lowerBound), waitSeconds.upperBound)
    }
}
