import Foundation

/// How one connection behaves, in the app's words: what it is called, what lets the other person in, whether a
/// lost link comes back, and how large a message it takes.
///
/// ProximityKit has no kinds of connection of its own. An app that wants several (a hangout, a share, a coach)
/// builds one policy for each and hands it over with the connection: a mesh takes its host's
/// (``ProximityHost/proximityMeshPolicy``), a ``ProximityPairSession`` and a ``ProximityTapRendezvous`` take their
/// profile's (``ProximityPairProfile/policy``), and an app that runs a ``ProximityCoordinator`` itself passes one
/// to ``ProximityCoordinator/begin(role:policy:)``.
///
/// **No field has a default**, so an app never runs under a choice it did not see. Nothing in a policy is sent
/// to the peer as such, and each side runs under its own. Whatever the policy says, a peer is always verified
/// first, a blocked one dropped and a revoked one refused.
public nonisolated struct ProximityConnectionPolicy: Hashable, Sendable {

    /// What lets a verified peer in.
    public enum Confirmation: Hashable, Sendable {
        /// The two phones held near each other, by this side's own measuring. Where neither can measure, or the
        /// person would rather, the on-screen confirm does it
        /// (``ProximityCoordinator/commitManualProximity()``).
        case whenClose(ProximityTapHold)
        /// The person says yes to the peer on screen (``ProximityCoordinator/confirmPeerIdentity()``). With
        /// `rememberedPeersSkip`, one the host's trust policy already trusts
        /// (``ProximityTrustPolicy/isTrustedProximityPeer(signingPublicKey:)``) is let in without being asked.
        case byPerson(rememberedPeersSkip: Bool)
        /// Nothing more: a peer whose identity verified is in. For a connection whose consent was given
        /// elsewhere, as when the person picked the peer from a list. **It lets in anyone the radio reaches**
        /// whom the host neither blocks nor revoked.
        case onceVerified
    }

    /// The most any policy can allow in one inbound message, in bytes (16 MiB): what the transports refuse at.
    public static let inboundCeilingBytes = SealedPayloadFraming.maxInflatedByteCount

    /// The app's own word for this kind of connection, a frozen token: never localized, never sent and never
    /// read back. It is written into the session's pairing-started ``ProximitySessionAudit``, whose message a
    /// host may persist, and reaches the inspector with the policy.
    public let label: String

    /// What lets a verified peer in.
    public let confirmation: Confirmation

    /// Whether a connection that was up and lost its link looks for the peer again.
    public let reconnects: Bool

    /// The largest inbound message the connection takes, in bytes, checked before anything in it is decoded.
    /// A larger one ends the connection. Between zero, which takes nothing, and ``inboundCeilingBytes``.
    public let maximumInboundBytes: Int

    /// A policy.
    ///
    /// - Parameters:
    ///   - label: The app's own frozen word for this kind of connection.
    ///   - confirmation: What lets a verified peer in.
    ///   - reconnects: Whether a lost link is looked for again.
    ///   - maximumInboundBytes: The largest inbound message, cut to ``inboundCeilingBytes``: an app can only
    ///     lower that ceiling. Below zero counts as zero.
    public init(label: String, confirmation: Confirmation, reconnects: Bool, maximumInboundBytes: Int) {
        self.label = label
        self.confirmation = confirmation
        self.reconnects = reconnects
        self.maximumInboundBytes = min(max(maximumInboundBytes, 0), Self.inboundCeilingBytes)
    }

    /// The hold that lets a peer in, or nil when closeness does not decide.
    public var hold: ProximityTapHold? {
        guard case .whenClose(let hold) = confirmation else { return nil }
        return hold
    }

    /// Whether a person answers for each peer. Such a side waits for the person where the others go on by
    /// themselves: it shows an invitation instead of taking it, and stops at the verified identity.
    var asksAPerson: Bool {
        guard case .byPerson = confirmation else { return false }
        return true
    }

    /// Whether a peer the host already trusts is let in without asking.
    var letsRememberedPeersSkip: Bool { confirmation == .byPerson(rememberedPeersSkip: true) }
}
