import Foundation

/// Something that went wrong inside a mesh session and that the person may want told, as a reason and never as a
/// sentence: the app words it, in its own language (``MeshNetworkManager/meshProblem``).
///
/// `CaseIterable`, so an app's switch is exhaustive and its test covers every case. No raw value: nothing writes one
/// of these down or sends it.
public nonisolated enum MeshSessionProblem: CaseIterable, Equatable, Sendable {
    /// Somebody this person let in could not be let in: the grant could not be signed, or not be made durable. They
    /// may ask again.
    case joinerNotLetIn
    /// This device made the session's next key and could not open its own copy. It is joining again by itself.
    case newKeyNotStarted
    /// The session's next key was made for others and not for this device: it was removed, had left, or was missed.
    /// It is asking to join again.
    case leftOutOfNewKey
    /// The session's next key arrived and could not be opened. It is asking to join again.
    case newKeyNotOpened
    /// The app's namespace runs no mesh (``ProximityNamespace/Family/hasMesh``), so none can be started or
    /// joined. A mistake in the app, not in the room: the app shows no mesh screen.
    case namespaceHasNoMesh
}
