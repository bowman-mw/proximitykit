#if os(iOS)
import Foundation
import NearbyInteraction
import Combine

// MARK: - NIRangingSession

/// The NearbyInteraction ``RangingProvider``: UWB distance measurement between two devices that have
/// exchanged discovery tokens, the provider a host on iOS hands each connection from
/// ``ProximityHost/makeProximityRangingProvider()`` (Fernlet's app does, a new one per connection).
///
/// **Compiled on iOS only** (the whole file is `#if os(iOS)`, plan step A0.6.3). NearbyInteraction's
/// module ships in the macOS SDK, but every type it declares is unavailable there, so a host on macOS
/// answers ``NoopRangingProvider``. A host that answers this one declares
/// `NSNearbyInteractionUsageDescription`.
///
/// Owns one `NISession` at a time, archiving/unarchiving discovery tokens as `Data` so they can
/// ride the signed identity intro. Publishes distances on `distance` and lifecycle on `state`;
/// unsupported hardware (an iPad has no UWB) immediately reports `.fallback(rssiOnly: true)` so
/// ``ProximityCoordinator`` degrades to manual commit, observably as ``NoopRangingProvider`` does.
/// Throws the protocol-level ``RangingError``. Delegate callbacks arrive nonisolated and extract
/// Sendable values (or transfer the session via `nonisolated(unsafe)`, kept alive to close the
/// address-reuse window) before hopping to the main actor; suspension re-runs the last configuration
/// when it ends. `@MainActor`: all session state lives on the main actor.
@MainActor
public final class NIRangingSession: NSObject, RangingProvider {

    public let isHardwareSupported: Bool

    private var niSession: NISession?
    private var lastConfig: NINearbyPeerConfiguration?
    /// Whether ``pause()`` put the session down.
    private var isPaused = false
    /// Whether a peer that timed out is run against again: after a ``resume()`` or a ``retryAfterTimeouts()``.
    private var rerunsAfterTimeout = false
    /// Whether the framework has the session suspended, when it must not be run.
    private var isSuspended = false
    private let distanceSubject = PassthroughSubject<RangingDistance, Never>()
    private let stateSubject = CurrentValueSubject<RangingState, Never>(.idle)
    private let removalSubject = PassthroughSubject<RangingPeerRemoval, Never>()

    public var distance: AnyPublisher<RangingDistance, Never> { distanceSubject.eraseToAnyPublisher() }
    public var state: AnyPublisher<RangingState, Never> { stateSubject.eraseToAnyPublisher() }
    public var peerRemovals: AnyPublisher<RangingPeerRemoval, Never> { removalSubject.eraseToAnyPublisher() }

    public init(isHardwareSupported: Bool? = nil) {
        if let override = isHardwareSupported {
            self.isHardwareSupported = override
        } else if #available(iOS 16.0, *) {
            self.isHardwareSupported = NISession.deviceCapabilities.supportsPreciseDistanceMeasurement
        } else {
            self.isHardwareSupported = NISession.isSupported
        }
        super.init()
        if !self.isHardwareSupported {
            stateSubject.send(.fallback(rssiOnly: true))
        }
    }

    public func myDiscoveryToken() async throws -> Data {
        guard isHardwareSupported else { throw RangingError.hardwareUnsupported }
        let session = getOrCreateSession()
        // NISession.discoveryToken can be nil briefly after init; wait one tick for it to populate.
        if session.discoveryToken == nil {
            // This function throws, so cancellation propagates instead of being swallowed (R7):
            // a cancelled handshake must not go on to archive a token for a session nobody awaits.
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        guard let token = session.discoveryToken else { throw RangingError.tokenUnavailable }
        return try NSKeyedArchiver.archivedData(withRootObject: token, requiringSecureCoding: true)
    }

    public func start(with peerTokenData: Data) async throws {
        guard isHardwareSupported else {
            stateSubject.send(.fallback(rssiOnly: true))
            return
        }
        guard let peerToken = try? NSKeyedUnarchiver.unarchivedObject(ofClass: NIDiscoveryToken.self, from: peerTokenData) else {
            throw RangingError.invalidPeerToken
        }
        let session = getOrCreateSession()
        let config = NINearbyPeerConfiguration(peerToken: peerToken)
        lastConfig = config
        isPaused = false
        session.run(config)
        stateSubject.send(.running)
    }

    /// Pauses the `NISession`: it keeps its discovery token, so ``resume()`` can run it against the same peer.
    public func pause() {
        guard let niSession, lastConfig != nil, !isPaused else { return }
        isPaused = true
        niSession.pause()
        stateSubject.send(.idle)
    }

    /// Runs the paused session again with the configuration it had.
    public func resume() {
        guard isPaused else { return }
        isPaused = false
        guard let niSession, let lastConfig else { return }
        rerunsAfterTimeout = true
        niSession.run(lastConfig)
        stateSubject.send(.running)
    }

    /// Runs the same configuration again each time the peer times out, as Apple's documentation suggests for a peer that
    /// may come back within range.
    public func retryAfterTimeouts() { rerunsAfterTimeout = true }

    public func stop() async {
        isPaused = false
        isSuspended = false
        rerunsAfterTimeout = false
        niSession?.invalidate()
        niSession = nil
        stateSubject.send(.idle)
    }

    private func getOrCreateSession() -> NISession {
        if let existing = niSession { return existing }
        let session = NISession()
        session.delegate = self
        niSession = session
        return session
    }
}

// MARK: - NISessionDelegate

extension NIRangingSession: NISessionDelegate {
    nonisolated public func session(_ session: NISession, didUpdate nearbyObjects: [NINearbyObject]) {
        // Extract the Sendable values BEFORE the @MainActor hop: [NINearbyObject] is
        // non-Sendable, so capturing it into the Task is a Swift 6 `sending` error.
        // distance (Float?) and direction (simd_float3?) are both Sendable.
        guard let first = nearbyObjects.first else { return }
        let distance = first.distance
        let direction = first.direction
        Task { @MainActor [weak self] in
            guard let self else { return }
            if let distance {
                self.distanceSubject.send(.meters(max(0, Double(distance)), direction: direction))
            } else {
                self.distanceSubject.send(.unknown)
            }
        }
    }

    nonisolated public func session(_ session: NISession, didInvalidateWith error: Error) {
        // Transfer the NISession itself across the @MainActor hop via nonisolated(unsafe) and compare
        // by identity (===) after the hop — the established ProximityKit pattern for non-Sendable
        // framework objects (the retired MeshMultipeerSession set it). Capturing the OBJECT (not just an
        // ObjectIdentifier) keeps it ALIVE until the comparison runs, closing the address-reuse window:
        // with only the identifier captured, the invalidated session could deallocate and a freshly
        // created session be allocated at the same address before the Task runs, aliasing the
        // identifiers and nulling the LIVE `niSession`.
        nonisolated(unsafe) let invalidatedSession = session
        // The code beside the text: the text is localized and several codes read alike.
        let reason = "code \((error as NSError).code): \(error.localizedDescription)"
        Task { @MainActor [weak self] in
            guard let self else { return }
            if self.niSession === invalidatedSession {
                self.niSession = nil
                self.isSuspended = false
            }
            self.stateSubject.send(.invalidated(reason: reason))
        }
    }

    /// The framework dropped the peer. A timeout is run against again after a ``resume()`` (the two ends run again a
    /// moment apart, and the first one up can time the other out) or where the owner asked with
    /// ``retryAfterTimeouts()``; any other link behaves as it always has. Never while suspended: the end of the
    /// suspension runs the session, and the framework refuses it sooner.
    nonisolated public func session(
        _ session: NISession, didRemove nearbyObjects: [NINearbyObject], reason: NINearbyObject.RemovalReason
    ) {
        let removal: RangingPeerRemoval
        switch reason {
        case .timeout: removal = .timedOut
        case .peerEnded: removal = .peerEnded
        @unknown default: removal = .unknown
        }
        nonisolated(unsafe) let removingSession = session
        Task { @MainActor [weak self] in
            guard let self, let niSession = self.niSession, niSession === removingSession else { return }
            self.removalSubject.send(removal)
            guard removal == .timedOut, self.rerunsAfterTimeout, !self.isPaused, !self.isSuspended,
                  let config = self.lastConfig else { return }
            niSession.run(config)
        }
    }

    nonisolated public func sessionWasSuspended(_ session: NISession) {
        Task { @MainActor [weak self] in
            self?.isSuspended = true
            self?.stateSubject.send(.fallback(rssiOnly: false))
        }
    }

    nonisolated public func sessionSuspensionEnded(_ session: NISession) {
        Task { @MainActor [weak self] in
            self?.isSuspended = false
            // A paused session stays paused: ``resume()`` runs it when the distance is wanted.
            guard let self, !self.isPaused, let config = self.lastConfig, let niSession = self.niSession else { return }
            niSession.run(config)
            self.stateSubject.send(.running)
        }
    }
}
#endif
