import ProximityKit
import Foundation
import Combine
import simd

@MainActor
final class MockRangingProvider: RangingProvider {

    let isHardwareSupported: Bool

    private let distanceSubject = PassthroughSubject<RangingDistance, Never>()
    private let stateSubject: CurrentValueSubject<RangingState, Never>
    private let removalSubject = PassthroughSubject<RangingPeerRemoval, Never>()

    var distance: AnyPublisher<RangingDistance, Never> { distanceSubject.eraseToAnyPublisher() }
    var state: AnyPublisher<RangingState, Never> { stateSubject.eraseToAnyPublisher() }

    var peerRemovals: AnyPublisher<RangingPeerRemoval, Never> { removalSubject.eraseToAnyPublisher() }

    // Recorded calls
    var startCalled = false
    var stopCalled = false
    var pauseCalls = 0
    var resumeCalls = 0
    var retryCalls = 0
    var lastPeerTokenData: Data?

    init(isHardwareSupported: Bool = true) {
        self.isHardwareSupported = isHardwareSupported
        self.stateSubject = CurrentValueSubject(isHardwareSupported ? .idle : .fallback(rssiOnly: true))
    }

    func start(with peerToken: Data) async throws {
        startCalled = true
        lastPeerTokenData = peerToken
        stateSubject.send(isHardwareSupported ? .running : .fallback(rssiOnly: true))
    }

    func stop() async {
        stopCalled = true
        stateSubject.send(.idle)
    }

    func pause() { pauseCalls += 1 }

    func resume() { resumeCalls += 1 }

    func retryAfterTimeouts() { retryCalls += 1 }

    func myDiscoveryToken() async throws -> Data {
        guard isHardwareSupported else { throw RangingError.hardwareUnsupported }
        return Data(repeating: 0xAB, count: 32)
    }

    // MARK: Simulation helpers

    func simulateDistance(_ meters: Double, direction: simd_float3? = nil) {
        distanceSubject.send(.meters(meters, direction: direction))
    }

    func simulateUnknownDistance() {
        distanceSubject.send(.unknown)
    }

    /// The framework dropped the peer.
    func simulatePeerRemoved(_ removal: RangingPeerRemoval) {
        removalSubject.send(removal)
    }

    func simulateInvalidated(reason: String) {
        stateSubject.send(.invalidated(reason: reason))
    }

    /// The session was suspended (the app left the foreground, or the system took the radio).
    func simulateSuspended() {
        stateSubject.send(.fallback(rssiOnly: false))
    }

    /// The suspension ended and the session runs again.
    func simulateResumed() {
        stateSubject.send(.running)
    }
}
