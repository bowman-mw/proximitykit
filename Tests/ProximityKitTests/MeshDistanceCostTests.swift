// MeshDistanceCostTests.swift
// ProximityKitTests
//
// 0.3.1: what a distance reading costs a hangout (an owner's two-phone report, 2026-12-17: the host app
// stuttered and the phone warmed within seconds, most of all in a hangout).
//
// 1. **A reading writes nothing a view reads.** Readings go to each slot's own box, so `slots`, and everything
//    derived from it, is untouched until a rank really changes.
// 2. **Ranging rests once both ends have linked** and distance decides nothing, and runs again when it does.
//
// Real coordinators over a mock transport and a mock ranging provider: no radio and no Nearby Interaction.

import Foundation
import Observation
@testable import ProximityKit
import Testing

@MainActor
@Suite(.serialized)
struct MeshDistanceCostTests {

    /// The bundle's in-memory keychain, read as each cell's suite instance is built.
    let keychain = PackageTestEnvironment.keychain
    let store = PackageTestHost(installBinding: PackageSwitchableInstallBinding())

    // MARK: - Readings

    @Test func aReadingIsTakenWithoutWritingTheObservedSlots() async throws {
        let manager = MeshNetworkManager(store: store, transport: FakeMeshTransportSession())
        let link = try await Link()
        link.seat(in: manager)
        link.ranging.simulateDistance(0.4)
        try await until { link.coordinator.lastKnownDistance == .meters(0.4, direction: nil) }

        let redraws = Counter()
        withObservationTracking {
            _ = manager.hasCommittedPeer
            _ = manager.sessionParticipants
        } onChange: { redraws.add() }
        // R2: one more reading than it takes to settle.
        for _ in 0..<6 { manager.updateDistanceSamples() }

        #expect(redraws.value == 0, "a reading redrew a view that reads the slot list")
        let settled = try #require(manager.slots.first?.distanceTrack.stableMeters, "the readings were not taken")
        #expect(abs(settled - 0.4) < 0.001, "the settled distance is \(settled)")
    }

    @Test func aCloserPeerStillTakesAnActiveSeat() async throws {
        let manager = MeshNetworkManager(store: store, transport: FakeMeshTransportSession())
        // R2: the three active seats.
        for meters in [1.0, 2.0, 3.0] {
            manager.addSlotForTesting(
                coordinator: ProximityCoordinator(
                    identity: IdentityService(keychainService: "test.distance-cost.seat.\(UUID().uuidString)"),
                    transport: MockMultipeerTransport(), ranging: MockRangingProvider(), inspector: nil,
                    replayCache: ReplayCache(), foregroundAnchor: nil, displayName: "Local", timeoutSeconds: 0
                ),
                peer: PeerHandle(
                    id: UUID(), displayHint: "Seat", discoveryInfo: ["v": "1"],
                    advertisedFingerprint: "fp-\(meters)", endpoint: PeerEndpointKey()
                ),
                fingerprint: "fp-\(meters)", stableDistanceMeters: meters
            )
        }
        let link = try await Link()
        link.seat(in: manager, kind: .lightweight)
        link.ranging.simulateDistance(0.4)
        try await until { link.coordinator.lastKnownDistance == .meters(0.4, direction: nil) }
        // R2: the readings it takes to settle.
        for _ in 0..<5 { manager.updateDistanceSamples() }

        #expect(manager.slots.first { $0.id == link.peer.id }?.kind == .active, "the closest peer is active")
        #expect(manager.slots.first { $0.fingerprint == "fp-3.0" }?.kind == .lightweight, "the farthest gave up its seat")
    }

    // MARK: - Resting

    @Test func rangingRestsOnlyOnceBothEndsHaveCommitted() async throws {
        let link = try await Link()
        link.coordinator.setRangingResting(true)
        #expect(link.ranging.pauseCalls == 0, "a link at its proximity gate needs its distance")

        await link.coordinator.commitManualProximity()
        link.coordinator.setRangingResting(true)
        #expect(link.ranging.pauseCalls == 0, "the peer may still be at its own gate, reading this ranging")

        try link.receivePing()
        try await until { link.coordinator.peerHasCommitted }
        link.coordinator.setRangingResting(true)
        link.coordinator.setRangingResting(true)
        #expect(link.ranging.pauseCalls == 1, "both have linked: it rests, once")
        #expect(!link.ranging.stopCalled, "and is paused, not ended")

        link.coordinator.setRangingResting(false)
        #expect(link.ranging.resumeCalls == 1, "and it runs again when the distance is wanted")
    }

    @Test func aSmallHangoutRestsItsRangingAndACrowdedOneMeasures() async throws {
        let manager = MeshNetworkManager(store: store, transport: FakeMeshTransportSession())
        let link = try await Link()
        link.seat(in: manager)
        await link.coordinator.commitManualProximity()
        try link.receivePing()
        try await until { link.coordinator.peerHasCommitted }

        manager.currentMesh = mesh(memberCount: 4)
        manager.updateRangingNeed()
        #expect(link.coordinator.rangingIsResting, "with three others or fewer everybody is active and nobody is dropped")

        manager.currentMesh = mesh(memberCount: 5)
        manager.updateRangingNeed()
        #expect(!link.coordinator.rangingIsResting, "with four others distance ranks the seats, on every phone")
        #expect(link.ranging.pauseCalls == 1 && link.ranging.resumeCalls == 1)
    }

    // MARK: - The rig

    /// A coordinator brought to its friend-mode proximity gate by a peer with Ultra Wideband.
    @MainActor
    private final class Link {
        let transport = MockMultipeerTransport()
        let ranging = MockRangingProvider()
        let remote = IdentityService(keychainService: "test.distance-cost.remote.\(UUID().uuidString)")
        let coordinator: ProximityCoordinator
        let peer: PeerHandle

        private struct Introduction: Encodable {
            let rangingMode = "uwb"
            let discoveryToken = Data([1, 2, 3])
        }

        private struct Ping: Encodable {
            let kind = "ping"
            let heartbeatID = UUID()
            let sentAt = Date()
        }

        init() async throws {
            let local = IdentityService(keychainService: "test.distance-cost.local.\(UUID().uuidString)")
            try local.ensureProvisioned()
            try remote.ensureProvisioned()
            coordinator = ProximityCoordinator(
                identity: local, transport: transport, ranging: ranging, inspector: nil,
                replayCache: ReplayCache(), foregroundAnchor: nil, displayName: "Local", timeoutSeconds: 0
            )
            peer = PeerHandle(
                id: UUID(), displayHint: "Remote", discoveryInfo: ["v": "1"],
                advertisedFingerprint: remote.localFingerprint, endpoint: PeerEndpointKey()
            )
            await coordinator.begin(role: .browser, mode: .friend)
            transport.simulateConnected(peer: peer)
            try await until { if case .awaitingIdentityIntroduction = coordinator.state { true } else { false } }
            let token = ProximityNamespace.packageTest.family.vocabulary.session.identityIntroduction.payloadType
            try receive(token, JSONEncoder().encode(Introduction()))
            try await until { if case .awaitingProximityCommit = coordinator.state { true } else { false } }
        }

        func seat(in manager: MeshNetworkManager, kind: SlotKind = .active) {
            manager.addSlotForTesting(coordinator: coordinator, peer: peer, fingerprint: remote.localFingerprint, kind: kind)
        }

        func receivePing() throws {
            let token = ProximityNamespace.packageTest.family.vocabulary.session.heartbeat.payloadType
            try receive(token, JSONEncoder().encode(Ping()))
        }

        private func receive(_ token: String, _ payload: Data) throws {
            let envelope = try ProximityIdentityEnvelope.signed(
                identityService: remote, senderDisplayName: "Remote", payloadTypeToken: token,
                payloadSummary: PayloadSummary(title: "Test"), payload: payload
            )
            transport.simulateInboundData(try JSONEncoder().encode(envelope), from: peer)
        }
    }

    private func mesh(memberCount: Int) -> MeshDescriptor {
        let now = Date()
        let members = (0..<memberCount).map { index in
            MeshMember(
                fingerprint: "fp-member-\(index)", displayName: "Member \(index)",
                signingPublicKey: Data(repeating: UInt8(index), count: 32),
                keyAgreementPublicKey: Data(repeating: UInt8(index), count: 32), joinedAt: now
            )
        }
        return MeshDescriptor(
            meshID: UUID(), name: "Distance Meadow", mode: .open, members: members, nameSetAt: now,
            nameSetBy: "fp-member-0", modeSetAt: now, modeSetBy: "fp-member-0", createdAt: now
        )
    }
}

/// Counts observation's change calls, which arrive on no actor.
private nonisolated final class Counter: @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0
    var value: Int { lock.withLock { count } }
    func add() { lock.withLock { count += 1 } }
}

/// Polls until `done`, for the coordinator's unstructured hops; a wait that runs out leaves the check to fail.
@MainActor
private func until(_ done: () -> Bool) async throws {
    // R2: bounded by 400 polls.
    for _ in 0..<400 where !done() { try await Task.sleep(for: .milliseconds(5)) }
}
