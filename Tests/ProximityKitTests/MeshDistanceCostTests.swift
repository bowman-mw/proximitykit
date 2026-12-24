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
                    transport: MockMultipeerTransport(), ranging: MockRangingProvider(), tapRule: .packageTest, inspector: nil,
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

    // MARK: - The host's rule

    /// The friend gate commits on the rule the connection was built with: inside its distance, for its hold.
    @Test func theFriendGateHoldsForTheHostsDistanceAndTime() async throws {
        let wide = try await Link(connect: ProximityTapHold(distanceMeters: 0.6, seconds: 1.9))
        for step in 0..<19 { try await wide.read(0.5, at: Double(step) / 10) }
        #expect(!wide.isConnected, "1.8 seconds connected a hold of 1.9")
        try await wide.read(0.5, at: 1.95)
        try await until { wide.isConnected }
        #expect(wide.isConnected, "the host's own distance and hold did not connect")

        let narrow = try await Link(connect: ProximityTapHold(distanceMeters: 0.1, seconds: 0.5))
        for step in 0..<30 { try await narrow.read(0.2, at: Double(step) / 10) }
        #expect(!narrow.isConnected, "20 cm connected a host that asks for 10")
    }

    /// The trainer mode's tap reads its own hold, not the connect one.
    @Test func theTrainerTapReadsItsOwnHold() async throws {
        let link = try await Link(
            connect: ProximityTapHold(distanceMeters: 0.5, seconds: 0.5),
            trainerTap: ProximityTapHold(distanceMeters: 0.1, seconds: 1.5), trainer: true)
        for step in 0..<20 { try await link.read(0.3, at: Double(step) / 10) }
        #expect(link.awaitsTap, "the connect distance answered for the trainer tap")
        for step in 20..<35 { try await link.read(0.05, at: Double(step) / 10) }
        #expect(link.awaitsTap, "1.4 seconds were a tap of 1.5")
        try await link.read(0.05, at: 3.55)
        try await until { !link.awaitsTap }
        #expect(!link.awaitsTap, "the trainer tap's own hold was never met")
    }

    /// **The closeness evidence is ProximityKit's fixed three seconds, whatever hold a host asks for.** With the
    /// longest hold, a peer that has connected carries this phone along only while its own reading, inside its
    /// own distance, is no older than that; and the hold is bounded below it, so the window never has to grow.
    @Test func theLongestHoldDoesNotStretchTheClosenessEvidence() async throws {
        let window = ProximityCoordinator.peerHeartbeatCommitEvidenceWindow
        #expect(window == 3 && ProximityTapHold.maximumSeconds <= window - 1)
        let longest = ProximityTapHold(distanceMeters: 0.25, seconds: ProximityTapHold.maximumSeconds)

        let stale = try await Link(connect: longest)
        try await stale.read(0.2, at: 0)
        stale.clock.seconds = 3.1
        try stale.receivePing()
        try await until { stale.coordinator.peerHasCommitted }
        #expect(!stale.isConnected, "a reading over three seconds old stood in for being close")

        let fresh = try await Link(connect: longest)
        try await fresh.read(0.2, at: 0)
        fresh.clock.seconds = 2.9
        try fresh.receivePing()
        try await until { fresh.isConnected }
        #expect(fresh.isConnected, "a reading under three seconds old did not ratify the peer's commit")

        let alone = try await Link(connect: longest)
        for step in 0..<20 { try await alone.read(0.2, at: Double(step) / 10) }
        #expect(!alone.isConnected, "1.9 seconds connected a hold of two")
        try await alone.read(0.2, at: 2.05)
        try await until { alone.isConnected }
        #expect(alone.isConnected, "the longest hold can never be met")
    }

    /// **Two phones with different rules.** The other phone's rule was met and it says so; this one's was not,
    /// so this one stays at its gate until its own ranging reads the peer inside its own distance.
    @Test func aPeerWithAWiderRuleDoesNotConnectANarrowerPhone() async throws {
        let link = try await Link(connect: ProximityTapHold(distanceMeters: 0.1, seconds: 1))
        for step in 0..<15 { try await link.read(0.2, at: Double(step) / 10) }
        try link.receivePing()
        try await until { link.coordinator.peerHasCommitted }
        #expect(!link.isConnected, "the peer's wider distance connected this phone")
        try await link.read(0.05, at: 1.6)
        try link.receivePing()
        try await until { link.isConnected }
        #expect(link.isConnected, "both rules were met and the phones did not connect")
    }

    /// Both managers read the host's rule once for each connection they build, as they build it.
    @Test func aConnectionReadsItsHostsRuleOnce() throws {
        let manager = MeshNetworkManager(store: store, transport: FakeMeshTransportSession())
        let profile = ProximityPairProfile(
            auditArea: "tapRuleTest", radio: ProximityNamespace.packageTest.family.radios.pair, advertisementMode: "rule")
        let session = ProximityPairSession(host: store, profile: profile)
        #expect(store.tapRuleReads == 0, "the rule was read before there was a connection")
        // R2: the two connections of each manager.
        for index in 1...2 {
            let peer = PeerHandle(id: UUID(), displayHint: "Peer", discoveryInfo: nil, advertisedFingerprint: nil)
            _ = manager.makeRetainedSlotCoordinatorForTesting(
                peer: peer, transport: MockMultipeerTransport(), ranging: MockRangingProvider())
            #expect(store.tapRuleReads == index * 2 - 1, "a mesh connection read the rule more than once")
            _ = session.makeRetainedConnectionCoordinatorForTesting(
                peer: peer, transport: MockMultipeerTransport(), ranging: MockRangingProvider())
            #expect(store.tapRuleReads == index * 2, "a pairing read the rule more than once")
        }
    }

    // MARK: - The rig

    /// A clock a cell moves: seconds after a fixed instant.
    @MainActor
    private final class Clock {
        let start = Date()
        var seconds = 0.0
        var now: Date { start.addingTimeInterval(seconds) }
    }

    /// A coordinator brought to its friend-mode proximity gate by a peer with Ultra Wideband.
    @MainActor
    private final class Link {
        let transport = MockMultipeerTransport()
        let ranging = MockRangingProvider()
        let remote = IdentityService(keychainService: "test.distance-cost.remote.\(UUID().uuidString)")
        let clock = Clock()
        let coordinator: ProximityCoordinator
        let peer: PeerHandle

        var isConnected: Bool { if case .connected = coordinator.state { true } else { false } }
        var awaitsTap: Bool { if case .awaitingTapConfirmation = coordinator.state { true } else { false } }

        private struct Introduction: Encodable {
            let rangingMode = "uwb"
            let discoveryToken = Data([1, 2, 3])
        }

        private struct Ping: Encodable {
            let kind = "ping"
            let heartbeatID = UUID()
            let sentAt = Date()
        }

        /// - Parameters:
        ///   - trainer: Stops at the trainer mode's tap gate instead of the friend one.
        init(
            connect: ProximityTapHold = ProximityTapRule.packageTest.connect,
            trainerTap: ProximityTapHold = ProximityTapRule.packageTest.trainerTap, trainer: Bool = false
        ) async throws {
            let local = IdentityService(keychainService: "test.distance-cost.local.\(UUID().uuidString)")
            try local.ensureProvisioned()
            try remote.ensureProvisioned()
            coordinator = ProximityCoordinator(
                identity: local, transport: transport, ranging: ranging,
                tapRule: ProximityTapRule(connect: connect, trainerTap: trainerTap), inspector: nil,
                replayCache: ReplayCache(), foregroundAnchor: nil, displayName: "Local", timeoutSeconds: 0,
                now: { [clock] in clock.now }
            )
            peer = PeerHandle(
                id: UUID(), displayHint: "Remote", discoveryInfo: ["v": "1"],
                advertisedFingerprint: remote.localFingerprint, endpoint: PeerEndpointKey()
            )
            await coordinator.begin(role: .browser, mode: trainer ? .trainer : .friend)
            guard !trainer else {
                transport.simulateConnecting(peer: peer)
                try await until { awaitsTap }
                return
            }
            transport.simulateConnected(peer: peer)
            try await until { if case .awaitingIdentityIntroduction = coordinator.state { true } else { false } }
            let token = ProximityNamespace.packageTest.family.vocabulary.session.identityIntroduction.payloadType
            try receive(token, JSONEncoder().encode(Introduction()))
            try await until { if case .awaitingProximityCommit = coordinator.state { true } else { false } }
        }

        func seat(in manager: MeshNetworkManager, kind: SlotKind = .active) {
            manager.addSlotForTesting(coordinator: coordinator, peer: peer, fingerprint: remote.localFingerprint, kind: kind)
        }

        /// One reading, taken `seconds` after the start, and waited for: each crosses a main-actor hop.
        func read(_ meters: Double, at seconds: Double) async throws {
            clock.seconds = seconds
            readings += 1
            // A hair apart, so the reading waited for is this one.
            let reading = meters + Double(readings) * 1e-6
            ranging.simulateDistance(reading)
            try await until { coordinator.lastKnownDistance == .meters(reading, direction: nil) }
        }
        private var readings = 0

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
