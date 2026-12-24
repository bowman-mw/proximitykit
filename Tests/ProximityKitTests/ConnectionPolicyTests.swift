// ConnectionPolicyTests.swift
// ProximityKitTests
//
// 0.5.0: a connection has no kinds, only the policy its app hands it. The two session modes of 0.4.x and the pair
// session are three such policies here, and one table holds each to what it did before: what it writes in its audit
// and its record, what it does with an invitation, a verified peer, a near peer, a person's yes, a remembered peer,
// a large message and a lost link.
//
// Real coordinators over a mock transport and a mock ranging provider: no radio and no Nearby Interaction.

import Foundation
@testable import ProximityKit
import Testing

@MainActor
@Suite(.serialized)
struct ConnectionPolicyTests {

    /// The bundle's in-memory keychain, read as each cell's suite instance is built.
    let keychain = PackageTestEnvironment.keychain
    let store = PackageTestHost(installBinding: PackageSwitchableInstallBinding())

    /// What one policy does, as 0.4.x's mode of that name did it.
    struct Row: Sendable {
        let name: String
        let policy: ProximityConnectionPolicy
        /// The pairing-started audit, whose message a host may keep.
        let started: String
        /// The `role` a transport that advertises for itself is handed, as advertiser and as browser.
        let roles: [String]
        /// The states from the connection to the last one nobody and nothing outside moves it from.
        let states: [String]
        /// Whether holding the phones together, the on-screen commit and the person's yes let the peer in.
        let closenessConnects: Bool
        let peerCommitCarries: Bool
        /// Whether a heartbeat goes out at once when it connects.
        let pingsAtOnce: Bool
        /// Whether a peer the host trusts is let in unasked.
        let rememberedSkips: Bool
        let reconnects: Bool
        let largest: Int
    }

    nonisolated static let mebibyte = 1024 * 1024

    nonisolated static let rows = [
        Row(name: "mesh", policy: .packageMesh, started: "Pairing started as browser in friend mode",
            roles: ["peer", "peer"], states: ["awaitingIdentityIntroduction", "awaitingProximityCommit"],
            closenessConnects: true, peerCommitCarries: true, pingsAtOnce: true, rememberedSkips: false,
            reconnects: true, largest: 16 * mebibyte),
        Row(name: "pair", policy: .packagePair, started: "Pairing started as browser in friend mode",
            roles: ["peer", "peer"], states: ["awaitingIdentityIntroduction", "awaitingProximityCommit", "connected"],
            closenessConnects: true, peerCommitCarries: true, pingsAtOnce: true, rememberedSkips: true,
            reconnects: true, largest: 16 * mebibyte),
        Row(name: "coach", policy: .packageCoach, started: "Pairing started as browser in trainer mode",
            roles: ["trainer", "client"],
            states: ["awaitingTapConfirmation", "awaitingIdentityIntroduction", "awaitingUserConfirmation"],
            closenessConnects: false, peerCommitCarries: false, pingsAtOnce: false, rememberedSkips: true,
            reconnects: false, largest: 4 * mebibyte)
    ]

    // MARK: - The table

    @Test(arguments: [0, 1, 2])
    func whatItWritesAndAdvertises(_ index: Int) async throws {
        let row = Self.rows[index]
        let link = try Link(host: store)
        await link.coordinator.begin(role: .browser, policy: row.policy)
        #expect(link.trust.audits.first?.message == row.started, "\(row.name)")
        #expect(row.policy.maximumInboundBytes == row.largest, "\(row.name)")
        await link.coordinator.begin(role: .advertiser, policy: row.policy)
        let asAdvertiser = link.transport.lastDiscoveryInfo?["role"]
        await link.coordinator.beginJoin(policy: row.policy)
        #expect([asAdvertiser, link.transport.lastDiscoveryInfo?["role"]] == row.roles, "\(row.name)")
        await link.coordinator.cancel()
    }

    @Test(arguments: [0, 1, 2])
    func anInvitationIsTakenWhereNobodyIsAsked(_ index: Int) async throws {
        let row = Self.rows[index]
        let link = try Link(host: store)
        await link.coordinator.begin(role: .advertiser, policy: row.policy)
        link.transport.simulateInvite(from: link.peer)
        try await settle { link.coordinator.state.debugLabel != "discovering" }
        let isAsking = if case .pendingInvite = link.coordinator.state { true } else { false }
        #expect(isAsking == (row.name == "coach"), "\(row.name) is \(link.coordinator.state.debugLabel)")
        #expect(link.transport.acceptedInvites.isEmpty == isAsking, "\(row.name)")
        await link.coordinator.cancel()
    }

    @Test(arguments: [0, 1, 2])
    func whatLetsAPeerIn(_ index: Int) async throws {
        let row = Self.rows[index]
        let near = try await Link(host: store).verified(under: row.policy, until: row.states.last)
        #expect(near.statesSinceConnecting == row.states, "\(row.name): \(near.statesSinceConnecting)")
        // Two seconds within 25 cm.
        for step in 0..<20 { try await near.read(0.1, at: Double(step) / 10) }
        try await settle { near.isConnected == row.closenessConnects }
        #expect(near.isConnected == row.closenessConnects, "\(row.name): closeness")
        if row.closenessConnects {
            try await settle { near.sentAHeartbeat == row.pingsAtOnce }
            #expect(near.sentAHeartbeat == row.pingsAtOnce, "\(row.name): the first heartbeat")
        }

        let carried = try await Link(host: store).verified(under: row.policy, until: row.states.last)
        try await carried.read(0.1, at: 0)
        try carried.receivePing()
        try await settle { carried.coordinator.peerHasCommitted }
        try await settle { carried.isConnected == row.peerCommitCarries }
        #expect(carried.isConnected == row.peerCommitCarries, "\(row.name): the peer's commit beside a near reading")

        let asked = try await Link(host: store).verified(under: row.policy, until: row.states.last)
        await asked.coordinator.confirmOnScreen()
        #expect(asked.isConnected, "\(row.name): the on-screen yes")
        if row.name == "coach" {
            #expect(!asked.sentAHeartbeat, "0.4.x's trainer mode sent no heartbeat at once")
        }
        for link in [near, carried, asked] { await link.coordinator.cancel() }
    }

    @Test(arguments: [0, 1, 2])
    func aRememberedPeerIsLetInWhereThePolicySaysSo(_ index: Int) async throws {
        let row = Self.rows[index]
        let link = try Link(host: store)
        store.trustedSigningKeys = [link.remote.localSigningPublicKey]
        _ = try await link.verified(under: row.policy, until: row.rememberedSkips ? "connected" : row.states.last)
        #expect(link.isConnected == row.rememberedSkips, "\(row.name) is \(link.coordinator.state.debugLabel)")
        await link.coordinator.cancel()
    }

    /// A person is asked about a remembered peer too when the policy says nobody skips.
    @Test func aPolicyMayAskAboutEveryPeer() async throws {
        let link = try Link(host: store)
        store.trustedSigningKeys = [link.remote.localSigningPublicKey]
        let policy = ProximityConnectionPolicy(
            label: "always", confirmation: .byPerson(rememberedPeersSkip: false), reconnects: false,
            maximumInboundBytes: Self.mebibyte)
        _ = try await link.verified(under: policy, until: "awaitingUserConfirmation")
        #expect(!link.isConnected && link.trust.audits.first?.message == "Pairing started as browser in always mode")
        await link.coordinator.cancel()
    }

    @Test(arguments: [0, 1, 2])
    func aMessageOverThePolicysSizeEndsItUnread(_ index: Int) async throws {
        let row = Self.rows[index]
        let link = try await Link(host: store).verified(under: row.policy, until: row.states.last)
        link.transport.simulateInboundData(Data(count: row.largest + 1), from: link.peer)
        try await settle { link.coordinator.state == .failed(reason: "oversized inbound payload") }
        #expect(link.coordinator.state == .failed(reason: "oversized inbound payload"), "\(row.name)")
        let message = "Rejected oversized inbound blob (\(row.largest + 1) bytes) before decode"
        #expect(link.trust.audits.contains { $0.kind == .envelopeRejected && $0.message == message }, "\(row.name)")
    }

    @Test(arguments: [0, 1, 2])
    func aLostLinkComesBackWhereThePolicySaysSo(_ index: Int) async throws {
        let row = Self.rows[index]
        let link = try await Link(host: store).verified(under: row.policy, until: row.states.last)
        await link.coordinator.confirmOnScreen()
        link.transport.simulateDisconnection()
        try await settle { !link.isConnected }
        #expect(link.coordinator.state.debugLabel.hasPrefix(row.reconnects ? "discovering" : "ended"), "\(row.name)")
        await link.coordinator.cancel()
    }

    // MARK: - The value

    /// An app can only lower the ceiling, and a size below zero takes nothing.
    @Test func anAppCanOnlyLowerTheCeiling() {
        func bound(_ bytes: Int) -> Int {
            ProximityConnectionPolicy(
                label: "x", confirmation: .onceVerified, reconnects: false, maximumInboundBytes: bytes
            ).maximumInboundBytes
        }
        #expect(ProximityConnectionPolicy.inboundCeilingBytes == 16 * Self.mebibyte)
        #expect([Int.max, 16 * Self.mebibyte + 1, 5, 0, -1, .min].map(bound)
                == [16 * Self.mebibyte, 16 * Self.mebibyte, 5, 0, 0, 0])
        #expect(ProximityConnectionPolicy.packageMesh.hold == .packageTest && ProximityConnectionPolicy.packagePair.hold == nil)
    }

    // MARK: - The pair session

    /// A pair session whose policy asks a person waits for the answer: yes lets the peer in, no ends the pairing.
    @Test func aPairSessionTakesThePersonsAnswer() async throws {
        let profile = ProximityPairProfile(
            auditArea: "pktest.pair", radio: ProximityNamespace.packageTest.family.radios.pair, advertisementMode: "pair",
            policy: .packageCoach)
        // R2: the two answers.
        for yes in [true, false] {
            let session = ProximityPairSession(host: store, profile: profile)
            let link = try Link(host: store) { peer, transport, ranging in
                session.makeRetainedConnectionCoordinatorForTesting(peer: peer, transport: transport, ranging: ranging)
            }
            _ = try await link.verified(under: profile.policy, until: "awaitingUserConfirmation")
            session.answerPairing(yes)
            try await settle { link.coordinator.state.debugLabel != "awaitingUserConfirmation" }
            #expect(link.coordinator.state.debugLabel.hasPrefix(yes ? "connected" : "ended"), "answered \(yes)")
            session.stop()
        }
    }

    // MARK: - The rig

    /// One coordinator, a peer with Ultra Wideband and a clock the cell moves.
    @MainActor
    private final class Link {
        let transport = MockMultipeerTransport()
        let ranging = MockRangingProvider()
        let remote = IdentityService(keychainService: "test.policy.remote.\(UUID().uuidString)")
        let trust: PackageTrustPolicy
        let coordinator: ProximityCoordinator
        let peer: PeerHandle
        private let start = Date()
        private var readings = 0

        private struct Introduction: Encodable {
            let rangingMode = "uwb"
            let discoveryToken = Data([1, 2, 3])
        }

        private struct Ping: Encodable {
            let kind = "ping"
            let heartbeatID = UUID()
            let sentAt = Date()
        }

        var isConnected: Bool { if case .connected = coordinator.state { true } else { false } }

        /// The states since the link came up, from the audits a host keeps.
        var statesSinceConnecting: [String] {
            let states = trust.audits.filter { $0.kind == .stateTransition }.map(\.message)
            return Array(states.drop { $0 != "awaitingTapConfirmation" && $0 != "awaitingIdentityIntroduction" })
        }

        var sentAHeartbeat: Bool {
            let token = ProximityNamespace.packageTest.family.vocabulary.session.heartbeat.payloadType
            return transport.sentData.contains { frame in
                (try? JSONDecoder().decode(ProximityIdentityEnvelope.self, from: frame.0))?.payloadTypeToken == token
            }
        }

        /// - Parameter build: Builds the coordinator another way than by hand.
        init(
            host: PackageTestHost,
            build: ((PeerHandle, MockMultipeerTransport, MockRangingProvider) -> ProximityCoordinator)? = nil
        ) throws {
            let local = IdentityService(keychainService: "test.policy.local.\(UUID().uuidString)")
            try local.ensureProvisioned()
            try remote.ensureProvisioned()
            trust = PackageTrustPolicy(host: host)
            peer = PeerHandle(
                id: UUID(), displayHint: "Remote", discoveryInfo: ["v": "1"],
                advertisedFingerprint: remote.localFingerprint, endpoint: PeerEndpointKey())
            let clock = Clock(start)
            self.clock = clock
            coordinator = build?(peer, transport, ranging) ?? ProximityCoordinator(
                identity: local, transport: transport, ranging: ranging, trustPolicy: trust, replayCache: ReplayCache(),
                displayName: "Local", timeoutSeconds: 0, now: { clock.now })
        }
        private let clock: Clock

        /// Begun, connected and introduced, then waited for until it is in `state`.
        func verified(under policy: ProximityConnectionPolicy, until state: String?) async throws -> Link {
            await coordinator.begin(role: .browser, policy: policy)
            transport.simulateConnected(peer: peer)
            try await settle { coordinator.state.debugLabel == "awaitingIdentityIntroduction" }
            let token = ProximityNamespace.packageTest.family.vocabulary.session.identityIntroduction.payloadType
            try receive(token, JSONEncoder().encode(Introduction()))
            try await settle { coordinator.state.debugLabel == state }
            return self
        }

        /// One reading, taken `seconds` after the start, and waited for: each crosses a main-actor hop.
        func read(_ meters: Double, at seconds: Double) async throws {
            clock.now = start.addingTimeInterval(seconds)
            readings += 1
            // A hair apart, so the reading waited for is this one.
            let reading = meters + Double(readings) * 1e-6
            ranging.simulateDistance(reading)
            try await settle { coordinator.lastKnownDistance == .meters(reading, direction: nil) }
        }

        func receivePing() throws {
            let token = ProximityNamespace.packageTest.family.vocabulary.session.heartbeat.payloadType
            try receive(token, JSONEncoder().encode(Ping()))
        }

        private func receive(_ token: String, _ payload: Data) throws {
            let envelope = try ProximityIdentityEnvelope.signed(
                identityService: remote, senderDisplayName: "Remote", payloadTypeToken: token,
                payloadSummary: PayloadSummary(title: "Test"), payload: payload)
            transport.simulateInboundData(try JSONEncoder().encode(envelope), from: peer)
        }
    }

    /// The instant a coordinator reads, moved by its cell.
    @MainActor
    private final class Clock {
        var now: Date
        init(_ start: Date) { now = start }
    }
}

/// Polls until `done`, for the coordinator's unstructured hops; a wait that runs out leaves the check to fail.
@MainActor
private func settle(_ done: () -> Bool) async throws {
    // R2: two seconds at most.
    for _ in 0..<400 where !done() { try await Task.sleep(for: .milliseconds(5)) }
}
