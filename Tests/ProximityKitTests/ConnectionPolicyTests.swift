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
        // R2: the two answers.
        for yes in [true, false] {
            let (session, link, candidate) = try await waiting(under: .packageCoach)
            #expect(session.answerPairing(yes, to: candidate.id))
            try await settle { link.coordinator.state.debugLabel != "awaitingUserConfirmation" }
            #expect(link.coordinator.state.debugLabel.hasPrefix(yes ? "connected" : "ended"), "answered \(yes)")
            session.stop()
        }
    }

    /// What the peer sends before the answer reaches the app only on a yes, in order, and is thrown away on a no,
    /// a stop and a lost link; one line says which. It is so whether a person or closeness decides.
    @Test(arguments: [0, 1])
    func whatArrivesBeforeTheAnswerWaitsForIt(_ index: Int) async throws {
        let policy = [ProximityConnectionPolicy.packageCoach, .packageMesh][index]
        // R2: four ways it ends.
        for ending in ["yes", "no", "stop", "lost"] {
            let inbox = Inbox()
            let (session, link, candidate) = try await waiting(under: policy, inbox: inbox)
            let capture = PackageAuditCapture(markedOnly: true)
            defer { _ = capture.stop() }
            // R2: two payloads.
            for words in ["one", "two"] { try link.receive(Self.token, Data(words.utf8)) }
            try await settle { link.coordinator.heldPayloadCount + inbox.words.count == 2 }
            #expect(inbox.words.isEmpty && link.coordinator.heldPayloadCount == 2, "\(ending): read before the answer")
            capture.marking {
                switch ending {
                case "yes": session.answerPairing(true, to: candidate.id)
                case "no": session.answerPairing(false, to: candidate.id)
                case "stop": session.stop()
                default: link.transport.simulateDisconnection()
                }
            }
            try await settle { link.coordinator.heldPayloadCount == 0 }
            #expect(inbox.words == (ending == "yes" ? ["one", "two"] : []), "\(ending)")
            let lines = capture.lines(named: "proximity.heldPayloads").map(\.context)
            #expect(lines == [ending == "yes" ? ["delivered": "2", "discarded": "0"] : ["delivered": "0", "discarded": "2"]],
                    "\(ending): \(lines)")
            if ending == "yes" {
                try link.receive(Self.token, Data("three".utf8))
                try await settle { inbox.words.count == 3 }
                #expect(inbox.words.last == "three", "a payload after the answer was kept back")
            }
            session.stop()
        }
    }

    /// A peer nobody said yes to can make this phone keep only so much: eight payloads, and a mebibyte of them
    /// past the first.
    @Test func whatWaitsForAnAnswerIsBounded() async throws {
        let (_, link, _) = try await waiting(under: .packageCoach)
        let envelope = try ProximityIdentityEnvelope.signed(
            identityService: link.remote, senderDisplayName: "Remote", payloadTypeToken: Self.token,
            payloadSummary: PayloadSummary(title: "Test"), payload: Data())
        // R2: two sizes, nine payloads each.
        for (size, kept) in [(1, HeldPeerPayloads.maximumCount), (HeldPeerPayloads.maximumBytes, 1)] {
            var held = HeldPeerPayloads()
            for _ in 0..<9 { held.add(envelope, plaintext: Data(count: size)) }
            #expect(held.items.count == kept, "\(size) bytes each")
            #expect(held.settle(signedBy: link.peerKey).count == kept && held.items.isEmpty)
        }
        var strangers = HeldPeerPayloads()
        strangers.add(envelope, plaintext: Data())
        #expect(strangers.settle(signedBy: Data([1])).isEmpty, "another signer's payload was handed over")
        await link.coordinator.cancel()
    }

    /// Where a verified peer is in already, as a share's is, nothing waits for anyone.
    @Test func aVerifiedPeersPayloadIsReadAtOnceWhereNobodyIsAsked() async throws {
        let inbox = Inbox()
        let session = pairSession(under: .packagePair, inbox: inbox)
        let link = try Link(host: store) { peer, transport, ranging in
            session.makeRetainedConnectionCoordinatorForTesting(peer: peer, transport: transport, ranging: ranging)
        }
        _ = try await link.verified(under: .packagePair, until: "connected")
        try link.receive(Self.token, Data("soup".utf8))
        try await settle { !inbox.words.isEmpty }
        #expect(inbox.words == ["soup"])
        session.stop()
    }

    /// An answer names whom it answers: one for an earlier connection, even the same device's, lets nobody in and
    /// turns nobody away.
    @Test func anAnswerForSomebodyElseDoesNothing() async throws {
        let (session, first, asked) = try await waiting(under: .packageCoach)
        #expect(asked.fingerprint == first.remote.localFingerprint)
        #expect(session.answerPairing(false, to: asked.id))
        try await settle { first.coordinator.state.debugLabel.hasPrefix("ended") }
        session.checkCoordinatorStatesForTesting()
        #expect(session.connectionCountForTesting == 0)

        let (second, now) = try await wait(on: session, under: .packageCoach, handle: first.peer.id)
        #expect(now.id != asked.id && now.fingerprint == second.remote.localFingerprint)
        // R2: both answers.
        for yes in [true, false] { #expect(!session.answerPairing(yes, to: asked.id)) }
        // R2: bounded by 50 turns.
        for _ in 0..<50 { await Task.yield() }
        #expect(second.coordinator.state.debugLabel == "awaitingUserConfirmation", "a late answer reached the next peer")
        #expect(session.answerPairing(true, to: now.id))
        try await settle { second.isConnected }
        #expect(second.isConnected && !session.answerPairing(true, to: now.id), "answered twice")
        session.stop()
    }

    // MARK: - The time to answer

    /// A silent device gets the handshake's time; the person's five minutes start once the peer is verified, and a
    /// second introduction does not start them again.
    @Test func thePersonsTimeStartsOnceThePeerIsVerified() async throws {
        let silent = try Link(host: store, timeoutSeconds: 0.2)
        await silent.coordinator.begin(role: .browser, policy: .packageCoach)
        silent.transport.simulateConnected(peer: silent.peer)
        #expect(silent.coordinator.armedTimeoutSeconds == 0.2)
        try await settle { silent.coordinator.state == .ended(reason: .timeout) }
        #expect(silent.coordinator.state == .ended(reason: .timeout), "a silent device still holds the place")

        // R2: a person's answer, and closeness.
        for (policy, waiting) in [(ProximityConnectionPolicy.packageCoach, "awaitingUserConfirmation"),
                                  (.packageMesh, "awaitingProximityCommit")] {
            let known = try await Link(host: store, timeoutSeconds: 20).verified(under: policy, until: waiting)
            #expect(known.coordinator.armedTimeoutSeconds == 300, "\(waiting)")
            let timer = known.coordinator.timeoutTask, seen = known.statesSinceConnecting.count
            try known.introduce()
            try await settle { known.statesSinceConnecting.count > seen }
            #expect(known.statesSinceConnecting.count > seen && known.coordinator.timeoutTask == timer, "\(waiting)")
            await known.coordinator.cancel()
        }
    }

    /// The pair session and the mesh give the handshake the same time whoever decides: 25 seconds, and the mesh's
    /// 60 outside a join.
    @Test func whoDecidesDoesNotLengthenTheHandshake() throws {
        // R2: two policies.
        for policy in [ProximityConnectionPolicy.packageCoach, .packagePair] {
            let profile = ProximityPairProfile(
                auditArea: "pktest.pair", radio: ProximityNamespace.packageTest.family.radios.pair,
                advertisementMode: "pair", policy: policy)
            let radio = NetworkPairSession(namespace: .packageTest, profile: profile)
            try radio.runWithoutRadiosForTesting()
            let session = ProximityPairSession(host: store, profile: profile, makeRadio: { radio })
            let peer = PeerHandle(id: UUID(), displayHint: "", discoveryInfo: nil, advertisedFingerprint: nil, endpoint: PeerEndpointKey())
            radio.onPeerChannelReady?(radio.channel(for: peer))
            #expect(session.coordinatorsForTesting.map(\.timeoutSeconds) == [25], "\(policy.label)")
            session.stop()

            store.proximityMesh = ProximityMeshSettings(
                policy: policy, searchGiveUpSeconds: 300, joinRequestSeconds: 300, newMeshName: { "test-mesh" })
            let mesh = FakeMeshTransportSession()
            let manager = MeshNetworkManager(store: store, transport: mesh)
            mesh.connect(mesh.makeChannel(named: "near").channel)
            #expect(manager.slots.map(\.coordinator.timeoutSeconds) == [60], "\(policy.label)")
            manager.leaveMesh()
        }
    }

    // MARK: - The rig

    private static let token = "pktest.wave.v1"

    /// What the app was handed.
    @MainActor
    private final class Inbox: ProximityPayloadHandling {
        private(set) var words: [String] = []

        func proximityCoordinator(
            _ coordinator: ProximityCoordinator, didReceive envelope: ProximityIdentityEnvelope, plaintext: Data,
            from peer: ProximityCoordinator.PeerIdentity?
        ) {
            words.append(String(decoding: plaintext, as: UTF8.self))
        }
    }

    private func pairSession(under policy: ProximityConnectionPolicy, inbox: Inbox?) -> ProximityPairSession {
        let session = ProximityPairSession(host: store, profile: ProximityPairProfile(
            auditArea: "pktest.pair", radio: ProximityNamespace.packageTest.family.radios.pair, advertisementMode: "pair",
            policy: policy))
        session.payloadHandler = inbox
        return session
    }

    /// A pair session with one verified peer that waits to be let in, and whom its event says that is.
    private func waiting(
        under policy: ProximityConnectionPolicy, inbox: Inbox? = nil
    ) async throws -> (ProximityPairSession, Link, ProximityPairCandidate) {
        let session = pairSession(under: policy, inbox: inbox)
        let (link, candidate) = try await wait(on: session, under: policy, handle: UUID())
        return (session, link, candidate)
    }

    private func wait(
        on session: ProximityPairSession, under policy: ProximityConnectionPolicy, handle: UUID
    ) async throws -> (Link, ProximityPairCandidate) {
        var asked: [ProximityPairCandidate] = []
        session.onEvent = { if case .confirming(let candidate) = $0 { asked.append(candidate) } }
        let link = try Link(host: store, handle: handle) { peer, transport, ranging in
            session.makeRetainedConnectionCoordinatorForTesting(peer: peer, transport: transport, ranging: ranging)
        }
        _ = try await link.verified(
            under: policy, until: policy.hold == nil ? "awaitingUserConfirmation" : "awaitingProximityCommit")
        session.checkCoordinatorStatesForTesting()
        return (link, try #require(asked.last))
    }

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
            host: PackageTestHost, handle: UUID = UUID(), timeoutSeconds: TimeInterval = 0,
            build: ((PeerHandle, MockMultipeerTransport, MockRangingProvider) -> ProximityCoordinator)? = nil
        ) throws {
            let local = IdentityService(keychainService: "test.policy.local.\(UUID().uuidString)")
            try local.ensureProvisioned()
            try remote.ensureProvisioned()
            trust = PackageTrustPolicy(host: host)
            peer = PeerHandle(
                id: handle, displayHint: "Remote", discoveryInfo: ["v": "1"],
                advertisedFingerprint: remote.localFingerprint, endpoint: PeerEndpointKey())
            let clock = Clock(start)
            self.clock = clock
            coordinator = build?(peer, transport, ranging) ?? ProximityCoordinator(
                identity: local, transport: transport, ranging: ranging, trustPolicy: trust, replayCache: ReplayCache(),
                displayName: "Local", timeoutSeconds: timeoutSeconds, now: { clock.now })
        }
        private let clock: Clock

        /// Begun, connected and introduced, then waited for until it is in `state`.
        func verified(under policy: ProximityConnectionPolicy, until state: String?) async throws -> Link {
            await coordinator.begin(role: .browser, policy: policy)
            transport.simulateConnected(peer: peer)
            try await settle { coordinator.state.debugLabel == "awaitingIdentityIntroduction" }
            try introduce()
            try await settle { coordinator.state.debugLabel == state }
            return self
        }

        func introduce() throws {
            let token = ProximityNamespace.packageTest.family.vocabulary.session.identityIntroduction.payloadType
            try receive(token, JSONEncoder().encode(Introduction()))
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

        var peerKey: Data { remote.localSigningPublicKey }

        func receive(_ token: String, _ payload: Data) throws {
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
