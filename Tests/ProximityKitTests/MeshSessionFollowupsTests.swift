// MeshSessionFollowupsTests.swift
// ProximityKitTests
//
// 0.2.1: the four follow-ups the Fernlet repository's friends & mesh state-map round (its PR #252)
// left to the package, each of which the host had to work around:
//
// 1. **Search gave up, public.** `sessionSearchGaveUp` is readable, so a host stops inferring it from
//    radios that are down. It rises at door 3 and falls only when a search starts.
// 2. **Ended session, public.** `endedSessionState` mirrors the machine's terminal states, so a host
//    can tell a mesh a record ended (leave quietly) from one whose search gave up (leave signed).
// 3. **Join requests expire in the package.** Each pending request keeps its queue time and is
//    declined unanswered after its host's `joinRequestSeconds`, whoever wrote the queue.
// 4. **Local removal.** `removeLocally(_:)` cuts the live link and bars the person's next
//    introduction here, with no second member's vote; `barredSigningPublicKeys` bars a host-blocked
//    member at the introduction.
//
// No radio runs and nothing sleeps on a wall clock: the expiry is driven through its clock-injected
// door, and the introduction bar is read off the roster the transport asks for.

import Foundation
import Testing
@testable import ProximityKit

@MainActor
@Suite(.serialized)
struct MeshSessionFollowupsTests {

    /// The bundle's in-memory keychain, read as each cell's suite instance is built.
    let keychain = PackageTestEnvironment.keychain
    let store = PackageTestHost(installBinding: PackageSwitchableInstallBinding())

    /// A pinned install identity, so the session context's seal is deterministic.
    private let install = Data(repeating: 0x5C, count: 16)

    // MARK: 1. Search gave up

    /// Door 3 raises the flag; a stand-down and a leave keep it; only the next search lowers it.
    @Test func theSearchGaveUpFlagRisesAtDoorThreeAndFallsOnlyWhenASearchStarts() {
        let manager = MeshNetworkManager(store: store, transport: FakeMeshTransportSession())
        manager.startJoin()
        #expect(!manager.sessionSearchGaveUp, "a fresh search has not given up")

        manager.endSessionAfterDiscoveryTimeout()
        #expect(manager.sessionSearchGaveUp, "the five minutes ran out with nobody committed")
        #expect(!manager.isSearching, "and the search is down")

        manager.stopJoin()
        manager.leaveMesh()
        #expect(manager.sessionSearchGaveUp, "a stand-down or a leave does not unsay it")

        manager.startJoin()
        #expect(!manager.sessionSearchGaveUp, "the next search is a fresh one")
        manager.leaveMesh()
    }

    // MARK: 2. Ended session

    /// Every machine state maps to the public answer: exactly the three terminal states are ended.
    @Test func theEndedStateIsExactlyTheMachinesTerminalStates() {
        for state in MeshSessionState.allCases {
            let ended = MeshSessionEndedState(state)
            #expect((ended != nil) == state.hasEnded, "\(state.rawValue)")
            if let ended { #expect(ended.rawValue == state.rawValue) }
        }
    }

    /// A session past its ceiling reads `expired` while its mesh is held, keeps that answer after the
    /// leave, and a new search clears it.
    @Test func anEndedSessionIsReadablePubliclyUntilTheNextSearch() {
        let manager = MeshNetworkManager(store: store, transport: FakeMeshTransportSession())
        manager.currentMesh = makeMesh(manager, others: [])
        #expect(manager.endedSessionState == nil)

        PackageSwitchableInstallBinding.testOverride.withValue(.identifier(install)) {
            manager.applySessionEvent(.founded)
            #expect(manager.endedSessionState == nil, "a live session has not ended")
            manager.applySessionEvent(.hardDeadlineReached(.localMonotonic))
        }
        #expect(manager.endedSessionState == .expired)
        #expect(manager.currentMesh != nil, "the ended mesh is still held until the host leaves it")
        #expect(!manager.isSessionLive)

        manager.leaveMesh()
        #expect(manager.endedSessionState == .expired, "the answer outlives the leave, as the machine's does")

        manager.startJoin()
        #expect(manager.endedSessionState == nil, "a new session clears it")
        manager.leaveMesh()
    }

    /// The two waits are the app's, inside half a minute to an hour, and the manager keeps to them.
    @Test func theAppSetsHowLongASessionAndARequestWait() throws {
        func waits(_ search: TimeInterval, _ join: TimeInterval) -> [TimeInterval] {
            let settings = ProximityMeshSettings(policy: .packageMesh, searchGiveUpSeconds: search, joinRequestSeconds: join,
                                                 newMeshName: { "" })
            return [settings.searchGiveUpSeconds, settings.joinRequestSeconds]
        }
        #expect(waits(29, 3_601) == [30, 3_600] && waits(.nan, .infinity) == [30, 3_600] && waits(-1, 45) == [30, 45])

        store.proximityMesh = ProximityMeshSettings(policy: .packageMesh, searchGiveUpSeconds: 60, joinRequestSeconds: 40,
                                                    newMeshName: { "" })
        let manager = MeshNetworkManager(store: store, transport: FakeMeshTransportSession())
        let mesh = makeMesh(manager, others: [])
        manager.currentMesh = mesh
        manager.pendingAdmissionRequests = [request(meshID: mesh.meshID, key: 0x01)]
        let queued = try #require(manager.admissionRequestQueuedAt(request(meshID: mesh.meshID, key: 0x01)))
        manager.expireAdmissionRequests(now: queued.addingTimeInterval(39))
        #expect(manager.pendingAdmissionRequests.count == 1)
        manager.expireAdmissionRequests(now: queued.addingTimeInterval(40))
        #expect(manager.pendingAdmissionRequests.isEmpty, "the app's own 40 seconds were not kept")
    }

    /// A mesh nobody named has the app's name, asked for each and kept to one short line; a name given stands.
    @Test func theAppNamesAMeshNobodyNamed() {
        var asked = 0
        store.proximityMesh = ProximityMeshSettings(
            policy: .packageMesh, searchGiveUpSeconds: 300, joinRequestSeconds: 300,
            newMeshName: { asked += 1; return "a\nb " + String(repeating: "c", count: 60) })
        let manager = MeshNetworkManager(store: store, transport: FakeMeshTransportSession())
        manager.startNewMesh()
        let name = manager.currentMesh?.name ?? ""
        #expect(asked == 1 && name.hasPrefix("a") && !name.contains("\n"), "the app's name was not used: \(name)")
        #expect(name.count == min(manager.namespace.installation.peerNames.maxLength, MeshNetworkManager.maxMeshNameLength))
        manager.leaveMesh()
        manager.startNewMesh(name: "ours")
        #expect(manager.currentMesh?.name == "ours" && asked == 1)
        manager.leaveMesh()
    }

    // MARK: 2b. A problem is a reason

    /// A joiner whose admission does not stand is not let in, and the app is handed the reason to word.
    @Test func aGrantThatCannotBeKeptIsAReasonTheAppDismisses() async throws {
        let manager = MeshNetworkManager(store: store, transport: FakeMeshTransportSession())
        let mesh = makeMesh(manager, others: [])
        manager.currentMesh = mesh
        // Another device founded it and never admitted this one, so no admission of this one's stands.
        manager.seedMembershipLedgerForTesting(
            meshID: mesh.meshID, founderSigningPublicKey: Data(repeating: 9, count: 32), ledger: MeshMembershipLedger())
        #expect(manager.meshProblem == nil)
        manager.allowAdmission(request(meshID: mesh.meshID, key: 0x01))
        // R2: two seconds at most.
        for _ in 0..<400 where manager.meshProblem == nil { try await Task.sleep(for: .milliseconds(5)) }
        #expect(manager.meshProblem == .joinerNotLetIn, "an admission that does not stand was granted")
        manager.clearMeshProblem()
        #expect(manager.meshProblem == nil)
    }

    // MARK: 3. Join requests expire

    /// A request is stamped when it appears, survives just short of its lifetime, and is declined at
    /// it; answering, re-asking and leaving each reset its clock.
    @Test func aJoinRequestNobodyAnswersIsDeclinedAfterItsLifetime() throws {
        let manager = MeshNetworkManager(store: store, transport: FakeMeshTransportSession())
        let mesh = makeMesh(manager, others: [])
        manager.currentMesh = mesh
        let first = request(meshID: mesh.meshID, key: 0x01)
        let second = request(meshID: mesh.meshID, key: 0x02)

        let before = Date()
        manager.pendingAdmissionRequests = [first]
        let queuedAt = try #require(manager.admissionRequestQueuedAt(first))
        #expect(queuedAt >= before, "stamped when it appeared")
        #expect(manager.admissionRequestExpiresAt(first) == queuedAt.addingTimeInterval(300))
        #expect(manager.admissionRequestQueuedAt(second) == nil, "a request not in the queue has no time")

        manager.pendingAdmissionRequests.append(second)
        let secondQueuedAt = try #require(manager.admissionRequestQueuedAt(second))
        #expect(manager.admissionRequestQueuedAt(first) == queuedAt, "a later write does not restamp the first")

        manager.expireAdmissionRequests(now: queuedAt.addingTimeInterval(299))
        #expect(manager.pendingAdmissionRequests.count == 2, "a second early, nothing is declined")

        manager.expireAdmissionRequests(now: queuedAt.addingTimeInterval(300))
        let keys = manager.pendingAdmissionRequests.map(\.requesterSigningPublicKey)
        #expect(!keys.contains(first.requesterSigningPublicKey), "the first is declined at its lifetime")
        #expect(keys.contains(second.requesterSigningPublicKey) == (secondQueuedAt > queuedAt),
                "and a younger one stays")
        #expect(manager.admissionRequestQueuedAt(first) == nil, "and its time is forgotten")

        manager.pendingAdmissionRequests.append(first)
        let reasked = try #require(manager.admissionRequestQueuedAt(first))
        #expect(reasked > queuedAt, "asking again starts a fresh clock")

        manager.declineAdmission(first)
        #expect(manager.admissionRequestQueuedAt(first) == nil, "an answer forgets the time")

        manager.leaveMesh()
        #expect(manager.pendingAdmissionRequests.isEmpty)
        #expect(manager.admissionRequestQueuedAt(second) == nil, "leaving the mesh forgets every time")
    }

    // MARK: 4. Local removal

    /// The local half of a block: the live slot goes, the person leaves the participants and the
    /// roster, their next introduction is refused here, and a new session forgets the bar.
    @Test func removingAMemberLocallyCutsTheLinkAndBarsTheirNextIntroduction() throws {
        let manager = MeshNetworkManager(store: store, transport: FakeMeshTransportSession())
        let (blocked, blockedID) = try makeIdentity()
        defer { ProximityKeychainItem.deleteAll(service: blockedID) }
        let (other, otherID) = try makeIdentity()
        defer { ProximityKeychainItem.deleteAll(service: otherID) }
        manager.currentMesh = makeMesh(manager, others: [blocked, other])
        attachSlot(to: manager, fingerprint: blocked.localFingerprint)
        attachSlot(to: manager, fingerprint: other.localFingerprint)
        let participant = try #require(
            manager.sessionParticipants.first { $0.fingerprint == blocked.localFingerprint }
        )
        #expect(manager.roster.verdict(for: blocked.localSigningPublicKey) == .member, "premise: a member")

        manager.removeLocally(participant)

        #expect(!manager.slots.contains { $0.fingerprint == blocked.localFingerprint }, "the live link is cut")
        #expect(manager.slots.contains { $0.fingerprint == other.localFingerprint }, "nobody else's is")
        #expect(!manager.sessionParticipants.contains { $0.fingerprint == blocked.localFingerprint })
        #expect(!manager.sessionRoster.contains { $0.fingerprint == blocked.localFingerprint })
        #expect(manager.roster.verdict(for: blocked.localSigningPublicKey) == .barred,
                "their next introduction is refused here")
        #expect(manager.roster.verdict(for: other.localSigningPublicKey) == .member)
        #expect(manager.removedMemberFingerprints.contains(blocked.localFingerprint),
                "and they are out of this device's key wraps, as a two-vote removal is")

        let local = try #require(manager.sessionParticipants.first { $0.isLocal })
        manager.removeLocally(local)
        #expect(manager.sessionParticipants.contains { $0.isLocal }, "this device never removes itself")

        manager.leaveMesh()
        #expect(manager.locallyRemovedSigningKeys.isEmpty, "the bar is session-scoped")
    }

    /// The host's blocked keys bar a roster member at the introduction, and only a member: a key
    /// nobody seated stays a stranger, judged by the join doors as before.
    @Test func aHostBlockedMemberIsBarredAtTheIntroduction() throws {
        let manager = MeshNetworkManager(store: store, transport: FakeMeshTransportSession())
        let (member, memberID) = try makeIdentity()
        defer { ProximityKeychainItem.deleteAll(service: memberID) }
        let (stranger, strangerID) = try makeIdentity()
        defer { ProximityKeychainItem.deleteAll(service: strangerID) }
        manager.currentMesh = makeMesh(manager, others: [member])
        #expect(manager.roster.verdict(for: member.localSigningPublicKey) == .member)

        manager.barredSigningPublicKeys = [member.localSigningPublicKey, stranger.localSigningPublicKey]

        #expect(manager.roster.verdict(for: member.localSigningPublicKey) == .barred)
        #expect(manager.roster.verdict(for: stranger.localSigningPublicKey) == .stranger,
                "the host's set is read only against the roster")
        manager.barredSigningPublicKeys = []
        #expect(manager.roster.verdict(for: member.localSigningPublicKey) == .member, "read on every introduction")
        manager.leaveMesh()
    }

    // MARK: Fixtures

    private func makeIdentity() throws -> (IdentityService, String) {
        let id = "com.proximitykit.session-followups.test.\(UUID().uuidString)"
        let service = IdentityService(keychainService: id)
        try service.ensureProvisioned()
        return (service, id)
    }

    /// A gossiped descriptor holding this device and `others` (no ledger, so the roster is the
    /// descriptor's: the legacy answer, which the host bar reads exactly as the derived one).
    private func makeMesh(_ manager: MeshNetworkManager, others: [IdentityService]) -> MeshDescriptor {
        let now = Date()
        let members = ([manager.identityForTesting] + others).enumerated().map { index, identity in
            MeshMember(
                fingerprint: identity.localFingerprint,
                displayName: index == 0 ? "Local" : "Member \(index)",
                signingPublicKey: identity.localSigningPublicKey,
                keyAgreementPublicKey: identity.localKeyAgreementPublicKey,
                joinedAt: now
            )
        }
        return MeshDescriptor(
            meshID: UUID(),
            name: "Follow-up Meadow",
            mode: .open,
            members: members,
            nameSetAt: now,
            nameSetBy: members[0].fingerprint,
            modeSetAt: now,
            modeSetBy: members[0].fingerprint,
            createdAt: now
        )
    }

    private func request(meshID: UUID, key byte: UInt8) -> MeshAdmissionRequestPayload {
        MeshAdmissionRequestPayload(
            meshID: meshID,
            requesterFingerprint: "fp-requester-\(byte)",
            requesterDisplayName: "Requester \(byte)",
            requesterSigningPublicKey: Data(repeating: byte, count: 32),
            requesterKeyAgreementPublicKey: Data(repeating: byte, count: 32)
        )
    }

    private func attachSlot(to manager: MeshNetworkManager, fingerprint: String) {
        manager.addSlotForTesting(
            coordinator: ProximityCoordinator(
                identity: IdentityService(keychainService: "test.session-followups.\(UUID().uuidString)"),
                transport: MockMultipeerTransport(),
                ranging: MockRangingProvider(),
                inspector: nil,
                replayCache: ReplayCache(),
                foregroundAnchor: nil,
                displayName: "Local",
                timeoutSeconds: 0
            ),
            peer: PeerHandle(
                id: UUID(),
                displayHint: "iPhone",
                discoveryInfo: ["v": "1"],
                advertisedFingerprint: fingerprint,
                endpoint: PeerEndpointKey()
            ),
            fingerprint: fingerprint
        )
    }
}
