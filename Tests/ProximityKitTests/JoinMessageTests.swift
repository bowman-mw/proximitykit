// JoinMessageTests.swift
// ProximityKitTests
//
// 0.5.0: what a host says to each person let into a mesh is a message the host registers. ProximityKit keeps when
// it goes out, how it is signed and whose copy is read.
//
// One real manager over a radio that carries nothing, and a slot whose channel keeps what is sent to it.

import Foundation
@testable import ProximityKit
import Testing

@MainActor
@Suite(.serialized)
struct JoinMessageTests {

    /// The bundle's in-memory keychain, read as each cell's suite instance is built.
    let keychain = PackageTestEnvironment.keychain
    let store = PackageTestHost(installBinding: PackageSwitchableInstallBinding())
    /// A payload token of the package namespace that is none of the mesh's own messages.
    private let token = "pktest.wave.v1"

    /// What these cells say to a person who joins.
    private struct Hello: Codable, Equatable {
        let words: String
    }

    /// A person let in is sent the message once, signed under its token by this device; nothing to say, or a
    /// person not yet let in, sends nothing.
    @Test func aPersonLetInIsSentTheMessageOnce() async throws {
        // R2: two cases.
        for words in ["hello", nil] {
            let rig = try rig()
            let registered = rig.manager.registerJoinMessage(
                forToken: token, content: { words.map(Hello.init) }, handler: { _, _, _ in })
            #expect(registered)
            #expect(rig.channel.sentFrames.isEmpty, "a person not let in was sent something")
            rig.manager.commitSlotForTesting(at: 0, peer: rig.peer)
            // R2: bounded by 200 turns.
            for _ in 0..<200 { await Task.yield() }
            let sent = try rig.channel.sentFrames
                .map { try JSONDecoder().decode(ProximityIdentityEnvelope.self, from: $0.data) }
                .filter { $0.payloadTypeToken == token }
            #expect(sent.count == (words == nil ? 0 : 1), "\(sent.count) messages for \(words ?? "nothing")")
            if let envelope = sent.first {
                #expect(envelope.payloadSummary.title == token)
                #expect(envelope.senderSigningPublicKey == rig.manager.identityForTesting.localSigningPublicKey)
                #expect(envelope.payload == Data(#"{"words":"hello"}"#.utf8))
            }
            rig.manager.leaveMesh()
        }
    }

    /// The same message is read from a person who is in, and dropped, with its line, from one who is not.
    @Test func onlyAMembersCopyIsRead() throws {
        let rig = try rig()
        var heard: [Hello] = []
        let registered = rig.manager.registerJoinMessage(forToken: token, content: { nil }, handler: { _, plaintext, _ in
            if let hello = try? JSONDecoder().decode(Hello.self, from: plaintext) { heard.append(hello) }
        })
        #expect(registered)
        let payload = Data(#"{"words":"hello"}"#.utf8)
        let envelope = try ProximityIdentityEnvelope.signed(
            identityService: rig.peer, senderDisplayName: "Robin", payloadTypeToken: token,
            payloadEncryption: .none, payloadSummary: PayloadSummary(title: token), payload: payload)
        func hear() -> Int {
            let capture = PackageAuditCapture(markedOnly: true)
            defer { _ = capture.stop() }
            capture.marking {
                rig.manager.proximityCoordinator(rig.coordinator, didReceive: envelope, plaintext: payload, from: nil)
            }
            return capture.lines(named: "mesh.vouchList.droppedUncommittedSlot").count
        }
        #expect(hear() == 1 && heard.isEmpty, "a person not let in was heard, or dropped without its line")
        rig.manager.commitSlotForTesting(at: 0, peer: rig.peer)
        #expect(hear() == 0 && heard == [Hello(words: "hello")], "a member was not heard: \(heard)")
        rig.manager.leaveMesh()
    }

    /// A token the namespace does not list, one of the mesh's or the session's own, one that must arrive sealed,
    /// and a ninth message are refused; a token registered again is replaced, not added.
    @Test func whatMayNotBeAJoinMessageIsRefused() throws {
        let namespace = ProximityNamespace.packageTest
        let manager = MeshNetworkManager(store: store, transport: FakeMeshTransportSession())
        func registers(_ token: String) -> Bool {
            manager.registerJoinMessage(forToken: token, content: { nil }, handler: { _, _, _ in })
        }
        #expect(!registers("pktest.unlisted.v1"))
        #expect(!registers(MeshPayloadRole.meshDescriptor.token(in: namespace.family.vocabulary.mesh)))
        let session = namespace.family.vocabulary.session
        let sealed = namespace.family.vocabulary.payloads.sealingRequired
        let reserved = sealed.union([session.identityIntroduction.payloadType, session.identityAcknowledge.payloadType,
                                     session.heartbeat.payloadType])
        // R2: bounded by the namespace's own tokens.
        for token in reserved { #expect(!registers(token), "\(token) was taken") }
        #expect(!sealed.isEmpty && registers(token) && registers(token))
        let free = namespace.family.vocabulary.payloads.known.sorted().filter {
            $0 != token && !reserved.contains($0) && MeshPayloadRole.role(for: $0, in: namespace.family.vocabulary.mesh) == nil
        }
        let taken = free.filter(registers).count
        #expect(taken == min(free.count, MeshJoinMessage.maximumCount - 1), "\(taken) of \(free.count) were taken")
    }

    // MARK: - Rig

    /// A manager with one slot that is not let in yet.
    private struct Rig {
        let manager: MeshNetworkManager
        let coordinator: ProximityCoordinator
        let channel: FakePeerTransport
        let network: FakePeerNetwork
        let peer: IdentityService
    }

    private func rig() throws -> Rig {
        let manager = MeshNetworkManager(store: store, transport: FakeMeshTransportSession())
        let peer = PackageTestHost().makeProximityIdentity()
        try peer.ensureProvisioned()
        let handle = PeerHandle(id: UUID(), displayHint: "iPhone", discoveryInfo: ["v": "1"],
                                advertisedFingerprint: peer.localFingerprint)
        let network = FakePeerNetwork()
        let channel = FakePeerTransport(handle: handle, network: network)
        let coordinator = ProximityCoordinator(
            identity: peer, transport: MockMultipeerTransport(), ranging: NoopRangingProvider(), inspector: nil,
            replayCache: ReplayCache(), displayName: "Local", timeoutSeconds: 0)
        manager.addSlotForTesting(coordinator: coordinator, peer: handle, fingerprint: nil, channel: channel)
        return Rig(manager: manager, coordinator: coordinator, channel: channel, network: network, peer: peer)
    }
}
