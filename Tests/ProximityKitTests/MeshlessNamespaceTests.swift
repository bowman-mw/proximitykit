// MeshlessNamespaceTests.swift
// ProximityKitTests
//
// 0.5.0: a mesh is optional. A family that runs none states no mesh radio, label or token; one states the mesh whole or
// not at all; and a mesh manager on a namespace without one starts nothing and says why. That a pair session works
// on such a namespace is held by `PairIntroductionTests`, whose two friends trade a share on both kinds.

import Foundation
@testable import ProximityKit
import Testing

extension ProximityNamespace {

    /// The package tests' namespace as an app without a mesh would state it: the same five labels, two radios and
    /// session vocabulary, and nothing of the mesh.
    nonisolated static let packageTestWithoutMesh = ProximityNamespace(
        family: Family(
            purposes: Purposes(
                signature: Signature(
                    identityEnvelopeV2: "pktest.canonical.identity-envelope.v2",
                    proximityQRIdentityV1: "pktest.verify.qr.v1", proximityQRResponseV1: "pktest.verify.response.v1",
                    legacyV1: .refused),
                keyDerivation: KeyDerivation(proximityTransportV1: "pktest.proximity.v1"),
                aead: AEAD(proximityTransportV2: "pktest.proximity.transport.aead.v2")),
            radios: Radios(
                presence: packageTest.family.radios.presence, pair: packageTest.family.radios.pair,
                pairInstanceNamePrefix: packageTest.family.radios.meshInstanceNamePrefix,
                presenceInstanceNamePrefix: packageTest.family.radios.presenceInstanceNamePrefix,
                tlsCommonName: packageTest.family.radios.tlsCommonName),
            verifyQR: packageTest.family.verifyQR,
            vocabulary: Vocabulary(
                session: packageTest.family.vocabulary.session, payloads: packageTest.family.vocabulary.payloads,
                capabilities: packageTest.family.vocabulary.capabilities)),
        installation: Installation(
            keychain: Keychain(identity: packageTest.installation.keychain.identity),
            storage: Storage(directoryName: packageTest.installation.storage.directoryName),
            logSubsystem: packageTest.installation.logSubsystem, peerNames: packageTest.installation.peerNames))
}

/// A family without a mesh: sound, small, and refused by a mesh manager; and half a mesh is no family.
@MainActor
@Suite(.serialized)
struct MeshlessNamespaceTests {

    /// The bundle's in-memory keychain, read as each cell's suite instance is built.
    let keychain = PackageTestEnvironment.keychain
    let store = PackageTestHost(namespace: .packageTestWithoutMesh)

    /// A family without a mesh is sound and states five labels, each with the bytes the same field has in a family
    /// with one, and no mesh label signs anything.
    @Test func aFamilyWithoutAMeshIsSoundAndSmall() {
        let namespace = ProximityNamespace.packageTestWithoutMesh
        #expect(namespace.soundness == .sound, "\(namespace.soundness)")
        #expect(!namespace.family.hasMesh && ProximityNamespace.packageTest.family.hasMesh)
        let stated = Dictionary(uniqueKeysWithValues: ProximityNamespace.packageTest.labelRows.map { ($0.field, $0.purpose) })
        #expect(namespace.labelRows.map(\.field) == [
            "family.purposes.signature.identityEnvelopeV2", "family.purposes.signature.proximityQRIdentityV1",
            "family.purposes.signature.proximityQRResponseV1", "family.purposes.keyDerivation.proximityTransportV1",
            "family.purposes.aead.proximityTransportV2"
        ])
        // R2: five rows.
        for row in namespace.labelRows { #expect(stated[row.field] == row.purpose, "\(row.field)") }
        let unstated = namespace.family.purposes.signature.meshRoutedManifestV1
        #expect(unstated.data.isEmpty && unstated.signingBytes(Data("anything".utf8)) == nil)
    }

    /// A family with part of a mesh is refused, and each part it leaves out is named.
    @Test func halfAMeshIsRefusedByName() {
        let whole = ProximityNamespace.packageTest.family, none = ProximityNamespace.packageTestWithoutMesh.family
        func violations(purposes: ProximityNamespace.Purposes, radios: ProximityNamespace.Radios) -> [ProximityNamespace.Violation] {
            let family = ProximityNamespace.Family(
                purposes: purposes, radios: radios, verifyQR: whole.verifyQR, vocabulary: whole.vocabulary)
            let namespace = ProximityNamespace(family: family, installation: .packageTest)
            guard case .unsound(let violations) = namespace.soundness else { return [] }
            return violations
        }
        #expect(violations(purposes: whole.purposes, radios: none.radios) == [.incompleteMesh(field: "family.radios.mesh")])
        #expect(violations(purposes: none.purposes, radios: whole.radios) == [
            .incompleteMesh(field: "family.purposes.signature"), .incompleteMesh(field: "family.purposes.keyDerivation"),
            .incompleteMesh(field: "family.purposes.aead"), .incompleteMesh(field: "family.purposes.hash")
        ])
        #expect(violations(purposes: whole.purposes, radios: whole.radios).isEmpty)
        let unkept = ProximityNamespace(family: whole, installation: ProximityNamespace.packageTestWithoutMesh.installation)
        #expect(unkept.soundness == .unsound([
            .incompleteMesh(field: "installation.keychain"), .incompleteMesh(field: "installation.storage")
        ]))
    }

    /// The rows and names an app without a mesh leaves out are made up apart from its own, so nothing could ever
    /// land on the identity's row or on the folder itself; and two such apps are not told that they share them.
    @Test func whatAnAppWithoutAMeshLeavesOutTouchesNothingOfItsOwn() {
        let installation = ProximityNamespace.packageTestWithoutMesh.installation
        let keychain = installation.keychain, storage = installation.storage
        let services = [keychain.identity.service, keychain.meshSessionSealKey.service, keychain.meshRoutedSealKey.service]
        #expect(Set(services).count == 3 && services.allSatisfy { !$0.isEmpty })
        let names = [
            storage.meshSessionContextFileName, storage.meshRoutedIndexFileName, storage.meshRoutedChunkDirectoryName
        ]
        #expect(Set(names).count == 3 && names.allSatisfy { !$0.isEmpty && !$0.contains("/") })
        let other = ProximityNamespace(
            family: ProximityNamespace.packageTestWithoutMesh.family,
            installation: ProximityNamespace.Installation(
                keychain: ProximityNamespace.Keychain(identity: ProximityNamespace.Keychain.IdentityRows(
                    service: "org.example.other", signingPrivateKey: "a", keyAgreementPrivateKey: "b",
                    signingPublicKeyCache: "c", keyAgreementPublicKeyCache: "d")),
                storage: ProximityNamespace.Storage(directoryName: "Other"), logSubsystem: "org.example.other",
                peerNames: installation.peerNames))
        #expect(other.soundness == .sound)
        #expect(ProximityNamespace.packageTestWithoutMesh.installationCollisions(with: other).isEmpty)
    }

    /// A hosted session runs on a family that states no mesh: a guest joins, both see one number, and a message and
    /// a file cross.
    @Test func aHostedSessionRunsWithoutAMesh() async throws {
        let namespace = ProximityNamespace.packageTestWithoutMesh.declaring(ProximityNamespace.hostedTestGroup)
        #expect(namespace.soundness == .sound, "\(namespace.soundness)")
        #expect(!namespace.family.hasMesh && namespace.labelRows.count == 9)
        let room = HostedFakeRoom(namespace: namespace), folder = try HostedTestSupport.folder()
        defer {
            room.host.stop()
            #expect(throws: Never.self) { try FileManager.default.removeItem(at: folder) }
        }
        try await room.join()
        #expect(room.guest.pair.checkNumber != nil && room.guest.pair.checkNumber == room.host.pair.checkNumber)
        var heard: Data?
        room.host.pair.onMessage = { heard = $0 }
        let destination = folder.appendingPathComponent("incoming")
        room.host.pair.onFileOffer = { _ in .accept(ProximityFileDestination(url: destination, protection: nil)) }
        try room.guest.pair.send(Data("hello".utf8))
        let source = try HostedTestSupport.makeFile(in: folder, byteCount: 1_024 * 1_024 + 5)
        try room.guest.pair.sendFile(at: source, named: "clip.mov")
        try await HostedTestSupport.until("the message and the file are here") {
            heard == Data("hello".utf8) && room.host.pair.files.last?.state == .finished
        }
        #expect(try Data(contentsOf: destination) == Data(contentsOf: source))
    }

    /// The two optional groups are judged apart, each by name: half a mesh is refused beside a whole hosted session,
    /// and a hosted session with a malformed label or an empty radio is refused where there is no mesh.
    @Test func halfOfEitherGroupIsRefusedByName() {
        let whole = ProximityNamespace.packageTest.family, bare = ProximityNamespace.packageTestWithoutMesh
        let halfMesh = ProximityNamespace(
            family: ProximityNamespace.Family(
                purposes: whole.purposes, radios: bare.family.radios, verifyQR: whole.verifyQR,
                vocabulary: whole.vocabulary, hostedSession: ProximityNamespace.hostedTestGroup),
            installation: .packageTest)
        #expect(halfMesh.soundness == .unsound([.incompleteMesh(field: "family.radios.mesh")]))
        let halfHosted = bare.declaring(ProximityNamespace.HostedSession(
            radio: ProximityNamespace.Radio(serviceType: "", alpn: ""),
            joinCommitmentV1: "pktest.hosted.é.v1", joinTranscriptV1: "pktest.hosted.b.v1", sessionKeysV1: "pktest.hosted.c.v1",
            sealedFrameV1: "pktest.hosted.d.v1"))
        #expect(halfHosted.soundness == .unsound([
            .malformedLabel(field: "family.hostedSession.joinCommitmentV1"),
            .malformedServiceType(field: "family.hostedSession.radio.serviceType"),
            .malformedALPN(field: "family.hostedSession.radio.alpn")
        ]))
    }

    /// A mesh manager without a mesh starts nothing on any of its doors, says so in a typed reason, and writes a
    /// line; and its own radio refuses too.
    @Test func aMeshManagerWithoutAMeshStartsNothing() throws {
        let radio = FakeMeshTransportSession()
        let manager = MeshNetworkManager(store: store, transport: radio)
        #expect(manager.meshProblem == nil, "building a manager is no problem")
        let capture = PackageAuditCapture(markedOnly: true)
        let doors: [() -> Void] = [
            { manager.startJoin() }, { manager.startNewMesh() }, { manager.restoreSessionContextOncePerLaunch() }
        ]
        // R2: three doors.
        for door in doors {
            manager.clearMeshProblem()
            capture.marking(door)
            #expect(manager.meshProblem == .namespaceHasNoMesh)
        }
        #expect(!manager.armFounderLedgerForHarness())
        #expect(capture.lines(named: "mesh.namespace.hasNoMesh").count == doors.count)
        #expect(radio.startedDiscoveryInfo.isEmpty && !manager.isSearching && manager.currentMesh == nil)
        #expect(throws: ProximityNamespaceError(violations: [.incompleteMesh(field: "family.radios.mesh")])) {
            try NetworkMeshSession(namespace: .packageTestWithoutMesh).start(discoveryInfo: [:])
        }
        try store.tearDown()
    }
}
