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
        installation: packageTest.installation)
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
