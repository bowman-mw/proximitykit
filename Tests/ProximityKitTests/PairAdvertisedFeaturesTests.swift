// PairAdvertisedFeaturesTests.swift
// ProximityKitTests
//
// 0.3.1: a pair profile says what its connection takes besides its first payload
// (`ProximityPairProfile.advertisedFeatures`), the record carries the list under `f`, and each browsed row
// reads it back (`ProximityPairPeer.features`), with the record's friend tags beside it
// (`ProximityPairPeer.friendTags`). Fernlet's recipe radio lists `workout`, so one radio serves recipes and
// workouts and a workout is offered only to a phone that reads one.
//
// What the cells hold:
//
//   - the record: no `f` key for a profile that lists nothing (0.3.0's record, byte for byte), the sorted
//     list for one that does, and every entry within one DNS-SD TXT entry;
//   - the read: a row carries what its record listed and its friend tags; a record from before 0.3.1, a
//     record under another mode and a malformed list all read as nothing;
//   - the profile: one with an unpublishable token is refused, as one with an empty mode is;
//   - the row keeps both once its identity verifies.
//
// Every cell runs the real radio with its framework objects suppressed, so nothing starts Bonjour.

import Foundation
@testable import ProximityKit
import Testing

/// The pair radio's feature list (0.3.1).
@Suite @MainActor struct PairAdvertisedFeaturesTests {

    /// The bundle's in-memory keychain, read as each cell's suite instance is built.
    let keychain = PackageTestEnvironment.keychain

    /// **A profile that lists nothing writes 0.3.0's record; one that lists features writes them sorted.**
    @Test func theRecordCarriesTheListOnlyWhenTheProfileHasOne() throws {
        let host = PackageTestHost()
        let (plainRadio, plain) = try makeSession(on: host, features: [])
        // A changed record is what publishes one in this rig, as in `PairNameDisclosureTests`.
        plain.setNameDisclosure(toEveryone: false, friendTags: ["AAAAAAAAAAA="])
        #expect(plainRadio.advertisedFieldsForTesting[ProximityPairAdvertisement.featuresKey] == nil,
                "a profile with no features still publishes the key")
        #expect(Set(plainRadio.advertisedFieldsForTesting.keys) == ["v", "mode", "sid", "t"],
                "the plain record is not 0.3.0's: \(plainRadio.advertisedFieldsForTesting)")
        plain.stop()

        let (radio, session) = try makeSession(on: host, features: ["workout", "album"])
        session.setNameDisclosure(toEveryone: false, friendTags: ["AAAAAAAAAAA="])
        let fields = radio.advertisedFieldsForTesting
        #expect(fields[ProximityPairAdvertisement.featuresKey] == "album,workout", "the list is \(fields)")
        #expect(ProximityPairAdvertisement.entriesFitTheTXTLimit(fields))
        #expect(ProximityPairAdvertisement.features(from: fields, mode: radio.advertisementMode) == ["album", "workout"])
        session.stop()
        try host.tearDown()
    }

    /// **A row carries what its record listed, and its friend tags; an older record lists nothing.**
    @Test func aBrowsedRowCarriesItsRecordsFeaturesAndFriendTags() throws {
        let host = PackageTestHost()
        let (radio, session) = try makeSession(on: host, features: ["workout"])
        browse("f00000000001", features: ["workout"], tags: ["friendtag01="], sid: "new-sid", on: radio)
        browse("f00000000002", features: [], tags: [], sid: "old-sid", on: radio)
        let rows = session.nearbyPeers
        #expect(rows.count == 2)
        let taking = rows.filter { $0.features.contains("workout") }
        #expect(taking.count == 1, "the rows' features are \(rows.map(\.features))")
        #expect(taking.first?.friendTags == ["friendtag01="])
        #expect(rows.first { $0.features.isEmpty }?.friendTags == [])
        session.stop()
        try host.tearDown()
    }

    /// **A record that re-announces with the list gains it, and one that drops it loses it.**
    @Test func aReAnnouncedRecordIsReadAfresh() throws {
        let host = PackageTestHost()
        let (radio, session) = try makeSession(on: host, features: [])
        browse("f00000000003", features: [], tags: [], sid: "sid-a", on: radio)
        #expect(session.nearbyPeers.first?.features == [])
        browse("f00000000003", features: ["workout"], tags: [], sid: "sid-a", on: radio)
        #expect(session.nearbyPeers.count == 1)
        #expect(session.nearbyPeers.first?.features == ["workout"])
        session.stop()
        try host.tearDown()
    }

    /// **A list is believed whole or not at all, and never under another mode.**
    @Test func aMalformedListIsBelievedInNoPart() {
        func read(_ value: String, mode: String = "pair") -> Set<String> {
            ProximityPairAdvertisement.features(from: ["v": "1", "mode": mode, "f": value], mode: "pair")
        }
        #expect(read("workout") == ["workout"])
        #expect(read("a,b,c,d") == ["a", "b", "c", "d"])
        #expect(read("a,b,c,d,e").isEmpty, "more tokens than the cap were read")
        #expect(read("workout,Work").isEmpty, "an uppercase token was believed")
        #expect(read("workout,").isEmpty, "an empty token was believed")
        #expect(read("work out").isEmpty)
        #expect(read(String(repeating: "a", count: 17)).isEmpty, "an over-long token was believed")
        #expect(read("workout", mode: "tap").isEmpty, "another mode's record was read")
        #expect(ProximityPairAdvertisement.features(from: ["mode": "pair", "f": "workout"], mode: "pair").isEmpty,
                "a record with no version was read")
        #expect(ProximityPairAdvertisement.features(from: nil, mode: "pair").isEmpty)
    }

    /// **A profile whose list could not be published is refused at construction.**
    @Test func aProfileWithAnUnpublishableFeatureIsRefused() {
        let namespace = ProximityNamespace.packageTest
        func isOf(_ features: Set<String>) -> Bool {
            ProximityPairSession.check(
                ProximityPairProfile(auditArea: "pktest.pair", radio: namespace.family.radios.pair,
                                     advertisementMode: "pair", advertisedFeatures: features, policy: .packagePair),
                isOf: namespace)
        }
        #expect(isOf([]))
        #expect(isOf(["workout"]))
        #expect(!isOf(["Workout"]))
        #expect(!isOf([""]))
        #expect(!isOf(["a,b"]))
        #expect(!isOf(["a", "b", "c", "d", "e"]))
        #expect(!isOf([String(repeating: "a", count: 17)]))
    }

    // MARK: - Helpers

    private func makeSession(
        on host: PackageTestHost, features: Set<String>
    ) throws -> (NetworkPairSession, ProximityPairSession) {
        let profile = ProximityPairProfile(
            auditArea: "pktest.pair", radio: host.proximityNamespace.family.radios.pair, advertisementMode: "pair",
            advertisedFeatures: features, policy: .packagePair)
        let radio = NetworkPairSession(namespace: host.proximityNamespace, profile: profile)
        try radio.runWithoutRadiosForTesting()
        let session = ProximityPairSession(host: host, profile: profile, makeRadio: { radio })
        session.markRunningForTesting()
        return (radio, session)
    }

    private func browse(
        _ suffix: String, features: Set<String>, tags: Set<String>, sid: String, on radio: NetworkPairSession
    ) {
        let instance = ProximityNamespace.packageTest.family.radios.meshInstanceNamePrefix + suffix
        let key = MeshLinkKey("\(instance).\(radio.serviceType).local.")
        let record = ProximityPairAdvertisement.publishedFields(
            from: ProximityPairAdvertisement.ownerFields(
                mode: radio.advertisementMode, name: "", friendTags: tags, features: features),
            sessionID: sid)
        radio.noteBrowsedForTesting(key, instanceName: instance, advertisement: record)
    }
}
