// HostedListingTests.swift
// ProximityKitTests
//
// What a hosted session puts on the air, what a guest reads back, which listing a dial follows, and how the
// namespace's soundness judges a hosted session's radio and labels.

import Foundation
@testable import ProximityKit
import Testing

/// A listing says a name and a number, or a mark, and nothing else; a dial stays on the host it was for: six cells.
@Suite struct HostedListingTests {

    /// Listings holding exactly the fields the design allows, reading back as themselves.
    @Test func aListingHoldsNothingThatNamesADevice() throws {
        let open = HostedListing(for: .anyone(name: "Host", number: "0042"))
        #expect(open.fields == ["v": "1", "sid": open.sessionID, "name": "Host", "num": "0042"])
        #expect(HostedListing(fields: open.fields) == open)
        let mark = String(repeating: "a", count: HostedSecret.markLength)
        let returning = HostedListing(for: .returning(mark: mark))
        #expect(returning.fields == ["v": "1", "sid": returning.sessionID, "back": mark])
        #expect(HostedListing(fields: returning.fields) == returning)
        #expect(open.sessionID != HostedListing(for: open.audience).sessionID)
    }

    /// Fields that are not a listing are dropped.
    @Test func fieldsThatAreNotAListingAreDropped() {
        let good = HostedListing(for: .anyone(name: "Host", number: "1")).fields
        let bad: [(key: String, value: String?)] = [
            ("v", "2"), ("v", nil), ("sid", "not-an-id"), ("sid", nil), ("name", ""), ("name", nil),
            ("name", String(repeating: "x", count: 201)), ("num", "12a"), ("num", ""), ("num", "1234567890123"),
            ("num", "١٢"), ("back", "short")
        ]
        for (key, value) in bad {
            var fields = good
            fields[key] = value
            #expect(HostedListing(fields: fields) == nil, "\(key) = \(value ?? "nothing")")
        }
    }

    /// A name is cleaned before it is listed and before it is shown, and a number is digits.
    @Test func namesAndNumbersAreCleaned() throws {
        #expect(HostedListing.listedName("  Ho\u{0}st\n", in: .hostedTest).map { !$0.contains("\n") && !$0.contains("\u{0}") } == true)
        #expect(HostedListing.listedName("\u{200B}\n", in: .hostedTest) == nil)
        let long = try #require(HostedListing.listedName(String(repeating: "👩‍👩‍👧‍👦", count: 60), in: .hostedTest))
        #expect(long.utf8.count <= HostedListing.maximumNameBytes)
        let loud = HostedListing(for: .anyone(name: "A\u{202E}B\nC", number: "1"))
        let row = try #require(ProximityHostedListing(
            HostedSighting(endpointID: "e", listing: loud, interfaces: ["en0(wifi)"]), in: .hostedTest
        ))
        #expect(!row.name.contains("\n") && !row.name.unicodeScalars.contains("\u{202E}"))
        #expect(ProximityHostedNumber.drawn(digits: 4).digits()?.count == 4)
        #expect(ProximityHostedNumber.drawn(digits: 13).digits() == nil && ProximityHostedNumber.drawn(digits: 0).digits() == nil)
        #expect(ProximityHostedNumber.given("007").digits() == "007" && ProximityHostedNumber.given("7 ").digits() == nil)
    }

    /// The rule of a listing that goes away: stay while it is there, whatever else is; then follow the one
    /// that took its place, the one that appeared after the dial began before any other; wait when there
    /// is none, or when two fit.
    @Test func aDialFollowsTheListingThatTookItsPlace() {
        func sighting(_ endpoint: String, _ name: String = "Host", number: String = "1") -> HostedSighting {
            HostedSighting(endpointID: endpoint, listing: HostedListing(for: .anyone(name: name, number: number)), interfaces: [])
        }
        let dialed = sighting("old"), older = sighting("older"), new = sighting("new"), newer = sighting("newer")
        let other = sighting("other", "Someone"), otherNumber = sighting("number", number: "2")
        let pursuit = HostedPursuit(dialed: dialed, knownKeys: [dialed.key, older.key])
        func step(_ seen: [HostedSighting]) -> HostedPursuit.Step {
            pursuit.step(seeing: seen) { $0.audience == dialed.listing.audience }
        }
        #expect(step([dialed, other]) == .stay)
        #expect(step([dialed, older]) == .stay, "it was there when the person picked the other one")
        #expect(step([dialed, new]) == .stay, "anyone can list the same name and number")
        #expect(step([older, new]) == .follow(new), "the newer one is where the host is now")
        #expect(step([new, other]) == .follow(new))
        #expect(step([older]) == .follow(older), "the only one left that fits")
        #expect(step([]) == .wait)
        #expect(step([other, otherNumber]) == .wait, "another name or number is another host")
        #expect(step([new, newer]) == .wait, "two that fit are a question for the person")
        let copy = HostedSighting(endpointID: "copy", listing: dialed.listing, interfaces: [])
        #expect(step([copy]) == .follow(copy) && copy.key != dialed.key, "a copy of the fields is not the listing")
    }

    /// A browse keeps so many listings and no more, and what is not a listing takes no place of one.
    @Test func whatIsNotAListingCrowdsNothingOut() {
        let junk = (0..<HostedSighting.maximum).map { ["v": "9", "sid": "\($0)"] }
        let real = (0..<HostedSighting.maximum + 5).map { HostedListing(for: .anyone(name: "Host \($0)", number: "1")).fields }
        let kept = HostedSighting.readable(junk + real) { $0 }
        #expect(kept.map(\.entry) == Array(real.prefix(HostedSighting.maximum)))
        #expect(kept.allSatisfy { $0.listing.fields == $0.entry })
    }

    /// A hosted session's labels and radio are judged with all the others, and a family without one has no
    /// row of it.
    @Test func soundnessJudgesAHostedSessionLikeEveryOtherLabelAndRadio() {
        typealias Group = ProximityNamespace.HostedSession
        func hosted(
            radio: ProximityNamespace.Radio = .init(serviceType: "_pktest-hosted._udp", alpn: "pktest-hosted-v1"),
            keys: StaticString = "pktest.hosted.session-keys.v1"
        ) -> ProximityNamespace {
            .packageTest.declaring(Group(
                radio: radio, joinCommitmentV1: "pktest.hosted.join-commitment.v1",
                joinTranscriptV1: "pktest.hosted.join-transcript.v1", sessionKeysV1: keys,
                sealedFrameV1: "pktest.hosted.sealed-frame.v1"
            ))
        }
        let plain = ProximityNamespace.packageTest
        #expect(plain.family.hostedSession == nil && plain.soundness == .sound)
        #expect(hosted().soundness == .sound)
        #expect(hosted().labelRows.count == plain.labelRows.count + 4)
        #expect(hosted().labelRows.suffix(4).map(\.field) == [
            "family.hostedSession.joinCommitmentV1", "family.hostedSession.joinTranscriptV1",
            "family.hostedSession.sessionKeysV1", "family.hostedSession.sealedFrameV1"
        ])
        #expect(hosted().labelRows.suffix(4).map(\.purpose.role) == [
            .hashDomain(.lengthPrefixed), .hashDomain(.lengthPrefixed), .keyDerivationSalt, .aeadAssociatedData
        ])
        #expect(hosted(keys: "pktest hosted").soundness == .unsound([.malformedLabel(field: "family.hostedSession.sessionKeysV1")]))
        #expect(hosted(keys: "pktest.hosted.join-transcript.v1").soundness == .unsound([
            .duplicateLabel(field: "family.hostedSession.joinTranscriptV1", otherField: "family.hostedSession.sessionKeysV1")
        ]))
        #expect(hosted(radio: .init(serviceType: "hosted", alpn: "")).soundness == .unsound([
            .malformedServiceType(field: "family.hostedSession.radio.serviceType"),
            .malformedALPN(field: "family.hostedSession.radio.alpn")
        ]))
        #expect(hosted(radio: plain.family.radios.presence).soundness == .unsound([
            .duplicateRadioValue(field: "family.radios.presence.serviceType", otherField: "family.hostedSession.radio.serviceType"),
            .duplicateRadioValue(field: "family.radios.presence.alpn", otherField: "family.hostedSession.radio.alpn")
        ]))
        let shared = hosted().familyCollisions(with: hosted()).map(\.field)
        #expect(shared.contains("family.hostedSession.radio.serviceType") && shared.contains("family.hostedSession.radio.alpn"))
        #expect(shared.contains("family.hostedSession.sealedFrameV1"))
    }
}
