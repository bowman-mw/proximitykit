// HostedJoinTests.swift
// ProximityKitTests
//
// The hosted session's cryptography, without a radio: the join and its commitment, the number two people
// compare, the keys of a return, and the sealing of every frame after either.

import CryptoKit
import Foundation
@testable import ProximityKit
import Testing

/// The join binds both devices to one transcript, and nobody can move its number: seven cells.
@Suite struct HostedJoinTests {

    /// The labels under test.
    static let labels = ProximityNamespace.hostedTestGroup
    /// A listing to join.
    static let listing = HostedListing(for: .anyone(name: "Host", number: "1234"))

    /// A whole join between two honest devices.
    static func joined(_ listing: HostedListing = HostedJoinTests.listing) throws -> (guest: HostedJoined, host: HostedJoined) {
        let guest = HostedGuestJoin(to: listing, labels: labels)
        let host = HostedHostJoin(through: listing, commitment: guest.commitment, labels: labels)
        return (guest: try guest.finish(host.answer), host: try host.finish(guest.reveal))
    }

    /// Both sides of a join get one number, one binding value and the same keys; two joins share none.
    @Test func bothSidesOfAJoinAgreeAndTwoJoinsDoNot() throws {
        let first = try Self.joined()
        #expect(first.guest.secret.checkNumber == first.host.secret.checkNumber)
        #expect(first.guest.secret.checkNumber.count == 6)
        #expect(first.guest.secret.binding == first.host.secret.binding)
        #expect(first.guest.secret.binding.count == 32)
        #expect(first.guest.keys.guestToHost == first.host.keys.guestToHost)
        #expect(first.guest.keys.hostToGuest == first.host.keys.hostToGuest)
        #expect(first.guest.keys.guestToHost != first.guest.keys.hostToGuest, "one key a direction")
        let second = try Self.joined()
        #expect(second.guest.secret.binding != first.guest.secret.binding)
        #expect(second.guest.keys.guestToHost != first.guest.keys.guestToHost)
    }

    /// A reveal whose key or random value is not the one committed to is refused, and so is a commitment
    /// made for another listing.
    @Test func aRevealThatDoesNotMatchItsCommitmentIsRefused() throws {
        let guest = HostedGuestJoin(to: Self.listing, labels: Self.labels)
        let host = HostedHostJoin(through: Self.listing, commitment: guest.commitment, labels: Self.labels)
        guard case .reveal(let key, let random) = guest.reveal else {
            Issue.record("a guest reveals its key and random value")
            return
        }
        let otherKey = Curve25519.KeyAgreement.PrivateKey().publicKey.rawRepresentation
        var otherRandom = random
        otherRandom[0] ^= 1
        #expect(throws: HostedJoinError.brokenCommitment) { try host.finish(.reveal(key: otherKey, random: random)) }
        #expect(throws: HostedJoinError.brokenCommitment) { try host.finish(.reveal(key: key, random: otherRandom)) }
        #expect(throws: HostedJoinError.unexpectedMessage) { try host.finish(.commit(guest.commitment)) }
        let elsewhere = HostedListing(for: Self.listing.audience)
        let other = HostedHostJoin(through: elsewhere, commitment: guest.commitment, labels: Self.labels)
        #expect(throws: HostedJoinError.brokenCommitment) { try other.finish(guest.reveal) }
        #expect(throws: Never.self) { try host.finish(guest.reveal) }
    }

    /// One key agreement under a transcript with any one thing changed gives another number, another
    /// binding value and other keys. The number has a million values, so the binding is compared too.
    @Test func aChangedTranscriptChangesTheNumber() throws {
        let own = Curve25519.KeyAgreement.PrivateKey()
        let other = Curve25519.KeyAgreement.PrivateKey().publicKey.rawRepresentation
        func transcript(
            listing: HostedListing = Self.listing, commitment: UInt8 = 1, hostKey: UInt8 = 2, hostRandom: UInt8 = 3,
            guestKey: UInt8 = 4, guestRandom: UInt8 = 5
        ) -> HostedJoinTranscript {
            func field(_ byte: UInt8) -> Data { Data(repeating: byte, count: 32) }
            return HostedJoinTranscript(
                labels: Self.labels, listing: listing, commitment: field(commitment), hostKey: field(hostKey),
                hostRandom: field(hostRandom), guestKey: field(guestKey), guestRandom: field(guestRandom)
            )
        }
        let sessionID = Self.listing.sessionID
        let changed = [
            transcript(), transcript(commitment: 9), transcript(hostKey: 9), transcript(hostRandom: 9),
            transcript(guestKey: 9), transcript(guestRandom: 9),
            transcript(listing: HostedListing(for: Self.listing.audience)),
            transcript(listing: HostedListing(sessionID: sessionID, for: .anyone(name: "Hosu", number: "1234"))),
            transcript(listing: HostedListing(sessionID: sessionID, for: .anyone(name: "Host", number: "1235"))),
            transcript(listing: HostedListing(sessionID: sessionID, for: .anyone(name: "Host1", number: "234")))
        ]
        let secrets = try changed.map { try HostedSecret.agree(own: own, other: other, transcript: $0) }
        #expect(Set(secrets.map(\.secret.binding)).count == changed.count)
        #expect(Set(secrets.map(\.secret.checkNumber)).count >= changed.count - 1, "a clash of two is one in 22,000")
        let again = try HostedSecret.agree(own: own, other: other, transcript: transcript())
        #expect(again.secret.checkNumber == secrets[0].secret.checkNumber, "the same transcript, the same number")
    }

    /// A device in the middle ends with a different secret on each side: it has to fix its own key towards
    /// the guest before the guest reveals, so it cannot search for a pair of numbers that match.
    @Test func aDeviceInTheMiddleSharesNoSecretWithBothSides() throws {
        let guest = HostedGuestJoin(to: Self.listing, labels: Self.labels)
        let middleAsHost = HostedHostJoin(through: Self.listing, commitment: guest.commitment, labels: Self.labels)
        let middleAsGuest = HostedGuestJoin(to: Self.listing, labels: Self.labels)
        let host = HostedHostJoin(through: Self.listing, commitment: middleAsGuest.commitment, labels: Self.labels)
        let atGuest = try guest.finish(middleAsHost.answer)
        let atHost = try host.finish(middleAsGuest.reveal)
        #expect(atGuest.secret.binding != atHost.secret.binding)
        #expect(throws: HostedJoinError.brokenCommitment, "nor can it hand the guest's own reveal on") {
            try host.finish(guest.reveal)
        }
    }

    /// Every message before the keys reads back as itself, and no other width, type or version reads at all.
    @Test func joinMessagesReadBackAndNothingElseDoes() throws {
        let one = Data(repeating: 1, count: 32), two = Data(repeating: 2, count: 32)
        let messages: [HostedJoinMessage] = [
            .commit(one), .answer(key: one, random: two), .reveal(key: one, random: two), .refused,
            .returning(random: two), .returnAnswer(random: one)
        ]
        for message in messages {
            let bytes = message.bytes
            #expect(try HostedJoinMessage(bytes: bytes) == message)
            #expect(bytes.count <= HostedJoinMessage.maximumBytes)
            #expect(throws: HostedJoinError.self) { try HostedJoinMessage(bytes: bytes + Data([0])) }
            #expect(throws: HostedJoinError.self) { try HostedJoinMessage(bytes: bytes.dropLast()) }
        }
        #expect(throws: HostedJoinError.otherVersion) { try HostedJoinMessage(bytes: Data([1, 2]) + one) }
        #expect(throws: HostedJoinError.unexpectedMessage) { try HostedJoinMessage(bytes: Data([9]) + one) }
        #expect(throws: HostedJoinError.unexpectedMessage) { try HostedJoinMessage(bytes: Data()) }
    }

    /// Only the pair's secret makes the mark a waiting host lists, and only for that listing's id.
    @Test func onlyThePairRecognizesItsReturnListing() throws {
        let pair = try Self.joined(), stranger = try Self.joined()
        let sessionID = UUID().uuidString
        let mark = pair.host.secret.returnMark(sessionID: sessionID)
        #expect(mark.count == HostedSecret.markLength)
        let listing = HostedListing(sessionID: sessionID, for: .returning(mark: mark))
        #expect(pair.guest.secret.recognizes(listing))
        #expect(!stranger.guest.secret.recognizes(listing))
        #expect(!pair.guest.secret.recognizes(HostedListing(for: .returning(mark: mark))), "a mark is for one id")
        #expect(!pair.guest.secret.recognizes(Self.listing))
    }

    /// A return's keys are fresh for every pair of random values, the same on both sides, and out of a
    /// stranger's reach; none of them is a key of the first connection.
    @Test func aReturnHasFreshKeysThatNeedTheSecret() throws {
        let pair = try Self.joined(), stranger = try Self.joined()
        let one = Data(repeating: 1, count: 32), two = Data(repeating: 2, count: 32)
        let guest = pair.guest.secret.returnKeys(sessionID: "a", guestRandom: one, hostRandom: two)
        let host = pair.host.secret.returnKeys(sessionID: "a", guestRandom: one, hostRandom: two)
        #expect(guest.guestToHost == host.guestToHost && guest.hostToGuest == host.hostToGuest)
        let others = [
            pair.guest.secret.returnKeys(sessionID: "a", guestRandom: one, hostRandom: one),
            pair.guest.secret.returnKeys(sessionID: "a", guestRandom: two, hostRandom: two),
            pair.guest.secret.returnKeys(sessionID: "b", guestRandom: one, hostRandom: two),
            stranger.guest.secret.returnKeys(sessionID: "a", guestRandom: one, hostRandom: two), pair.guest.keys
        ]
        for other in others {
            #expect(other.guestToHost != guest.guestToHost && other.hostToGuest != guest.hostToGuest)
        }
    }
}

/// Every frame opens once, in its place, on its stream, as its kind, from its side, and nowhere else: five cells.
@Suite struct HostedSealTests {

    /// Two sides' keys.
    static func keys() throws -> HostedConnectionKeys { try HostedJoinTests.joined().guest.keys }

    /// Frames open in the order they were sealed; the same plain bytes never look the same twice.
    @Test func framesOpenInOrder() throws {
        let keys = try Self.keys()
        var guest = try keys.seals(streamID: 0, asHost: false), host = try keys.seals(streamID: 0, asHost: true)
        let payload = Data("same".utf8)
        let frames = try (0..<4).map { _ in try guest.seal.seal(.message, payload) }
        #expect(Set(frames).count == 4)
        for frame in frames {
            #expect(try host.open.open(frame) == HostedFrame(kind: .message, payload: payload))
            #expect(frame.count == payload.count + HostedSeal.overheadBytes)
        }
        #expect(try guest.open.open(host.seal.seal(.beat, Data())) == HostedFrame(kind: .beat, payload: Data()))
    }

    /// A frame repeated, skipped to, changed, cut short or sent back to its sender does not open.
    @Test func aFrameOutOfPlaceOrChangedDoesNotOpen() throws {
        let keys = try Self.keys()
        var guest = try keys.seals(streamID: 0, asHost: false), host = try keys.seals(streamID: 0, asHost: true)
        let first = try guest.seal.seal(.message, Data("one".utf8)), second = try guest.seal.seal(.message, Data("two".utf8))
        #expect(throws: HostedSealError.notAuthentic, "the first is missing") { try host.open.open(second) }
        for index in first.indices {
            var changed = first
            changed[index] ^= 1
            #expect(throws: HostedSealError.notAuthentic, "byte \(index)") { try host.open.open(changed) }
        }
        #expect(throws: HostedSealError.notAuthentic) { try host.open.open(first.dropLast()) }
        #expect(throws: HostedSealError.notAuthentic) { try host.open.open(Data()) }
        #expect(throws: HostedSealError.notAuthentic, "back to its sender") { try guest.open.open(first) }
        #expect(try host.open.open(first).payload == Data("one".utf8))
        #expect(throws: HostedSealError.notAuthentic, "a second time") { try host.open.open(first) }
        #expect(try host.open.open(second).payload == Data("two".utf8))
    }

    /// A frame of one stream does not open on another, nor as another kind.
    @Test func aFrameKeepsItsStreamAndItsKind() throws {
        let keys = try Self.keys()
        var sender = try keys.seals(streamID: 4, asHost: false), other = try keys.seals(streamID: 8, asHost: true)
        var right = try keys.seals(streamID: 4, asHost: true)
        var frame = try sender.seal.seal(.filePiece, Data("piece".utf8))
        #expect(throws: HostedSealError.notAuthentic) { try other.open.open(frame) }
        frame[0] = HostedFrameKind.goodbye.rawValue
        #expect(throws: HostedSealError.notAuthentic) { try right.open.open(frame) }
        frame[0] = HostedFrameKind.filePiece.rawValue
        #expect(try right.open.open(frame).kind == .filePiece)
        #expect(throws: HostedSealError.spent, "past what a nonce holds") {
            try keys.seals(streamID: UInt64(UInt32.max) + 1, asHost: true)
        }
    }

    /// A stream's keys are handed out once, and a connection has an end of them.
    @Test func aStreamsKeysAreHandedOutOnce() throws {
        var book = HostedStreamBook()
        try book.claim(0)
        #expect(throws: HostedSealError.streamReused) { try book.claim(0) }
        for id in 1..<HostedStreamBook.maximumStreams { try book.claim(UInt64(id)) }
        #expect(throws: HostedSealError.spent) { try book.claim(1 << 20) }
    }

    /// A frame that claims to be over the ceiling is refused on its four length bytes: not one byte of it
    /// is read. One at the ceiling is read whole, in parts, and counts as life.
    @Test func aCeilingIsCheckedBeforeAFrameIsRead() async throws {
        let cable = FakeHostedCable()
        let near = FakeHostedPipe(), far = FakeHostedPipe()
        let stream = FakeHostedStream(streamID: 0, side: .host, cable: cable, outgoing: far, incoming: near)
        #expect(near.offer(NetworkMeshWire.header(for: 101) + Data(repeating: 7, count: 101), isLast: false))
        await #expect(throws: MeshTransportError.invalidFrameLength) {
            try await HostedFraming.receive(from: stream, ceiling: 100)
        }
        #expect(near.take(1_000)?.count == 101, "the frame itself was left alone")
        let large = Data(repeating: 9, count: HostedFraming.readBytes * 2 + 1)
        #expect(near.offer(NetworkMeshWire.header(for: large.count) + large, isLast: false))
        #expect(try await HostedFraming.receive(from: stream, ceiling: large.count, heard: HostedHeard()) == large)
        #expect(near.offer(NetworkMeshWire.header(for: 0), isLast: true))
        await #expect(throws: MeshTransportError.invalidFrameLength) {
            try await HostedFraming.receive(from: stream, ceiling: 100)
        }
    }
}
