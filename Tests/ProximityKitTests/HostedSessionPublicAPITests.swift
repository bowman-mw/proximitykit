// HostedSessionPublicAPITests.swift
// ProximityKitTests
//
// A hosted session as an app uses it: a plain `import ProximityKit` and nothing else, over a real listener,
// a real browse and a real QUIC connection on this machine. If anything an app needs stops being public,
// this file stops compiling.

import CryptoKit
import Foundation
import ProximityKit
import Testing

/// A host and a guest in one process, through the public API alone: seven cells, six of them over the radio.
@Suite(.serialized) @MainActor struct HostedSessionPublicAPITests {

    /// The limits both apps set.
    static let limits = ProximityHostedLimits(messageBytes: 4_096, fileBytes: 128 * 1_024 * 1_024)

    /// A host, a guest and the name the host lists.
    @MainActor struct Room {
        let host = ProximityHostedSession(namespace: .hostedTest, limits: HostedSessionPublicAPITests.limits)
        let guest = ProximityGuestSession(
            namespace: .hostedTest, limits: HostedSessionPublicAPITests.limits,
            patience: ProximityGuestPatience(dial: .seconds(30), answer: .seconds(4), extraDials: 3, return: .seconds(60))
        )
        let name = "Host \(UUID().uuidString.prefix(8))"

        /// The guest's row for this host.
        var row: ProximityHostedListing? { guest.listings.first { $0.name == name && $0.number == host.number } }

        /// Lists the host and waits for the guest to see it.
        func open() async throws {
            try host.start(displayName: name, number: .drawn(digits: 4))
            try guest.startBrowsing()
            try await HostedTestSupport.until("the host is listed") { row != nil }
        }

        /// Dials the host and waits for both sides to be in, or for the dial to end: on a Mac whose firewall
        /// holds the test runner's incoming connections it ends as `.timedOut`.
        func join() async throws {
            try guest.dial(try #require(row), as: "Guest")
            try await HostedTestSupport.until("both are in, or the dial is over") {
                if case .ended = guest.phase { return true }
                return guest.pair.isConnected && host.pair.isConnected
            }
            try #require(guest.phase == .connected(host: name), "is a firewall holding the test runner's connections?")
        }

        /// Ends both.
        func close() {
            guest.leave()
            guest.stopBrowsing()
            host.stop()
        }
    }

    /// A namespace with no hosted session, or an unsound one, starts nothing.
    @Test func aSessionRefusesANamespaceThatDeclaresNoneOrIsUnsound() {
        let host = ProximityHostedSession(namespace: .packageTest, limits: Self.limits)
        #expect(throws: ProximityHostedError.notDeclared) { try host.start(displayName: "Host", number: .given("1")) }
        #expect(host.phase == .idle)
        let patience = ProximityGuestPatience(dial: .seconds(1), answer: .seconds(2), extraDials: 0, return: .seconds(1))
        let guest = ProximityGuestSession(namespace: .packageTest, limits: Self.limits, patience: patience)
        #expect(throws: ProximityHostedError.notDeclared) { try guest.startBrowsing() }

        let clash = ProximityNamespace.HostedSession(
            radio: ProximityNamespace.packageTest.family.radios.pair, joinCommitmentV1: "pktest.hosted.a.v1",
            joinTranscriptV1: "pktest.hosted.b.v1", sessionKeysV1: "pktest.hosted.c.v1", sealedFrameV1: "pktest.hosted.d.v1"
        )
        let unsound = ProximityNamespace.packageTest.declaring(clash)
        let refused = ProximityHostedSession(namespace: unsound, limits: Self.limits)
        #expect(throws: ProximityNamespaceError.self) { try refused.start(displayName: "Host", number: .given("1")) }
        let refusedGuest = ProximityGuestSession(namespace: unsound, limits: Self.limits, patience: patience)
        #expect(throws: ProximityNamespaceError.self) { try refusedGuest.startBrowsing() }
    }

    /// The first guest is in, the listing goes, both screens show one number, messages cross both ways, and
    /// the host's own word opens the session to the next guest, on a new secret.
    @Test func aGuestJoinsTheListingGoesAndTheNextGuestGetsANewSecret() async throws {
        let room = Room()
        defer { room.close() }
        try await room.open()
        try await room.join()
        let number = try #require(room.host.pair.checkNumber)
        #expect(room.guest.pair.checkNumber == number)
        #expect(number.count == 6)
        let binding = try #require(room.host.pair.binding)
        #expect(room.guest.pair.binding == binding)
        #expect(room.host.phase == .locked(guest: "Guest", isConnected: true))
        #expect(room.guest.phase == .connected(host: room.name))
        #expect(room.guest.pair.route?.interfaces.isEmpty == false)
        try await HostedTestSupport.until("the listing is withdrawn") { room.row == nil }

        var atHost: [Data] = []
        var atGuest: [Data] = []
        room.host.pair.onMessage = { atHost.append($0) }
        room.guest.pair.onMessage = { atGuest.append($0) }
        for index in 0..<20 {
            try room.guest.pair.send(Data("up \(index)".utf8))
            try room.host.pair.send(Data("down \(index)".utf8))
        }
        try await HostedTestSupport.until("every message arrived") { atHost.count == 20 && atGuest.count == 20 }
        #expect(atHost == (0..<20).map { Data("up \($0)".utf8) })
        #expect(atGuest == (0..<20).map { Data("down \($0)".utf8) })

        let listed = room.host.number
        room.host.admitAnother()
        try await HostedTestSupport.until("the guest hears the goodbye") { room.guest.phase == .ended(.hostEnded) }
        try await HostedTestSupport.until("the host is listed again") { room.row != nil }
        #expect(room.host.number == listed)
        try await room.join()
        #expect(room.guest.pair.binding != binding)
        #expect(room.guest.pair.binding == room.host.pair.binding)
    }

    /// A dropped guest comes back by itself to the same pair, and sends on.
    @Test func aDroppedGuestComesBackToTheSamePair() async throws {
        let room = Room()
        defer { room.close() }
        try await room.open()
        try await room.join()
        let binding = room.guest.pair.binding
        room.guest.dropConnection()
        #expect(room.guest.phase == .returning(host: room.name))
        try await HostedTestSupport.until("the guest is back", seconds: 40) {
            room.guest.pair.route?.isReturn == true && room.host.pair.route?.isReturn == true
        }
        #expect(room.guest.pair.binding == binding && room.host.pair.binding == binding)
        var heard: Data?
        room.host.pair.onMessage = { heard = $0 }
        try room.guest.pair.send(Data("back".utf8))
        try await HostedTestSupport.until("the message arrived") { heard == Data("back".utf8) }
    }

    /// A guest that leaves is not waited for: the host stays locked, unlisted, with nobody in.
    @Test func aGuestThatLeavesIsNotWaitedFor() async throws {
        let room = Room()
        defer { room.close() }
        try await room.open()
        try await room.join()
        room.guest.leave()
        #expect(room.guest.phase == .ended(.left))
        try await HostedTestSupport.until("the host hears it") {
            room.host.phase == .locked(guest: "Guest", isConnected: false)
        }
        #expect(!room.host.isWaitingForReturn && !room.host.isListed)
        #expect(room.host.pair.checkNumber == nil && room.host.pair.binding == nil)
    }

    /// A file goes each way, disk to disk, after the receiving app was asked.
    @Test func aFileCrossesEachWay() async throws {
        let room = Room()
        let folder = try HostedTestSupport.folder()
        defer {
            room.close()
            #expect(throws: Never.self) { try FileManager.default.removeItem(at: folder) }
        }
        try await room.open()
        try await room.join()
        let source = try HostedTestSupport.makeFile(in: folder, byteCount: 5 * 1_024 * 1_024 + 17)
        let bytes = try Data(contentsOf: source)
        for (index, (sender, receiver)) in [(room.host.pair, room.guest.pair), (room.guest.pair, room.host.pair)].enumerated() {
            let destination = folder.appendingPathComponent("incoming-\(index)")
            var asked: [ProximityFileOffer] = []
            receiver.onFileOffer = { offer in
                asked.append(offer)
                return .accept(ProximityFileDestination(url: destination, protection: .completeUntilFirstUserAuthentication))
            }
            let id = try sender.sendFile(at: source, named: "clip-\(index).mov")
            try await HostedTestSupport.until("file \(index) is whole on both sides") {
                sender.files.last?.state == .finished && receiver.files.last?.state == .finished
            }
            #expect(asked.map(\.id) == [id] && asked.first?.name == "clip-\(index).mov")
            #expect(asked.first?.sha256 == Data(SHA256.hash(data: bytes)))
            #expect(try Data(contentsOf: destination) == bytes)
        }
        #expect(try HostedTestSupport.contents(of: folder) == ["incoming-0", "incoming-1", source.lastPathComponent].sorted())
    }

    /// A hundred megabytes whose connection drops twice on the way: the guest finds its way back each time,
    /// the file carries on from a whole piece, the app is asked once, and what arrives is what was sent.
    @Test func aLargeFileCarriesOnAcrossDroppedConnections() async throws {
        let room = Room()
        let folder = try HostedTestSupport.folder()
        defer {
            room.close()
            #expect(throws: Never.self) { try FileManager.default.removeItem(at: folder) }
        }
        try await room.open()
        try await room.join()
        let source = try HostedTestSupport.makeFile(in: folder, byteCount: 100 * 1_024 * 1_024 + 3)
        let destination = folder.appendingPathComponent("incoming")
        var asked = 0, drops = 0
        let guest = room.guest
        guest.pair.onFileOffer = { _ in
            asked += 1
            return .accept(ProximityFileDestination(url: destination, protection: nil))
        }
        guest.pair.onFileChange = { transfer in
            let mark = (drops + 1) * 30 * 1_024 * 1_024
            guard transfer.state == .moving, transfer.bytesMoved > mark, drops < 2 else { return }
            drops += 1
            guest.dropConnection()
        }
        try room.host.pair.sendFile(at: source, named: "clip.mov")
        try await HostedTestSupport.until("the file is whole on both sides") {
            room.host.pair.files.last?.state == .finished && guest.pair.files.last?.state == .finished
        }
        let arrived = try #require(guest.pair.files.last)
        #expect(asked == 1 && drops == 2 && arrived.carriedOnFrom.count == 2)
        #expect(arrived.carriedOnFrom.allSatisfy { $0 >= 30 * 1_024 * 1_024 && $0.isMultiple(of: 1_024 * 1_024) })
        #expect(try Data(contentsOf: destination) == Data(contentsOf: source))
    }

    /// Two guests: the second, holding a row from before the first got in, is not let in.
    @Test func aSecondGuestIsNotLetIn() async throws {
        let room = Room()
        let second = ProximityGuestSession(
            namespace: .hostedTest, limits: Self.limits,
            patience: ProximityGuestPatience(dial: .seconds(5), answer: .seconds(5), extraDials: 0, return: .seconds(5))
        )
        defer {
            second.leave()
            second.stopBrowsing()
            room.close()
        }
        try await room.open()
        try second.startBrowsing()
        try await HostedTestSupport.until("the second guest sees the host") {
            second.listings.contains { $0.name == room.name }
        }
        let stale = try #require(second.listings.first { $0.name == room.name })
        try await room.join()
        do {
            try second.dial(stale, as: "Second")
        } catch {
            #expect(error as? ProximityHostedError == .listingGone)
            return
        }
        try await HostedTestSupport.until("the second dial is over") {
            if case .ended = second.phase { return true }
            return false
        }
        #expect(second.pair.checkNumber == nil)
        #expect(room.host.phase == .locked(guest: "Guest", isConnected: true))
    }
}
