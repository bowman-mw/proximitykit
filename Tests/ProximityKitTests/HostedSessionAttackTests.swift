// HostedSessionAttackTests.swift
// ProximityKitTests
//
// The hosted session against a device that does not play by its rules, and against sends that never
// return: a stranger who stalls and finishes later, one who guesses, one who copies listings, one who
// says nothing; and what must be gone once a dial, a guest or a whole session is let go.

import CryptoKit
import Foundation
@testable import ProximityKit
import Testing

/// A guest that speaks the join by hand, one step at a time.
@MainActor final class HostedHandGuest {
    private let join: HostedGuestJoin
    private let stream: any HostedByteStream
    private var joined: HostedJoined?
    /// Its connection.
    let cable: FakeHostedCable

    /// Dials the host's listing.
    init(in air: FakeHostedAir) async throws {
        let listing = try #require(air.live)
        join = HostedGuestJoin(to: listing.listing, labels: ProximityNamespace.hostedTestGroup)
        let connection = air.dial(listing.endpointID)
        cable = try #require(air.cables.last)
        stream = try await connection.openStream()
    }

    /// Commits, and reads the host's word: from an answer on it knows what the number would be.
    func commit() async throws -> HostedJoinMessage {
        try await HostedFraming.send(HostedJoinMessage.commit(join.commitment).bytes, on: stream)
        let answer = try await HostedFraming.receiveJoinMessage(from: stream)
        if case .answer = answer { joined = try join.finish(answer) }
        return answer
    }

    /// Reveals and gives its name, as the last step of the join, and says goodbye right behind it if it `leaves`.
    func finish(name: String, leaves: Bool = false) async throws {
        let joined = try #require(joined)
        var seals = try joined.keys.seals(streamID: stream.streamID, asHost: false)
        try await HostedFraming.send(join.reveal.bytes, on: stream)
        try await HostedFraming.send(try seals.seal.seal(.hello, Data(name.utf8)), on: stream)
        guard leaves else { return }
        try await HostedFraming.send(try seals.seal.seal(.goodbye, Data()), on: stream)
    }

    /// Says that it is the guest coming back, and nothing after that.
    func claimReturn() async throws {
        try await HostedFraming.send(HostedJoinMessage.returning(random: Data(repeating: 7, count: 32)).bytes, on: stream)
    }

    /// The next plain word of the host.
    func hear() async throws -> HostedJoinMessage { try await HostedFraming.receiveJoinMessage(from: stream) }
}

/// A stranger gets nobody's place, ten guesses at the most, and holds nothing up; what is let go is gone: eighteen cells.
@Suite @MainActor struct HostedSessionAttackTests {

    /// Waits for the host's door to be empty.
    static func emptied(_ host: ProximityHostedSession) async throws {
        try await HostedTestSupport.until("nobody is at the door") { host.arrivals.isEmpty }
    }

    /// Breaks `count` joins off after the host's answer.
    static func guess(_ count: Int, at room: HostedFakeRoom) async throws {
        for _ in 0..<count {
            let middle = try await HostedHandGuest(in: room.air)
            guard case .answer = try await middle.commit() else {
                Issue.record("the host refused a join too early")
                return
            }
            middle.cable.cut()
            try await emptied(room.host)
        }
    }

    // MARK: Who gets the place

    /// A stranger commits, hears the answer and stalls; a guest gets in, and drops. The stranger finishes
    /// now, while the host waits: it is refused, and gets neither the guest's place nor its files.
    @Test func aStalledJoinCannotTakeThePlaceOfADroppedGuest() async throws {
        let room = HostedFakeRoom()
        let row = try await room.open()
        let stranger = try await HostedHandGuest(in: room.air)
        guard case .answer = try await stranger.commit() else { throw HostedJoinError.unexpectedMessage }
        try room.guest.dial(row, as: "Guest")
        try await room.bothIn("the guest is in")
        #expect(room.host.arrivals.count == 1, "everyone else at the door is sent away")
        let binding = room.host.pair.binding
        room.guest.returnsByItself = false
        room.air.cables.last?.cut()
        try await HostedTestSupport.until("the host waits") { room.host.isWaitingForReturn && room.host.isListed }
        try await stranger.finish(name: "Stranger")
        #expect(try await stranger.hear() == .refused)
        try await Task.sleep(for: .milliseconds(50))
        #expect(room.host.phase == .locked(guest: "Guest", isConnected: false))
        #expect(room.host.pair.link == nil && room.host.pair.binding == binding)
        room.guest.returnsByItself = true
        try await room.bothIn("the guest is back")
        #expect(room.host.pair.binding == binding)
    }

    /// The same with nobody sent away: each rule holds alone. A join is only let in through the listing it
    /// came in on, and a pair never takes a second secret.
    @Test func aJoinIsOnlyLetInThroughItsOwnListing() async throws {
        let room = HostedFakeRoom()
        _ = try await room.open()
        let stranger = try await HostedHandGuest(in: room.air)
        guard case .answer = try await stranger.commit() else { throw HostedJoinError.unexpectedMessage }
        room.air.killListener()
        try await HostedTestSupport.until("it is listed again") { room.host.isListed }
        try await stranger.finish(name: "Stranger")
        #expect(try await stranger.hear() == .refused)
        #expect(room.host.phase == .open)

        let first = try HostedJoinTests.joined().host.secret, second = try HostedJoinTests.joined().host.secret
        let pair = ProximityHostedPair(limits: HostedFakeRoom.limits, timing: HostedFakeRoom.timing)
        #expect(pair.begin(secret: first, peerName: "First"))
        #expect(!pair.begin(secret: second, peerName: "Second"))
        #expect(pair.binding == first.binding && pair.peerName == "First")
        #expect(first.isSame(as: first) && !first.isSame(as: second) && !first.isSame(as: nil))
    }

    // MARK: Guesses

    /// A device in the middle that breaks off every join whose number does not suit it gets ten. Listing
    /// again, the app coming back and another guest in between change nothing; a start by the app does.
    @Test func aDeviceInTheMiddleGetsTenGuessesAtAHost() async throws {
        let room = HostedFakeRoom()
        let row = try await room.open()
        try await Self.guess(4, at: room)
        room.air.killListener()
        room.host.appBecameActive()
        try await HostedTestSupport.until("it is listed again") { room.host.isListed && room.guest.listings.first?.id != row.id }
        try await Self.guess(3, at: room)
        try room.guest.dial(try #require(room.guest.listings.first), as: "Guest")
        try await room.bothIn("a guest gets in all the same")
        room.air.cables.last?.cut()
        try await room.bothIn("and back in")
        room.host.admitAnother()
        #expect(room.host.phase == .open)
        try await Self.guess(2, at: room)
        #expect(room.host.phase == .open, "nine so far: neither the guest's join nor its return counts")
        try await Self.guess(1, at: room)
        #expect(room.host.phase == .failed(.tooManyUnfinishedJoins) && room.air.live == nil)
        room.host.appBecameActive()
        room.host.admitAnother()
        #expect(room.host.phase == .failed(.tooManyUnfinishedJoins) && room.air.live == nil && !room.host.isListed)
        try room.host.start(displayName: "Host", number: .given("42"))
        try await Self.guess(9, at: room)
        #expect(room.host.phase == .open)
    }

    /// Joins under way count too, so guessing side by side gains nothing; and a guest that gets in and is
    /// gone without a word has only had another guess.
    @Test func guessingSideBySideOrVanishingAfterwardsGainsNothing() async throws {
        let room = HostedFakeRoom()
        _ = try await room.open()
        try await Self.guess(7, at: room)
        var middles: [HostedHandGuest] = []
        for _ in 0..<3 {
            let middle = try await HostedHandGuest(in: room.air)
            guard case .answer = try await middle.commit() else { throw HostedJoinError.unexpectedMessage }
            middles.append(middle)
        }
        #expect(try await HostedHandGuest(in: room.air).commit() == .refused, "the eleventh gets no answer")
        #expect(room.host.phase == .open)
        middles[0].cable.cut()
        middles[1].cable.cut()
        try await HostedTestSupport.until("two are gone") { room.host.arrivals.count == 1 }
        #expect(room.host.phase == .open)
        try await middles[2].finish(name: "Middle")
        try await HostedTestSupport.until("it is in") { room.host.phase == .locked(guest: "Middle", isConnected: true) }
        middles[2].cable.cut()
        try await HostedTestSupport.until("the last guess is spent") { room.host.phase == .failed(.tooManyUnfinishedJoins) }
        #expect(room.air.live == nil && room.host.pair.binding == nil)
    }

    /// Plays a host that answers a commitment twice.
    ///
    /// - Returns: Whether the guest revealed.
    static func answerTwice(on stream: any HostedByteStream, through listing: HostedListing) async -> Bool {
        do {
            guard case .commit(let commitment) = try await HostedFraming.receiveJoinMessage(from: stream) else { return false }
            for _ in 0..<2 {
                let join = HostedHostJoin(through: listing, commitment: commitment, labels: ProximityNamespace.hostedTestGroup)
                try await HostedFraming.send(join.answer.bytes, on: stream)
            }
            guard case .reveal = try await HostedFraming.receiveJoinMessage(from: stream) else { return false }
            return true
        } catch {
            Issue.record(error)
            return false
        }
    }

    /// One that finishes each join and leaves without a word has seen a number each time. An app that opens
    /// the session again by itself does not give it one try after another.
    @Test func joiningOnlyToLeaveIsAGuessToo() async throws {
        let room = HostedFakeRoom()
        _ = try await room.open()
        for count in 1...HostedJoinLimit.maximumUnfinished {
            let middle = try await HostedHandGuest(in: room.air)
            guard case .answer = try await middle.commit() else { throw HostedJoinError.unexpectedMessage }
            try await middle.finish(name: "Middle", leaves: true)
            try await HostedTestSupport.until("guest \(count) has left") { room.host.phase == .locked(guest: "Middle", isConnected: false) }
            room.host.admitAnother()
            #expect((room.host.phase == .open) == (count < HostedJoinLimit.maximumUnfinished))
        }
        #expect(room.host.phase == .failed(.tooManyUnfinishedJoins))
    }

    /// The other way round: a host that answers and breaks off gets ten dials out of a guest, and the
    /// guest reveals once a dial, however often it is answered.
    @Test func aDeviceInTheMiddleGetsTenGuessesAtAGuest() async throws {
        let room = HostedFakeRoom()
        var reveals = 0
        let listing = HostedListing(for: .anyone(name: "Host", number: "42"))
        room.air.plant(listing) { connection in
            Task {
                do {
                    try await connection.serveStreams { stream in
                        if await Self.answerTwice(on: stream, through: listing) { reveals += 1 }
                    }
                } catch {
                    Issue.record(error)
                }
            }
        }
        try room.guest.startBrowsing()
        try await HostedTestSupport.until("the listing is seen") { !room.guest.listings.isEmpty }
        let row = try #require(room.guest.listings.first)
        for dial in 1...HostedJoinLimit.maximumUnfinished {
            try room.guest.dial(row, as: "Guest")
            try await HostedTestSupport.until("dial \(dial) is over") {
                if case .ended(.failed) = room.guest.phase { return true }
                return false
            }
            try await HostedTestSupport.until("the reveal is counted") { reveals == dial }
        }
        #expect(throws: ProximityHostedError.tooManyUnfinishedJoins) { try room.guest.dial(row, as: "Guest") }
        try room.guest.startBrowsing()
        #expect(throws: ProximityHostedError.tooManyUnfinishedJoins, "it was browsing already") {
            try room.guest.dial(row, as: "Guest")
        }
        room.guest.stopBrowsing()
        try room.guest.startBrowsing()
        try await HostedTestSupport.until("the listing is seen again") { !room.guest.listings.isEmpty }
        #expect(throws: Never.self) { try room.guest.dial(row, as: "Guest") }
        room.guest.leave()
    }

    /// A host that answers and then says nothing is a host that answered: the guest has revealed, so it
    /// does not dial again, however long the silence. One dial, one guess.
    @Test func aDialIsNeverDialedAgainAfterAnAnswer() async throws {
        let room = HostedFakeRoom(answer: HostedFakeRoom.shortAnswer)
        let listing = HostedListing(for: .anyone(name: "Host", number: "42"))
        var reveals = 0
        room.air.plant(listing) { connection in
            Task {
                do {
                    try await connection.serveStreams { stream in
                        if await Self.answerOnce(on: stream, through: listing) { reveals += 1 }
                    }
                } catch {
                    guard !(error is CancellationError) else { return }
                    Issue.record(error)
                }
            }
        }
        try room.guest.startBrowsing()
        try await HostedTestSupport.until("the listing is seen") { !room.guest.listings.isEmpty }
        try room.guest.dial(try #require(room.guest.listings.first), as: "Guest")
        try await HostedTestSupport.until("the guest reveals") { reveals == 1 }
        let dials = room.air.dialed.count
        try await Task.sleep(for: .milliseconds(600))
        #expect(room.air.dialed.count == dials && reveals == 1 && room.guest.phase == .dialing(host: "Host"))
        room.guest.leave()
    }

    /// Plays a host that answers a commitment, hears the reveal and falls silent.
    ///
    /// - Returns: Whether the guest revealed. False when it gave this connection up first.
    static func answerOnce(on stream: any HostedByteStream, through listing: HostedListing) async -> Bool {
        do {
            guard case .commit(let commitment) = try await HostedFraming.receiveJoinMessage(from: stream) else { return false }
            let join = HostedHostJoin(through: listing, commitment: commitment, labels: ProximityNamespace.hostedTestGroup)
            try await HostedFraming.send(join.answer.bytes, on: stream)
            guard case .reveal = try await HostedFraming.receiveJoinMessage(from: stream) else { return false }
            return true
        } catch {
            return false
        }
    }

    /// The answer comes in the very moment its connection was given up: the guest does not reveal on it.
    @Test func aConnectionThatWasGivenUpNeverReveals() async throws {
        let cable = FakeHostedCable(), listing = HostedListing(for: .anyone(name: "Host", number: "42"))
        let stream = try await cable.guestEnd.openStream()
        let greeting = HostedGuestGreeting(
            stream: stream, connection: { cable.guestEnd }, labels: ProximityNamespace.hostedTestGroup,
            limits: HostedFakeRoom.limits, timing: HostedFakeRoom.timing
        )
        var isRevealed: Bool?
        let host = Task {
            try await cable.hostEnd.serveStreams { isRevealed = await Self.answerOnce(on: $0, through: listing) }
        }
        await #expect(throws: CancellationError.self) {
            try await greeting.join(listing, name: "Guest") { throw CancellationError() }
        }
        try await Task.sleep(for: .milliseconds(50))
        #expect(isRevealed == nil, "the host still waits for a reveal")
        host.cancel()
        cable.cut()
    }

    // MARK: The guest before

    /// The host lets a guest go and takes the next one while the old connection still lingers. A message,
    /// a file's stop and an offer of the old guest's reach nobody.
    @Test func theLastGuestIsNotHeardAsTheNext() async throws {
        let room = HostedFakeRoom(timing: HostedFakeRoom.timing { $0.flush = .seconds(600) })
        try await room.join()
        var heard: [Data] = [], asked = 0
        room.host.pair.onMessage = { heard.append($0) }
        room.host.pair.onFileOffer = { _ in
            asked += 1
            return .refuse
        }
        let old = try #require(room.guest.pair.link), oldAtHost = try #require(room.host.pair.link)
        var stream = try await old.openStream()
        try room.guest.pair.send(Data([1]))
        try await HostedTestSupport.until("the old guest is heard while it is in") { heard == [Data([1])] }
        try await Task.sleep(for: .milliseconds(20))
        room.host.admitAnother()
        // Not one wait since: the old guest does not know yet, and says all this over a link that still reads.
        try old.enqueue(.message, Data([2]))
        try old.enqueue(.fileStop, HostedFileStop(id: UUID(), reason: .canceled).bytes)
        let offer = ProximityFileOffer(id: UUID(), name: "clip", byteCount: 10, sha256: Data(count: 32))
        try await stream.send(.fileOffer, try JSONEncoder().encode(offer))
        #expect(oldAtHost.isOpen)
        let next = HostedFakeRoom.guest(in: room.air)
        try next.startBrowsing()
        try await HostedTestSupport.until("the host is listed") { !next.listings.isEmpty }
        try next.dial(try #require(next.listings.first), as: "Next")
        try await HostedTestSupport.until("the next one is in") { room.host.phase == .locked(guest: "Next", isConnected: true) }
        try await Task.sleep(for: .milliseconds(100))
        #expect(heard == [Data([1])] && asked == 0)
        #expect(room.host.pair.files.isEmpty && room.host.pair.stoppedUnseen.isEmpty)
        oldAtHost.close()
    }

    // MARK: Copies of a listing

    /// A copy of the picked listing turns up in the middle of a dial. The dial stays where it is.
    @Test func aCopyDoesNotDrawADialAway() async throws {
        let room = HostedFakeRoom()
        let row = try await room.open()
        room.air.holdsNewCables = true
        try room.guest.dial(row, as: "Guest")
        room.air.plant(try #require(room.air.live).listing)
        room.air.plant(HostedListing(for: .anyone(name: "Host", number: "42")))
        try await HostedTestSupport.until("the copies are seen") { room.guest.listings.count == 3 }
        room.air.cables.last?.held = []
        try await room.bothIn("the guest is in where it dialed")
        #expect(room.air.cables.count == 1)
    }

    /// Copies of the waiting host's listing keep turning up while the guest is on its way back through the
    /// real one. The try is not given up for any of them.
    @Test func copiesDoNotBreakAGoodReturnOff() async throws {
        let room = HostedFakeRoom()
        try await room.join()
        room.guest.returnsByItself = false
        room.air.cables.last?.cut()
        try await HostedTestSupport.until("the host waits") { room.host.isWaitingForReturn && room.host.isListed }
        let waiting = try #require(room.air.live)
        room.air.holdsNewCables = true
        try await HostedTestSupport.until("the guest sees it") { room.guest.sightings.contains { $0.listing == waiting.listing } }
        room.guest.returnsByItself = true
        let id = try #require(room.guest.attempt?.id)
        for count in 1...5 {
            room.air.plant(waiting.listing)
            try await HostedTestSupport.until("the copy is seen") {
                room.guest.sightings.filter { $0.listing == waiting.listing }.count == count + 1
            }
        }
        #expect(room.guest.attempt?.id == id && room.air.dialed.count == 2)
        room.air.cables.last?.held = []
        try await room.bothIn("the guest is back")
        #expect(room.air.dialed.last == waiting.endpointID && room.air.dialed.count == 2)
    }

    /// The first try at the real listing comes to nothing, and new copies keep coming. The real one's next
    /// turn comes before any copy that turned up after it.
    @Test func newCopiesDoNotPushTheHostBack() async throws {
        let room = HostedFakeRoom(timing: HostedFakeRoom.timing { $0.returnAttempt = .seconds(1) })
        try await room.join()
        room.guest.returnsByItself = false
        room.air.cables.last?.cut()
        try await HostedTestSupport.until("the host waits") { room.host.isWaitingForReturn && room.host.isListed }
        let waiting = try #require(room.air.live)
        try await HostedTestSupport.until("the guest sees it") { room.guest.sightings.contains { $0.listing == waiting.listing } }
        room.air.holdsNewCables = true
        room.guest.returnsByItself = true
        for _ in 0..<5 { room.air.plant(waiting.listing) }
        room.air.holdsNewCables = false
        try await HostedTestSupport.until("a second try") { room.air.dialed.count >= 3 }
        #expect(room.air.dialed[1] == waiting.endpointID && room.air.dialed[2] == waiting.endpointID)
        try await room.bothIn("the guest is back")
    }

    /// Copies that come and go under the guest's tries get it to dial at once a few times, not for ever.
    @Test func listingsThatComeAndGoDoNotKeepAGuestDialing() async throws {
        let room = HostedFakeRoom(timing: HostedFakeRoom.timing { $0.retryPause = .seconds(600) })
        try await room.join()
        room.guest.returnsByItself = false
        room.air.cables.last?.cut()
        try await HostedTestSupport.until("the host waits") { room.host.isWaitingForReturn && room.host.isListed }
        let waiting = try #require(room.air.live)
        waiting.isShown = false
        room.air.publish()
        try await HostedTestSupport.until("it is hidden") { room.guest.sightings.isEmpty }
        room.guest.returnsByItself = true
        for _ in 0..<12 {
            let copy = room.air.plant(waiting.listing)
            try await HostedTestSupport.until("the copy is seen") { !room.guest.sightings.isEmpty }
            copy.isShown = false
            room.air.publish()
            try await HostedTestSupport.until("the copy is gone") { room.guest.sightings.isEmpty }
        }
        #expect(room.air.dialed.count == 1 + 1 + HostedPursuit.maximumFollows)
        #expect(room.guest.phase == .returning(host: "Host"))
    }

    // MARK: Places at the door

    /// Connections that say nothing hold every place. The next one takes the oldest one's; ones that have
    /// spoken keep theirs.
    @Test func silentConnectionsMakeRoom() async throws {
        let room = HostedFakeRoom()
        let row = try await room.open()
        let live = try #require(room.air.live)
        for _ in 0..<ProximityHostedSession.maximumArrivals { _ = room.air.dial(live.endpointID) }
        #expect(room.host.arrivals.count == ProximityHostedSession.maximumArrivals)
        let oldest = try #require(room.host.arrivals.min { $0.value.arrivedAt < $1.value.arrivedAt }).key
        try room.guest.dial(row, as: "Guest")
        #expect(room.host.arrivals[oldest] == nil && room.host.arrivals.count == ProximityHostedSession.maximumArrivals)
        try await room.bothIn("the guest is in")

        room.host.admitAnother()
        for _ in 0..<ProximityHostedSession.maximumArrivals { _ = try await HostedHandGuest(in: room.air).commit() }
        let spoken = Set(room.host.arrivals.keys)
        _ = room.air.dial(try #require(room.air.live).endpointID)
        #expect(Set(room.host.arrivals.keys) == spoken)
    }

    /// Strangers who say they are the guest coming back, and never prove it, hold every place. The guest
    /// gets one all the same, and gets in.
    @Test func unprovenReturnsMakeRoomForTheGuest() async throws {
        let room = HostedFakeRoom()
        try await Self.claims(ProximityHostedSession.maximumArrivals, in: room)
        room.guest.returnsByItself = true
        try await room.bothIn("the guest is back")
    }

    /// One who says so and does not prove it is gone soon, long before a join would be.
    @Test func anUnprovenReturnIsSoonGone() async throws {
        let room = HostedFakeRoom(timing: HostedFakeRoom.timing { $0.returnProof = .milliseconds(100) })
        try await Self.claims(1, in: room)
        try await Self.emptied(room.host)
        #expect(room.host.isWaitingForReturn)
    }

    /// Drops the guest and fills `count` places with strangers who say they are it.
    static func claims(_ count: Int, in room: HostedFakeRoom) async throws {
        try await room.join()
        room.guest.returnsByItself = false
        room.air.cables.last?.cut()
        try await HostedTestSupport.until("the host waits") { room.host.isWaitingForReturn && room.host.isListed }
        for _ in 0..<count { try await HostedHandGuest(in: room.air).claimReturn() }
        guard count > 1 else { return }
        try await HostedTestSupport.until("all have spoken") { room.host.arrivals.values.filter(\.claimsReturn).count == count }
    }

    // MARK: Letting go

    /// Sends that never return, on both sides: a dial that is given up, its session and the host's let go
    /// of everything but the sends themselves.
    @Test func aSendThatNeverReturnsKeepsNothing() async throws {
        let air = FakeHostedAir()
        air.holdsNewCables = true
        var guest: ProximityGuestSession? = HostedFakeRoom.guest(in: air)
        var host: ProximityHostedSession? = ProximityHostedSession(
            namespace: .hostedTest, limits: HostedFakeRoom.limits, timing: HostedFakeRoom.timing, transport: FakeHostedRadio(air)
        )
        try host?.start(displayName: "Host", number: .given("42"))
        try guest?.startBrowsing()
        try await HostedTestSupport.until("the host is listed") { guest?.listings.isEmpty == false }
        try guest?.dial(try #require(guest?.listings.first), as: "Guest")
        // `weak let` needs Swift 6.3, and the package builds with 6.2.
        weak var weakGuest: ProximityGuestSession?
        weakGuest = guest
        weak var weakHost: ProximityHostedSession?
        weakHost = host
        weak var attempt: HostedAttempt?
        attempt = guest?.attempt
        weak var door: HostedDoor?
        door = guest?.attempt?.door
        try await Task.sleep(for: .milliseconds(50))
        let cable = try #require(air.cables.first)
        guest?.leave()
        try await HostedTestSupport.until("the dial is gone") { attempt == nil && door == nil }
        guest = nil
        try await HostedTestSupport.until("the guest is gone") { weakGuest == nil && cable.isClosed }

        // The host's answer is the send that sticks here.
        air.holdsNewCables = false
        let connection = air.dial(try #require(air.live).endpointID)
        let second = try #require(air.cables.last)
        second.held = [.host]
        let stream = try await connection.openStream()
        try await HostedFraming.send(HostedJoinMessage.commit(Data(count: 32)).bytes, on: stream)
        try await HostedTestSupport.until("the host is answering") { host?.arrivals.values.contains(where: \.wasAnswered) == true }
        try await Task.sleep(for: .milliseconds(20))
        host = nil
        try await HostedTestSupport.until("the host is gone") { weakHost == nil && second.isClosed }
        cable.held = []
        second.held = []
    }

    /// An app that lets go of a connected host ends it, and the guest hears so.
    @Test func aConnectedHostThatIsLetGoEnds() async throws {
        let air = FakeHostedAir()
        let guest = HostedFakeRoom.guest(in: air)
        var host: ProximityHostedSession? = ProximityHostedSession(
            namespace: .hostedTest, limits: HostedFakeRoom.limits, timing: HostedFakeRoom.timing, transport: FakeHostedRadio(air)
        )
        try host?.start(displayName: "Host", number: .given("42"))
        try guest.startBrowsing()
        try await HostedTestSupport.until("the host is listed") { !guest.listings.isEmpty }
        try guest.dial(try #require(guest.listings.first), as: "Guest")
        try await HostedTestSupport.until("both are in") { guest.pair.isConnected && host?.pair.link?.hasHeardFrame == true }
        weak var weakHost: ProximityHostedSession?
        weakHost = host
        host = nil
        try await HostedTestSupport.until("the host is gone") { weakHost == nil }
        try await HostedTestSupport.until("the guest hears it") { guest.phase == .ended(.hostEnded) }
    }
}
