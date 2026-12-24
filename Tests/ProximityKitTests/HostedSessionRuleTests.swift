// HostedSessionRuleTests.swift
// ProximityKitTests
//
// The hosted session's rules in a room without a radio (`FakeHostedAir`), where a cell can do on purpose
// what a real one does when it likes: replace a listing in the middle of a dial, end a listener while the
// app is away, cut a connection under a send that will never return, or fall silent.

import Foundation
@testable import ProximityKit
import Testing

/// A host and its guests in one fake room.
@MainActor final class HostedFakeRoom {

    /// Quick beats and retries, and every wait that ends something out of the way: the package's other
    /// suites may hold the main actor for seconds. A cell about one of those waits shortens that one.
    static let timing = HostedTiming(
        beat: .milliseconds(20), silence: .seconds(600), joinDeadline: .seconds(600), returnProof: .seconds(600),
        replacementGrace: .seconds(600), returnAttempt: .seconds(600), retryPause: .milliseconds(20),
        goodbyeWait: .seconds(600), flush: .milliseconds(10)
    )

    /// ``timing`` with one wait changed.
    static func timing(_ edit: (inout HostedTiming) -> Void) -> HostedTiming {
        var timing = timing
        edit(&timing)
        return timing
    }
    static let limits = ProximityHostedLimits(messageBytes: 1_024, fileBytes: 16 * 1_024 * 1_024)

    let air = FakeHostedAir()
    let host: ProximityHostedSession
    let guest: ProximityGuestSession

    /// A room whose guest gives a connection up after `answer`, up to `extraDials` times.
    init(
        timing: HostedTiming = HostedFakeRoom.timing, answer: Duration = .seconds(600), extraDials: Int = 3,
        namespace: ProximityNamespace = .hostedTest
    ) {
        host = ProximityHostedSession(
            namespace: namespace, limits: Self.limits, timing: timing, transport: FakeHostedRadio(air)
        )
        guest = Self.guest(in: air, timing: timing, answer: answer, extraDials: extraDials, namespace: namespace)
    }

    /// Another guest in the room, as patient as a person.
    static func guest(
        in air: FakeHostedAir, timing: HostedTiming = HostedFakeRoom.timing, answer: Duration = .seconds(600),
        extraDials: Int = 3, return: Duration = .seconds(3_600),
        namespace: ProximityNamespace = .hostedTest
    ) -> ProximityGuestSession {
        let patience = ProximityGuestPatience(
            dial: .seconds(3_600), answer: answer, extraDials: extraDials, return: `return`, answerFloor: .zero
        )
        return ProximityGuestSession(
            namespace: namespace, limits: limits, patience: patience, timing: timing, transport: FakeHostedRadio(air)
        )
    }

    /// A short wait for the host's answer. A busy machine may use it up on a good connection too, so a
    /// cell must not count on exactly one more dial.
    static let shortAnswer: Duration = .milliseconds(150)

    /// Lists the host and lets the guest see it.
    func open() async throws -> ProximityHostedListing {
        try host.start(displayName: "Host", number: .given("42"))
        try guest.startBrowsing()
        try await HostedTestSupport.until("the host is listed") { host.isListed && !guest.listings.isEmpty }
        return try #require(guest.listings.first)
    }

    /// Lets the guest in.
    func join() async throws {
        let row = try await open()
        try guest.dial(row, as: "Guest")
        try await bothIn("both are in")
    }

    /// Waits for both sides to be connected, and for the host to have heard the guest.
    func bothIn(_ what: String) async throws {
        try await HostedTestSupport.until(what) {
            guest.pair.isConnected && host.pair.isConnected && host.pair.link?.hasHeardFrame == true
        }
    }
}

/// Who gets in, who gets back in, and what a dead listener or a listing that goes away does: nineteen cells.
@Suite @MainActor struct HostedSessionRuleTests {

    /// The host lists under its number until someone is in, and is then off the air. Its app opens it again
    /// under the same number.
    @Test func theListingGoesWhenSomeoneIsInAndComesBackWhenTheAppSays() async throws {
        let room = HostedFakeRoom()
        #expect(room.host.phase == .idle && !room.host.isListed)
        try await room.join()
        #expect(room.host.phase == .locked(guest: "Guest", isConnected: true))
        #expect(room.air.live == nil && !room.host.isListed)
        #expect(room.guest.pair.checkNumber == room.host.pair.checkNumber && room.host.pair.checkNumber != nil)
        #expect(room.guest.pair.route?.isReturn == false && room.guest.pair.peerName == "Host")
        #expect(throws: ProximityHostedError.busy) { try room.host.start(displayName: "Other", number: .given("1")) }
        room.host.admitAnother()
        #expect(room.host.phase == .open && room.host.number == "42" && room.host.displayName == "Host")
        #expect(room.air.live?.listing.audience == .anyone(name: "Host", number: "42"))
        try await HostedTestSupport.until("the guest hears it") { room.guest.phase == .ended(.hostEnded) }
        #expect(room.guest.pair.checkNumber == nil && room.guest.pair.binding == nil)
        room.host.stop()
        #expect(room.host.phase == .idle && room.host.number.isEmpty && room.air.live == nil)
    }

    /// Two guests dial at the same moment. One is in, the other is told no.
    @Test func ofTwoGuestsAtOnceOneIsIn() async throws {
        let room = HostedFakeRoom()
        let row = try await room.open()
        let second = HostedFakeRoom.guest(in: room.air)
        try second.startBrowsing()
        try await HostedTestSupport.until("both see it") { !second.listings.isEmpty }
        try room.guest.dial(row, as: "One")
        try second.dial(try #require(second.listings.first), as: "Two")
        try await HostedTestSupport.until("one is in and one is refused") {
            let phases = [room.guest.phase, second.phase]
            return phases.contains(.connected(host: "Host")) && phases.contains(.ended(.refused))
        }
        let name = room.guest.pair.isConnected ? "One" : "Two"
        #expect(room.host.phase == .locked(guest: name, isConnected: true))
    }

    /// **The first device fault.** The host's listing is replaced while the guest dials the old one, which
    /// reaches nobody. The dial stays while the old one is still shown, because a copy looks the same, and
    /// moves the moment it goes. The guest is in through the new one, with an hour of its app's patience left.
    @Test func aDialFollowsAListingThatIsReplacedUnderIt() async throws {
        let room = HostedFakeRoom()
        room.air.keepsStaleListings = true
        let row = try await room.open()
        // The old listing is still shown when the person taps it, and nobody answers there any more.
        room.host.stop()
        try room.guest.dial(row, as: "Guest")
        #expect(room.guest.phase == .dialing(host: "Host"))
        try room.host.start(displayName: "Host", number: .given("42"))
        try await HostedTestSupport.until("both are shown") { room.guest.listings.count == 2 }
        #expect(room.air.cables.count == 1)
        room.air.forgetStaleListings()
        try await room.bothIn("the guest is in through the replacement")
        #expect(room.air.cables.count == 2 && room.air.cables.first?.isDead == true)
    }

    /// The same fault with a gap: the old listing goes first, and the new one comes a moment later.
    @Test func aDialWaitsAMomentForAReplacement() async throws {
        let room = HostedFakeRoom()
        let row = try await room.open()
        room.host.stop()
        // Dialed before the browse has said that the row is gone.
        try room.guest.dial(row, as: "Guest")
        try await HostedTestSupport.until("the row is gone") { room.guest.listings.isEmpty }
        #expect(room.guest.phase == .dialing(host: "Host"))
        try room.host.start(displayName: "Host", number: .given("42"))
        try await room.bothIn("the guest is in through the replacement")
    }

    /// The same fault with nothing in the old listing's place: the dial stops after the short wait, not
    /// after the app's hour, and a host of another name or number is left alone.
    @Test func aDialToAListingThatIsWithdrawnStops() async throws {
        let room = HostedFakeRoom(timing: HostedFakeRoom.timing { $0.replacementGrace = .milliseconds(200) })
        let row = try await room.open()
        room.host.stop()
        try room.guest.dial(row, as: "Guest")
        try room.host.start(displayName: "Host", number: .given("43"))
        try await HostedTestSupport.until("the dial stops") { room.guest.phase == .ended(.listingWithdrawn) }
        #expect(room.host.phase == .open)
        #expect(throws: ProximityHostedError.listingGone) { try room.guest.dial(row, as: "Guest") }
    }

    /// **The second device fault, while open.** The listener dies with the app away, and every try to
    /// bring it back there fails. When the app says it is in front, the session is listed again: the same
    /// phase and number, and a guest gets in.
    @Test func aListenerThatDiesWhileTheAppIsAwayIsBackWhenItReturns() async throws {
        let room = HostedFakeRoom()
        _ = try await room.open()
        room.air.refusesListeners = true
        room.air.killListener()
        #expect(!room.host.isListed && room.host.phase == .open)
        try await HostedTestSupport.until("the tries are used up") { room.host.phase != .open }
        room.air.refusesListeners = false
        try await Task.sleep(for: HostedFakeRoom.timing.retryPause * 3)
        #expect(room.air.live == nil, "nothing is tried for ever in the background")
        room.host.appBecameActive()
        #expect(room.host.phase == .open && room.host.number == "42")
        try await HostedTestSupport.until("it is listed again") { room.host.isListed && room.guest.listings.count == 1 }
        try room.guest.dial(try #require(room.guest.listings.first), as: "Guest")
        try await room.bothIn("a guest gets in")
    }

    /// **The second device fault, while waiting for a dropped guest,** as it happened: the phase, the
    /// number and the secret are the same afterwards, and the guest is back without anyone's help. Both
    /// devices' apps were away, so the guest's browse died too.
    @Test func aListenerThatDiesWhileAGuestIsAwayKeepsTheSecret() async throws {
        let room = HostedFakeRoom()
        try await room.join()
        let binding = room.host.pair.binding, number = room.host.pair.checkNumber
        room.air.refusesListeners = true
        room.air.cables.last?.cut()
        try await HostedTestSupport.until("the host waits") { room.host.phase == .locked(guest: "Guest", isConnected: false) }
        try await Task.sleep(for: HostedFakeRoom.timing.retryPause * 10)
        room.air.killBrowses()
        room.air.refusesListeners = false
        #expect(room.host.phase == .locked(guest: "Guest", isConnected: false) && !room.host.isListed)
        room.host.appBecameActive()
        room.guest.appBecameActive()
        try await room.bothIn("the guest is back")
        #expect(room.host.phase == .locked(guest: "Guest", isConnected: true))
        #expect(room.host.pair.binding == binding && room.guest.pair.binding == binding && binding != nil)
        #expect(room.host.pair.checkNumber == number && room.host.number == "42")
        #expect(room.host.pair.route?.isReturn == true)
    }

    /// A listener that dies with the app in front comes back by itself, under a fresh id.
    @Test func aListenerThatDiesInFrontComesBackByItself() async throws {
        let room = HostedFakeRoom()
        _ = try await room.open()
        let old = try #require(room.air.live?.listing)
        room.air.killListener()
        try await HostedTestSupport.until("it is listed again") { room.host.isListed }
        let new = try #require(room.air.live?.listing)
        #expect(new.audience == old.audience && new.sessionID != old.sessionID)
        #expect(room.host.phase == .open)
    }

    /// After a drop the host lists no name and no number. A stranger sees that a device is there and gets
    /// neither in by joining nor by returning; the guest does, while its app is not even browsing.
    @Test func onlyTheDroppedGuestGetsBackIn() async throws {
        let room = HostedFakeRoom()
        try await room.join()
        room.guest.stopBrowsing()
        #expect(room.air.runningBrowses == 0)
        room.guest.returnsByItself = false
        room.air.cables.last?.cut()
        try await HostedTestSupport.until("the host waits") { room.host.isWaitingForReturn && room.host.isListed }
        let waiting = try #require(room.air.live)
        #expect(Set(waiting.listing.fields.keys) == ["v", "sid", "back"])
        let stranger = HostedFakeRoom.guest(in: room.air)
        try stranger.startBrowsing()
        try await HostedTestSupport.until("the stranger sees a device") { stranger.othersWaiting == 1 }
        #expect(stranger.listings.isEmpty && room.guest.othersWaiting == 0 && room.guest.listings.isEmpty)

        let random = HostedJoinMessage.randomField()
        for opening in [HostedJoinMessage.commit(random), .returning(random: random)] {
            let connection = room.air.dial(waiting.endpointID)
            let stream = try await connection.openStream()
            try await HostedFraming.send(opening.bytes, on: stream)
            let answer = try await HostedFraming.receiveJoinMessage(from: stream)
            if case .commit = opening { #expect(answer == .refused) } else {
                // It has to seal the next frame, and has no key to do it with.
                try await HostedFraming.send(Data(repeating: 3, count: 17), on: stream)
            }
        }
        try await Task.sleep(for: .milliseconds(50))
        #expect(room.host.phase == .locked(guest: "Guest", isConnected: false))
        #expect(room.guest.phase == .returning(host: "Host"))
        room.guest.returnsByItself = true
        try await room.bothIn("the guest is back")
        #expect(room.air.runningBrowses == 1, "only the stranger's: the return's own browse is over")
    }

    /// A copy of the waiting host's listing, answered by nobody, holds the guest up for one try, not for good.
    @Test func aCopiedReturnListingDoesNotKeepTheGuestAway() async throws {
        let room = HostedFakeRoom(timing: HostedFakeRoom.timing { $0.returnAttempt = .seconds(1) })
        try await room.join()
        room.guest.returnsByItself = false
        room.air.cables.last?.cut()
        try await HostedTestSupport.until("the host waits") { room.host.isWaitingForReturn && room.host.isListed }
        let copy = room.air.plant(try #require(room.air.live).listing)
        room.guest.returnsByItself = true
        try await room.bothIn("the guest is back past \(copy.endpointID)")
    }

    /// Beats alone keep the other side heard. When they stop, silence ends a connection nobody closed, and
    /// the guest finds its way back.
    @Test func silenceIsNoticed() async throws {
        let idle = HostedFakeRoom()
        try await idle.join()
        let link = try #require(idle.host.pair.link)
        for _ in 0..<3 {
            try await Task.sleep(for: .milliseconds(100))
            let before = link.heard.silence
            try await HostedTestSupport.until("another beat") { link.heard.silence < before }
        }
        #expect(idle.host.pair.link === link && idle.host.pair.isConnected)

        let room = HostedFakeRoom()
        try await room.join()
        room.air.cables.last?.isQuiet = true
        let links = [try #require(room.guest.pair.link), try #require(room.host.pair.link)]
        let longAgo = ContinuousClock.now - HostedFakeRoom.timing.silence - .seconds(1)
        try await HostedTestSupport.until("both sides noticed") {
            // Set again each time: a byte that was already through may still be noted.
            for link in links where link.isOpen { link.heard.note(at: longAgo) }
            return !links.contains(where: \.isOpen)
        }
        try await HostedTestSupport.until("the guest is back") {
            room.guest.pair.isConnected && room.host.pair.isConnected && room.guest.pair.route?.isReturn == true
        }
    }

    /// Connections that arrive and say nothing are let go, and hold their places no longer than that.
    @Test func aSilentArrivalHoldsNoPlaceForLong() async throws {
        let room = HostedFakeRoom(timing: HostedFakeRoom.timing { $0.joinDeadline = .milliseconds(300) })
        _ = try await room.open()
        let listing = try #require(room.air.live)
        let silent = (0..<ProximityHostedSession.maximumArrivals + 2).map { _ in room.air.dial(listing.endpointID) }
        #expect(silent.count == 6 && room.host.arrivals.count == ProximityHostedSession.maximumArrivals)
        try await HostedTestSupport.until("the places are free") { room.host.arrivals.isEmpty }
        #expect(room.host.phase == .open)
    }

    /// The browse a dial stands on runs until the dial is through, even when the app stops browsing; a
    /// search for the host ends with the app's patience.
    @Test func theBrowseStaysUpWhileDialingAndPatienceEnds() async throws {
        let room = HostedFakeRoom()
        let hasty = HostedFakeRoom.guest(in: room.air, return: .seconds(1))
        try room.host.start(displayName: "Host", number: .given("42"))
        try hasty.startBrowsing()
        try await HostedTestSupport.until("the host is listed") { !hasty.listings.isEmpty }
        let row = try #require(hasty.listings.first)
        try hasty.dial(row, as: "Guest")
        hasty.stopBrowsing()
        #expect(room.air.runningBrowses == 1 && hasty.listings.isEmpty && !hasty.isBrowsing)
        try await HostedTestSupport.until("in") { hasty.pair.isConnected && room.host.pair.isConnected }
        #expect(room.air.runningBrowses == 0)
        #expect(throws: ProximityHostedError.busy) { try hasty.dial(row, as: "Guest") }
        room.air.refusesListeners = true
        room.air.cables.last?.cut()
        #expect(hasty.phase == .returning(host: "Host") && room.air.runningBrowses == 1)
        try await HostedTestSupport.until("patience ends") { hasty.phase == .ended(.hostNotFound) }
        #expect(room.air.runningBrowses == 0 && hasty.pair.binding == nil)
    }

    // MARK: A connection that carries nothing

    /// The connection is made and then nothing crosses it. The guest dials again by itself: the person sees
    /// one dial, the log one line for each connection, and both sides end up on the same one.
    @Test func aDialThatFallsSilentIsDialedAgain() async throws {
        let room = HostedFakeRoom(answer: HostedFakeRoom.shortAnswer)
        let row = try await room.open()
        room.air.onDial = { cable, before in cable.isQuiet = before == 0 }
        let capture = PackageAuditCapture(markedOnly: true)
        try capture.marking { try room.guest.dial(row, as: "Guest") }
        var others: [ProximityGuestSession.Phase] = []
        try await HostedTestSupport.until("the guest is in") {
            if room.guest.phase != .dialing(host: "Host"), room.guest.phase != .connected(host: "Host") { others.append(room.guest.phase) }
            return room.guest.pair.isConnected && room.host.pair.link?.hasHeardFrame == true
        }
        #expect(others.isEmpty && room.air.cables.count > 1)
        #expect(room.air.cables.count <= 1 + room.guest.patience.extraDials)
        #expect(capture.lines(named: "hosted.guest.dialing").count == room.air.cables.count)
        #expect(room.guest.pair.binding == room.host.pair.binding && room.host.pair.binding != nil)
    }

    /// Nothing ever crosses. The dial makes the extra dials its app asked for and no more, none for 0, and
    /// waits on the last for the app's patience. The host has a place for the next guest at once, with not
    /// one guess counted.
    @Test(arguments: [0, 1, 3]) func aSilentRoadIsDialedAsOftenAsTheAppSays(extraDials: Int) async throws {
        let room = HostedFakeRoom(answer: HostedFakeRoom.shortAnswer, extraDials: extraDials)
        let row = try await room.open()
        room.air.onDial = { cable, _ in cable.isQuiet = true }
        try room.guest.dial(row, as: "Guest")
        try await HostedTestSupport.until("every connection is tried") { room.air.cables.count == 1 + extraDials }
        try await Task.sleep(for: .milliseconds(500))
        #expect(room.air.cables.count == 1 + extraDials && room.guest.phase == .dialing(host: "Host"))
        // The road is back: the host hears that every connection but the last was let go.
        for cable in room.air.cables.dropLast() { cable.isQuiet = false }
        try await HostedTestSupport.until("those that were given up hold no place") { room.host.arrivals.count == 1 }
        #expect(room.host.unfinishedJoins == 0 && room.host.phase == .open)
        room.guest.leave()
        room.air.onDial = nil
        let next = HostedFakeRoom.guest(in: room.air)
        try next.startBrowsing()
        try await HostedTestSupport.until("the host is seen") { !next.listings.isEmpty }
        try next.dial(try #require(next.listings.first), as: "Next")
        try await HostedTestSupport.until("the next one is in") { room.host.phase == .locked(guest: "Next", isConnected: true) }
    }

    /// The host's answer is held up on the way. The guest dials again, and gets in on that connection; the
    /// late answer changes nothing. The host counts the join it answered, because it cannot know better.
    @Test func aLateAnswerDoesNotSplitTheTwoSides() async throws {
        let room = HostedFakeRoom(answer: HostedFakeRoom.shortAnswer)
        let row = try await room.open()
        room.air.onDial = { cable, before in cable.held = before == 0 ? [.host] : [.guest] }
        try room.guest.dial(row, as: "Guest")
        try await HostedTestSupport.until("it is dialed again, and the first is answered") {
            room.air.cables.count > 1 && room.host.arrivals.values.contains(where: \.wasAnswered)
        }
        room.air.onDial = nil
        for cable in room.air.cables { cable.held = [] }
        try await room.bothIn("the guest is in")
        #expect(room.guest.pair.binding == room.host.pair.binding && room.guest.pair.checkNumber == room.host.pair.checkNumber)
        #expect((1...room.guest.patience.extraDials).contains(room.host.unfinishedJoins))
        try room.guest.pair.send(Data([1]))
        try await Task.sleep(for: .milliseconds(200))
        #expect(room.guest.pair.isConnected && room.host.phase == .locked(guest: "Guest", isConnected: true))
    }

    /// The road is still down when the guest dials again, so that connection breaks at once. The dial is
    /// not over: the next one gets through.
    @Test func aBrokenRedialDoesNotEndTheDial() async throws {
        let room = HostedFakeRoom(timing: HostedFakeRoom.timing { $0.replacementGrace = .milliseconds(10) }, answer: .milliseconds(300))
        let row = try await room.open()
        room.air.onDial = { cable, before in
            cable.isQuiet = before < 2
            guard before == 1 else { return }
            Task {
                guard await HostedTiming.pause(.milliseconds(20)) else { return }
                cable.cut()
            }
        }
        try room.guest.dial(row, as: "Guest")
        try await room.bothIn("the guest is in")
        #expect(room.air.cables.count > 2)
    }

    /// The wait is the app's: one that is long is not cut short, however silent the connection.
    @Test func aLongWaitForAnAnswerIsKept() async throws {
        let room = HostedFakeRoom(answer: .seconds(600))
        let row = try await room.open()
        room.air.onDial = { cable, _ in cable.isQuiet = true }
        try room.guest.dial(row, as: "Guest")
        // Longer than the wait ProximityKit once chose by itself.
        try await Task.sleep(for: .milliseconds(4_500))
        #expect(room.air.cables.count == 1 && room.guest.phase == .dialing(host: "Host"))
        room.guest.leave()
    }

    /// The same silence on the way back: the guest does not sit out a whole try on it. It tries as often as
    /// it takes, whatever its app said of extra dials.
    @Test(arguments: [0, 3]) func aReturnThatFallsSilentIsTriedAgain(extraDials: Int) async throws {
        let room = HostedFakeRoom(answer: HostedFakeRoom.shortAnswer, extraDials: extraDials)
        try await room.join()
        let before = room.air.cables.count, silent = ProximityGuestPatience.extraDialsCeiling + 2
        room.air.onDial = { cable, count in cable.isQuiet = count < before + silent }
        room.air.cables.last?.cut()
        try await HostedTestSupport.until("it is tried again and again") { room.air.cables.count > before + silent }
        try await room.bothIn("the guest is back")
        #expect(room.guest.pair.binding == room.host.pair.binding && room.guest.pair.route?.isReturn == true)
    }

}

/// Messages and files over a connection that breaks: nine cells.
@Suite @MainActor struct HostedPairTransferTests {

    /// Bytes in a file of three pieces and a bit.
    static let fileBytes = HostedFilePieces.pieceBytes * 3 + 100

    /// Runs `body` with two joined devices and a folder.
    static func joined(_ body: (HostedFakeRoom, URL) async throws -> Void) async throws {
        let room = HostedFakeRoom()
        try await room.join()
        try await HostedFilePiecesTests.inFolder { try await body(room, $0) }
    }

    /// Messages arrive in order; an empty one, one over the limit, one to nobody and one past the queue
    /// are refused before anything is sent.
    @Test func messagesArriveInOrderWithinTheirLimits() async throws {
        let room = HostedFakeRoom()
        #expect(throws: ProximityHostedError.notConnected) { try room.host.pair.send(Data([1])) }
        try await room.join()
        var heard: [Data] = []
        room.guest.pair.onMessage = { heard.append($0) }
        let sent = (0..<100).map { Data(repeating: UInt8($0), count: 1 + $0 * 10) }
        for message in sent { try room.host.pair.send(message) }
        try await HostedTestSupport.until("all are here") { heard.count == sent.count }
        #expect(heard == sent)
        #expect(throws: ProximityHostedError.messageSize) { try room.host.pair.send(Data()) }
        #expect(throws: ProximityHostedError.messageSize) { try room.host.pair.send(Data(count: 1_025)) }
        #expect(throws: ProximityHostedError.tooManyWaiting) {
            for _ in 0...HostedLink.maximumWaitingFrames { try room.host.pair.send(Data([1])) }
        }
    }

    /// Each way: a file whose connection is cut twice, under a send that never returns, carries on from
    /// whole pieces, is whole at the end, and its app was asked once.
    @Test func aFileCarriesOnFromItsLastWholePieceAcrossDrops() async throws {
        try await Self.joined { room, folder in
            let source = try HostedTestSupport.makeFile(in: folder, byteCount: HostedFilePieces.pieceBytes * 8 + 100)
            for (index, (sender, receiver)) in [(room.host.pair, room.guest.pair), (room.guest.pair, room.host.pair)].enumerated() {
                let destination = folder.appendingPathComponent("incoming-\(index)")
                var asked = 0, cuts = 0
                receiver.onFileOffer = { _ in
                    asked += 1
                    return .accept(ProximityFileDestination(url: destination, protection: nil))
                }
                receiver.onFileChange = { transfer in
                    guard transfer.state == .moving, transfer.bytesMoved >= (cuts + 1) * 2 * HostedFilePieces.pieceBytes,
                          cuts < 2 else { return }
                    cuts += 1
                    room.air.cables.last?.cut()
                }
                try sender.sendFile(at: source, named: "clip")
                try await HostedTestSupport.until("the file is whole") {
                    sender.files.last?.state == .finished && receiver.files.last?.state == .finished
                }
                #expect(asked == 1 && cuts == 2)
                let arrived = try #require(receiver.files.last), left = try #require(sender.files.last)
                #expect(arrived.carriedOnFrom.count == 2 && arrived.carriedOnFrom == left.carriedOnFrom)
                #expect(arrived.carriedOnFrom.allSatisfy { $0 > 0 && $0 % HostedFilePieces.pieceBytes == 0 })
                #expect(try Data(contentsOf: destination) == Data(contentsOf: source))
            }
            #expect(FakeHostedStream.stuckSends > 0, "a send was left waiting for good, and nothing waited for it")
            #expect(try HostedTestSupport.contents(of: folder).allSatisfy { !$0.hasSuffix(HostedPartialFile.suffix) })
        }
    }

    /// A file that changes after it was offered arrives with the wrong contents: it is deleted, and both
    /// sides say so. One that shrinks cannot be read, and both sides say that.
    @Test func aWrongFileIsDeletedAndReported() async throws {
        try await Self.joined { room, folder in
            let source = try HostedTestSupport.makeFile(in: folder, byteCount: Self.fileBytes)
            let destination = folder.appendingPathComponent("incoming")
            for (replacement, failure) in [
                (Data(repeating: 0, count: Self.fileBytes), ProximityFileTransfer.Failure.wrongContent),
                (Data(repeating: 0, count: 10), .unreadable)
            ] {
                let whole = try Data(contentsOf: source)
                room.guest.pair.onFileOffer = { _ in
                    // Between the offer and its first byte.
                    do { try replacement.write(to: source) } catch { Issue.record(error) }
                    return .accept(ProximityFileDestination(url: destination, protection: nil))
                }
                try room.host.pair.sendFile(at: source, named: "clip")
                try await HostedTestSupport.until("both report \(failure)") {
                    room.host.pair.files.last?.state == .failed(failure) && room.guest.pair.files.last?.state == .failed(failure)
                }
                #expect(try HostedTestSupport.contents(of: folder) == [source.lastPathComponent])
                try whole.write(to: source)
            }
            #expect(room.guest.pair.isConnected && room.guest.pair.route?.isReturn == false, "the connection held")
        }
    }

    /// The app is asked before a byte arrives, may take its time, and may say no; an offer over its limit,
    /// or with no app to ask, is refused without asking.
    @Test func nothingArrivesBeforeTheAppSaysYes() async throws {
        try await Self.joined { room, folder in
            let source = try HostedTestSupport.makeFile(in: folder, byteCount: Self.fileBytes)
            try room.host.pair.sendFile(at: source, named: "unasked")
            try await HostedTestSupport.until("refused") { room.host.pair.files.last?.state == .failed(.refused) }
            #expect(room.guest.pair.files.isEmpty)
            var asked: [String] = []
            room.guest.pair.onFileOffer = { offer in
                asked.append(offer.name)
                try? await Task.sleep(for: .milliseconds(100))
                return .refuse
            }
            try room.host.pair.sendFile(at: source, named: "refused")
            try await HostedTestSupport.until("the app is asked") { asked == ["refused"] }
            #expect(room.guest.pair.files.last?.state == .asking && room.guest.pair.files.last?.bytesMoved == 0)
            try await HostedTestSupport.until("refused") { room.host.pair.files.last?.state == .failed(.refused) }
            #expect(room.guest.pair.files.last?.state == .failed(.refused))
            let large = try HostedTestSupport.makeFile(in: folder, byteCount: HostedFakeRoom.limits.fileBytes + 1)
            try room.host.pair.sendFile(at: large, named: "large")
            try await HostedTestSupport.until("refused") { room.host.pair.files.last?.state == .failed(.refused) }
            #expect(asked == ["refused"] && room.guest.pair.files.count == 1)
            #expect(throws: ProximityHostedError.unusableFileName) { try room.host.pair.sendFile(at: source, named: "../x") }
            #expect(throws: ProximityHostedError.unusableFile) {
                try room.host.pair.sendFile(at: folder.appendingPathComponent("none"), named: "x")
            }
            #expect(throws: ProximityHostedError.unusableFile) { try room.host.pair.sendFile(at: folder, named: "x") }
        }
    }

    /// Either side cancels in the middle, connected or not: both know, and nothing is left on disk.
    @Test func eitherSideCancels() async throws {
        try await Self.joined { room, folder in
            let source = try HostedTestSupport.makeFile(in: folder, byteCount: HostedFilePieces.pieceBytes * 12)
            let sender = room.host.pair, receiver = room.guest.pair
            receiver.onFileOffer = { offer in
                .accept(ProximityFileDestination(url: folder.appendingPathComponent("in-\(offer.id)"), protection: nil))
            }
            for (canceler, other) in [(sender, receiver), (receiver, sender)] {
                for isAway in [false, true] {
                    var isDone = false
                    receiver.onFileChange = { transfer in
                        guard transfer.state == .moving, transfer.bytesMoved > HostedFilePieces.pieceBytes, !isDone else { return }
                        isDone = true
                        if isAway { room.air.cables.last?.cut() }
                        canceler.cancelFile(transfer.id)
                    }
                    try sender.sendFile(at: source, named: "clip")
                    try await HostedTestSupport.until("both know, away \(isAway)") {
                        canceler.files.last?.state == .failed(.canceledHere) && other.files.last?.state == .failed(.canceledThere)
                    }
                    receiver.onFileChange = nil
                    try await room.bothIn("the connection is up")
                    #expect(try HostedTestSupport.contents(of: folder) == [source.lastPathComponent])
                }
            }
        }
    }

    /// Either side cancels over a connection that is gone without anyone knowing yet, so the word of it is
    /// lost. It is said again on the next one: the other side does not wait for the file for ever.
    @Test func aCancelLostWithItsConnectionIsSaidAgain() async throws {
        try await Self.joined { room, folder in
            let source = try HostedTestSupport.makeFile(in: folder, byteCount: HostedFilePieces.pieceBytes * 12)
            let sender = room.host.pair, receiver = room.guest.pair
            receiver.onFileOffer = { offer in
                .accept(ProximityFileDestination(url: folder.appendingPathComponent("in-\(offer.id)"), protection: nil))
            }
            for (canceler, other) in [(sender, receiver), (receiver, sender)] {
                var cut: FakeHostedCable?
                receiver.onFileChange = { transfer in
                    guard transfer.state == .moving, transfer.bytesMoved > 0, cut == nil else { return }
                    cut = room.air.cables.last
                    cut?.isQuiet = true
                    canceler.cancelFile(transfer.id)
                }
                try sender.sendFile(at: source, named: "clip")
                try await HostedTestSupport.until("it is canceled") { canceler.files.last?.state == .failed(.canceledHere) }
                let cable = try #require(cut)
                try await Task.sleep(for: .milliseconds(30))
                #expect(other.files.last?.state.isOver == false)
                receiver.onFileChange = nil
                cable.cut()
                try await HostedTestSupport.until("the other side knows") { other.files.last?.state == .failed(.canceledThere) }
                try await room.bothIn("the connection is up")
            }
        }
    }

    /// A stop that overtakes its offer keeps the offer from the app; an offer nobody would send is refused
    /// without asking; and a peer that breaks a file's rules never gets a byte outside its place.
    @Test func anOfferThatWasStoppedOrIsMalformedIsNeverAsked() async throws {
        try await Self.joined { room, folder in
            var asked = 0
            room.host.pair.onFileOffer = { _ in
                asked += 1
                return .accept(ProximityFileDestination(url: folder.appendingPathComponent("in"), protection: nil))
            }
            let link = try #require(room.guest.pair.link)
            func offer(_ offer: ProximityFileOffer) async throws -> HostedFrameKind {
                var stream = try await link.openStream()
                try await stream.send(.fileOffer, try JSONEncoder().encode(offer))
                return try await stream.receive(ceiling: 64).kind
            }
            let stopped = ProximityFileOffer(id: UUID(), name: "clip", byteCount: 10, sha256: Data(count: 32))
            try link.enqueue(.fileStop, HostedFileStop(id: stopped.id, reason: .canceled).bytes)
            try await HostedTestSupport.until("the stop is here") { room.host.pair.stoppedUnseen == [stopped.id] }
            #expect(try await offer(stopped) == .fileRefused)
            for (name, size) in [("../../evil", 10), ("/evil", 10), ("clip", 0), ("clip", -5), ("clip", Int.max)] {
                let bad = ProximityFileOffer(id: UUID(), name: name, byteCount: size, sha256: Data(count: 32))
                #expect(try await offer(bad) == .fileRefused, "\(name) \(size)")
            }
            #expect(asked == 0 && room.host.pair.files.isEmpty)

            var stream = try await link.openStream()
            let short = ProximityFileOffer(id: UUID(), name: "clip", byteCount: 10, sha256: Data(count: 32))
            try await stream.send(.fileOffer, try JSONEncoder().encode(short))
            #expect(try await stream.receive(ceiling: 64).kind == .fileGo)
            try await stream.send(.filePiece, Data(count: 9))
            try await HostedTestSupport.until("a piece of the wrong length is refused") {
                room.host.pair.files.last?.state == .waiting
            }
            #expect(asked == 1 && room.host.pair.isConnected)
            room.guest.leave()
            try await HostedTestSupport.until("the pair is over") { room.host.pair.files.last?.state == .failed(.sessionEnded) }
            #expect(try HostedTestSupport.contents(of: folder).isEmpty, "nothing is left of it")
        }
    }

    /// The receiving side cancels in the instant between the file's last move and the word that it is here.
    /// The cancel stands, on both sides, and the moved file is deleted.
    @Test func aCancelDuringTheLastMoveStands() async throws {
        try await Self.joined { room, folder in
            let source = try HostedTestSupport.makeFile(in: folder, byteCount: Self.fileBytes)
            let destination = folder.appendingPathComponent("incoming")
            let receiver = room.guest.pair
            receiver.onFileOffer = { _ in .accept(ProximityFileDestination(url: destination, protection: nil)) }
            var wasMoved = false, ends: [ProximityFileTransfer.State] = []
            receiver.onFileChange = { transfer in
                if transfer.state.isOver { ends.append(transfer.state) }
                guard transfer.state == .checking else { return }
                Task {
                    // Holds the main actor until the file is moved, so the cancel comes before the word of it.
                    for _ in 0..<10_000 where !wasMoved {
                        wasMoved = FileManager.default.fileExists(atPath: destination.path)
                        if !wasMoved { usleep(1_000) }
                    }
                    receiver.cancelFile(transfer.id)
                }
            }
            try room.host.pair.sendFile(at: source, named: "clip")
            try await HostedTestSupport.until("the sender knows") { room.host.pair.files.last?.state.isOver == true }
            try await Task.sleep(for: .milliseconds(50))
            #expect(wasMoved && ends == [.failed(.canceledHere)] && receiver.files.last?.state == .failed(.canceledHere))
            #expect(room.host.pair.files.last?.state == .failed(.canceledThere))
            #expect(try HostedTestSupport.contents(of: folder) == [source.lastPathComponent])
        }
    }

    /// Several files at once keep to themselves, and one past the cap is refused.
    @Test func filesAtOnceKeepApart() async throws {
        try await Self.joined { room, folder in
            room.guest.pair.onFileOffer = { offer in
                .accept(ProximityFileDestination(url: folder.appendingPathComponent("in-\(offer.name)"), protection: nil))
            }
            let sources = try (0..<ProximityHostedPair.maximumFilesAtOnce).map {
                try HostedTestSupport.makeFile(in: folder, byteCount: Self.fileBytes + $0)
            }
            for (index, source) in sources.enumerated() { try room.host.pair.sendFile(at: source, named: "\(index)") }
            #expect(throws: ProximityHostedError.tooManyWaiting) { try room.host.pair.sendFile(at: sources[0], named: "more") }
            try await HostedTestSupport.until("all are whole") {
                room.guest.pair.files.count == sources.count && room.guest.pair.files.allSatisfy { $0.state == .finished }
                    && room.host.pair.files.allSatisfy { $0.state == .finished }
            }
            for (index, source) in sources.enumerated() {
                #expect(try Data(contentsOf: folder.appendingPathComponent("in-\(index)")) == Data(contentsOf: source))
            }
        }
    }
}
