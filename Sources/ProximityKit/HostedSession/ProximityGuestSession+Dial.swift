// ProximityGuestSession+Dial.swift
// ProximityKit/HostedSession
//
// One dial: the guest's side of the join and of the return, and what happens to a dial whose listing
// goes away under it.

import Foundation

// MARK: - HostedAttempt

/// One dial under way. Letting go of it gives it up.
final class HostedAttempt {
    /// The dial's own id: a late word from an older one is not this one's.
    let id = UUID()
    /// The listing being dialed, and what was listed when the dial began.
    let pursuit: HostedPursuit
    /// How many replacements this dial already followed.
    let follows: Int
    /// When it began.
    let startedAt = ContinuousClock.now
    /// Whether the host has answered. From then on the connection speaks for itself, and the listing is
    /// expected to go: that is what a host does when it lets someone in.
    var hasAnswer = false
    /// The exchange.
    var exchange: Task<Void, Never>?
    /// Stops the dial when nothing replaces a listing that went away, or a return that takes too long.
    var limit: Task<Void, Never>?
    /// Serves the connection's streams, and so keeps it alive, until the link takes it over.
    var serving: Task<Void, Never>?

    /// A dial about to begin.
    init(pursuit: HostedPursuit, follows: Int) {
        self.pursuit = pursuit
        self.follows = follows
    }

    deinit {
        exchange?.cancel()
        limit?.cancel()
        serving?.cancel()
    }

    /// Gives the dial up.
    func cancel() {
        exchange?.cancel()
        limit?.cancel()
        serving?.cancel()
    }
}

// MARK: - HostedDoor

/// Where the host's streams wait until the join is done. The host may open one the moment it lets the
/// guest in, and a stream that arrives while nobody takes streams is lost, so the guest takes them from
/// the start and holds them here.
final class HostedDoor {
    private var link: HostedLink?
    private var isSettled = false
    private var waiting: [CheckedContinuation<HostedLink?, Never>] = []

    /// Lets everyone through to `link`, or sends everyone away. Only the first word counts.
    func settle(_ link: HostedLink?) {
        guard !isSettled else { return }
        isSettled = true
        self.link = link
        let waiting = waiting
        self.waiting = []
        // R2: bounded by `HostedLink.maximumServedStreams`.
        for one in waiting { one.resume(returning: link) }
    }

    /// The link, once there is one; nil when there will be none, or when too many wait.
    func passed() async -> HostedLink? {
        guard !isSettled else { return link }
        guard waiting.count < HostedLink.maximumServedStreams else { return nil }
        return await withCheckedContinuation { waiting.append($0) }
    }
}

// MARK: - Dialing

extension ProximityGuestSession {

    /// Dials `sighting` in place of any dial before it.
    func startAttempt(to sighting: HostedSighting, follows: Int) {
        guard isUnderWay, let transport else { return }
        attempt?.cancel()
        // R2: bounded by the radio's cap on listings.
        let known = Set(sightings.map(\.key))
        let next = HostedAttempt(pursuit: HostedPursuit(dialed: sighting, knownKeys: known), follows: follows)
        let id = next.id
        let connection: any HostedConnection
        do {
            connection = try transport.dial(sighting)
        } catch {
            attempt = next
            return attemptFailed(id, error: error)
        }
        connection.watch { [weak self] in self?.connectionClosed($0, attempt: id) }
        let door = HostedDoor()
        next.serving = Task { [weak self] in
            await Self.serveStreams(of: connection, past: door)
            self?.connectionClosed("the connection's streams ended", attempt: id)
        }
        next.exchange = Task { [weak self] in
            await self?.greet(over: connection, sighting: sighting, attempt: id, door: door)
            door.settle(nil)
        }
        if case .returning = phase {
            next.limit = Task { [weak self, timing] in
                guard await HostedTiming.pause(timing.returnAttempt) else { return }
                self?.attemptFailed(id, error: HostedJoinError.unexpectedMessage)
            }
        }
        attempt = next
        ProximityAudit.log("hosted.guest.dialing", context: ["follows": String(follows)])
    }

    /// The framework says a connection closed.
    private func connectionClosed(_ reason: String, attempt id: UUID) {
        guard attempt?.id != id else { return attemptFailed(id, error: ProximityHostedError.radio(reason)) }
        guard lastJoined == id else { return }
        pair.link?.end(.lost(reason))
    }

    /// Joins, or comes back, and hands over the link.
    private func greet(
        over connection: any HostedConnection, sighting: HostedSighting, attempt id: UUID, door: HostedDoor
    ) async {
        do {
            let stream = try await connection.openStream()
            guard let hosted = namespace.family.hostedSession, attempt?.id == id else { return }
            let isReturn = pair.secret != nil
            let greeting = HostedGuestGreeting(
                stream: stream, connection: connection, labels: hosted, limits: pair.limits, timing: timing
            )
            let answered: () -> Void = { [weak self] in self?.hostAnswered(id) }
            let (link, secret) = if let secret = pair.secret {
                (try await greeting.back(to: sighting.listing, secret: secret, answered: answered), HostedSecret?.none)
            } else {
                try await greeting.join(sighting.listing, name: ownName, answered: answered)
            }
            guard let attempt, attempt.id == id else { return }
            attempt.limit?.cancel()
            lastJoined = id
            link.start(servingTask: attempt.serving)
            attempt.serving = nil
            joined(over: link, secret: secret, route: ProximityHostedRoute(
                interfaces: connection.interfaces,
                secondsToJoin: (ContinuousClock.now - attempt.startedAt) / .seconds(1), isReturn: isReturn
            ))
            door.settle(link)
        } catch {
            guard !Task.isCancelled else { return }
            attemptFailed(id, error: error)
        }
    }

    /// Reads the control stream and serves the streams the host opens, both once the join is done.
    private static func serveStreams(of connection: any HostedConnection, past door: HostedDoor) async {
        await withTaskGroup(of: Void.self) { group in
            group.addTask { await door.passed()?.run() }
            group.addTask {
                do {
                    try await connection.serveStreams { await door.passed()?.serve($0) }
                } catch {
                    guard !Task.isCancelled else { return }
                    ProximityAudit.log("hosted.guest.streamsEnded", context: ["error": "\(error)"])
                }
            }
        }
    }

    /// The host has answered: its listing may go now.
    private func hostAnswered(_ id: UUID) {
        guard attempt?.id == id else { return }
        attempt?.hasAnswer = true
        if case .dialing = phase { attempt?.limit?.cancel() }
    }

    /// A dial broke. A return tries again for as long as the app's patience lasts. A first dial that the
    /// host never answered gets the short wait for a replacement; any other is over.
    private func attemptFailed(_ id: UUID, error: any Error) {
        guard let failed = attempt, failed.id == id else { return }
        ProximityAudit.log("hosted.guest.dialFailed", context: ["error": "\(error)"])
        if case .returning = phase {
            failed.cancel()
            attempt = nil
            return seekHostSoon()
        }
        if (error as? HostedJoinError) == .refused { return end(.refused) }
        guard !failed.hasAnswer else { return end(.failed("\(error)")) }
        failed.exchange?.cancel()
        waitForReplacement(of: id, orEnd: .failed("\(error)"))
        followListing()
    }
}

// MARK: - A listing that goes away

extension ProximityGuestSession {

    /// Keeps the dial on the host the person picked, given what is listed now.
    func followListing() {
        guard let current = attempt, !current.hasAnswer else { return }
        let step = current.pursuit.step(seeing: sightings) { isSameHost($0, as: current.pursuit.dialed.listing) }
        switch step {
        case .stay:
            // A return's limit is the time one try may take, and stands.
            guard case .dialing = phase, current.exchange?.isCancelled == false else { return }
            attempt?.limit?.cancel()
            attempt?.limit = nil
        case .follow(let sighting):
            // Only the pair's host can make a mark, so a return follows as often as that host lists.
            guard case .dialing = phase else { return startAttempt(to: sighting, follows: 0) }
            guard current.follows < HostedPursuit.maximumFollows else { return end(.listingWithdrawn) }
            ProximityAudit.log("hosted.guest.listingReplaced")
            startAttempt(to: sighting, follows: current.follows + 1)
        case .wait:
            guard case .dialing = phase else {
                current.cancel()
                attempt = nil
                return
            }
            waitForReplacement(of: current.id, orEnd: .listingWithdrawn)
        }
    }

    /// Gives a listing that went away a moment to be replaced, then ends the dial.
    private func waitForReplacement(of id: UUID, orEnd how: ProximityGuestEnd) {
        guard attempt?.id == id, attempt?.limit == nil else { return }
        attempt?.limit = Task { [weak self, timing] in
            guard await HostedTiming.pause(timing.replacementGrace), let self,
                  attempt?.id == id, attempt?.hasAnswer == false else { return }
            end(how)
        }
    }

    /// Whether `listing` may be the same host's as `dialed`: the same name and number, or, for a return,
    /// a mark this pair's secret makes.
    private func isSameHost(_ listing: HostedListing, as dialed: HostedListing) -> Bool {
        guard case .returning = dialed.audience else { return listing.audience == dialed.audience }
        return pair.secret?.recognizes(listing) == true
    }

    /// Dials the host again, once it is listed with a mark this guest recognizes. Several can fit when an
    /// old listing lingers or someone copies one; each is tried in turn, the latest first.
    func seekHost() {
        guard case .returning = phase, returnsByItself, attempt == nil, let secret = pair.secret else { return }
        // R2: bounded by the radio's cap on listings.
        let own = sightings.filter { secret.recognizes($0.listing) }
        guard !own.isEmpty else { return }
        if own.allSatisfy({ triedReturns.contains($0.key) }) { triedReturns = [] }
        guard let next = own.last(where: { !triedReturns.contains($0.key) }) else { return }
        triedReturns.insert(next.key)
        startAttempt(to: next, follows: 0)
    }
}

// MARK: - HostedGuestGreeting

/// The guest's exchange with a host, up to the host's welcome.
struct HostedGuestGreeting {
    /// The control stream, the guest's first.
    let stream: any HostedByteStream
    /// Its connection.
    let connection: any HostedConnection
    /// The namespace's hosted-session labels.
    let labels: ProximityNamespace.HostedSession
    /// The app's limits.
    let limits: ProximityHostedLimits
    /// ProximityKit's own waits.
    let timing: HostedTiming

    /// Commits, hears the host, reveals, and gives its name in its first sealed frame.
    func join(
        _ listing: HostedListing, name: String, answered: () -> Void
    ) async throws -> (link: HostedLink, secret: HostedSecret?) {
        let join = HostedGuestJoin(to: listing, labels: labels)
        try await HostedFraming.send(HostedJoinMessage.commit(join.commitment).bytes, on: stream)
        let answer = try await HostedFraming.receiveJoinMessage(from: stream)
        let joined = try join.finish(answer)
        answered()
        try await HostedFraming.send(join.reveal.bytes, on: stream)
        let link = try await link(keys: joined.keys, first: .hello, payload: Data(name.utf8))
        return (link: link, secret: joined.secret)
    }

    /// Comes back: both sides give a fresh random value, and the first sealed frame each way proves the
    /// pair's secret.
    func back(to listing: HostedListing, secret: HostedSecret, answered: () -> Void) async throws -> HostedLink {
        let own = HostedJoinMessage.randomField()
        try await HostedFraming.send(HostedJoinMessage.returning(random: own).bytes, on: stream)
        switch try await HostedFraming.receiveJoinMessage(from: stream) {
        case .returnAnswer(let random):
            answered()
            let keys = secret.returnKeys(sessionID: listing.sessionID, guestRandom: own, hostRandom: random)
            return try await link(keys: keys, first: .back, payload: Data())
        case .refused: throw HostedJoinError.refused
        case .commit, .answer, .reveal, .returning: throw HostedJoinError.unexpectedMessage
        }
    }

    /// Seals the first frame, and makes the link once the host's welcome opens.
    private func link(keys: HostedConnectionKeys, first: HostedFrameKind, payload: Data) async throws -> HostedLink {
        var streams = HostedStreamBook()
        try streams.claim(stream.streamID)
        var seals = try keys.seals(streamID: stream.streamID, asHost: false)
        try await HostedFraming.send(try seals.seal.seal(first, payload), on: stream)
        let bytes = try await HostedFraming.receive(from: stream, ceiling: HostedJoinMessage.maximumBytes)
        // The one plain answer left: someone else got in while this guest was joining.
        guard bytes != HostedJoinMessage.refused.bytes else { throw HostedJoinError.refused }
        guard try seals.open.open(bytes).kind == .welcome else { throw HostedJoinError.unexpectedMessage }
        return HostedLink(
            connection: connection, control: stream, seals: seals, streams: streams, keys: keys,
            isHost: false, messageCeiling: limits.messageBytes, timing: timing
        )
    }
}
