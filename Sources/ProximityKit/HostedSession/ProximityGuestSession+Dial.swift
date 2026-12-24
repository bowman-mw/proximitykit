// ProximityGuestSession+Dial.swift
// ProximityKit/HostedSession
//
// One dial: the guest's side of the join and of the return, and what happens to a dial whose listing
// goes away under it, or whose connection carries nothing. A radio that changes its road can finish a
// handshake and then lose every packet of that connection for many seconds, while a new one gets through.

import Foundation

// MARK: - HostedAttempt

/// One dial under way. Letting go of it gives it up.
final class HostedAttempt {
    /// The dial's own id: a late word from an older one is not this one's.
    let id = UUID()
    /// The listing being dialed, and what was listed when the dial began.
    let pursuit: HostedPursuit
    /// The most fresh connections one dial tries after its first. Each one whose answer was lost on the way
    /// counts against the host's `HostedJoinLimit`, so there are few.
    static let maximumRedials = 3

    /// How many replacements this dial already followed.
    let follows: Int
    /// How many connections of this dial were given up before this one.
    let redials: Int
    /// When the dial began, on its first connection.
    let startedAt: ContinuousClock.Instant
    /// Whether the host has answered. From then on the connection speaks for itself, and the listing is
    /// expected to go: that is what a host does when it lets someone in.
    var hasAnswer = false
    /// The exchange.
    var exchange: Task<Void, Never>?
    /// Stops the dial when nothing replaces a listing that went away, or a return that takes too long.
    var limit: Task<Void, Never>?
    /// Gives the connection up when the host does not answer.
    var answerLimit: Task<Void, Never>?
    /// Serves the connection's streams, and so keeps it alive, until the link takes it over.
    var serving: Task<Void, Never>?
    /// The connection; nil once the dial is given up.
    var connection: (any HostedConnection)?
    /// Where the host's streams wait for the join.
    let door = HostedDoor()

    /// A dial about to begin.
    init(pursuit: HostedPursuit, follows: Int, redials: Int = 0, startedAt: ContinuousClock.Instant = .now) {
        self.pursuit = pursuit
        self.follows = follows
        self.redials = redials
        self.startedAt = startedAt
    }

    isolated deinit {
        exchange?.cancel()
        limit?.cancel()
        answerLimit?.cancel()
        serving?.cancel()
        door.settle(nil)
    }

    /// Gives the dial up, and with it everything that waits for it.
    func cancel() {
        exchange?.cancel()
        limit?.cancel()
        answerLimit?.cancel()
        serving?.cancel()
        connection = nil
        door.settle(nil)
    }
}

// MARK: - Dialing

extension ProximityGuestSession {

    /// Dials `sighting` in place of any dial before it.
    func startAttempt(to sighting: HostedSighting, follows: Int) {
        // R2: bounded by the radio's cap on listings.
        let pursuit = HostedPursuit(dialed: sighting, knownKeys: Set(sightings.map(\.key)))
        start(HostedAttempt(
            pursuit: pursuit, follows: follows, redials: attempt?.redials ?? 0, startedAt: attempt?.startedAt ?? .now
        ))
    }

    /// Starts `next` in place of any dial before it, on a connection, keys and a commitment of its own.
    private func start(_ next: HostedAttempt) {
        guard isUnderWay, let transport, let hosted = namespace.family.hostedSession else { return }
        attempt?.cancel()
        let id = next.id, sighting = next.pursuit.dialed
        attempt = next
        waitForAnswer(to: next)
        do {
            let connection = try transport.dial(sighting)
            next.connection = connection
            connection.watch { [weak self] in self?.connectionClosed($0, attempt: id) }
            next.serving = Task { [weak self, door = next.door] in
                await Self.serveStreams(of: connection, past: door)
                self?.connectionClosed("the connection's streams ended", attempt: id)
            }
        } catch {
            return attemptFailed(id, error: error)
        }
        next.exchange = exchange(for: next, with: sighting.listing, labels: hosted)
        if case .returning = phase {
            next.limit = Task { [weak self, timing] in
                guard await HostedTiming.pause(timing.returnAttempt) else { return }
                self?.attemptFailed(id, error: HostedJoinError.unexpectedMessage)
            }
        }
        ProximityAudit.log("hosted.guest.dialing", context: [
            "follows": String(next.follows), "redials": String(next.redials)
        ])
    }

    /// Gives `next` a while to be answered. A first dial's last connection has as long as the app says.
    private func waitForAnswer(to next: HostedAttempt) {
        if case .dialing = phase, next.redials >= HostedAttempt.maximumRedials { return }
        next.answerLimit = Task { [weak self, timing, id = next.id] in
            guard await HostedTiming.pause(timing.answerWait) else { return }
            self?.notAnswered(id)
        }
    }

    /// The host has not answered. A return goes on to its next try. A first dial takes a fresh connection
    /// to the listing it is on, as the same dial: nothing was revealed on the old one, and nothing will be.
    private func notAnswered(_ id: UUID) {
        guard let current = attempt, current.id == id, !current.hasAnswer else { return }
        guard case .dialing = phase else {
            return attemptFailed(id, error: ProximityHostedError.radio("the host did not answer"))
        }
        // One whose first connection broke is over already, but for the wait for a replacement.
        guard current.exchange?.isCancelled == false || current.redials > 0 else { return }
        // With its listing gone the dial waits for another, and looks again if this one comes back.
        guard sightings.contains(where: { $0.key == current.pursuit.dialed.key }) else { return waitForAnswer(to: current) }
        start(HostedAttempt(
            pursuit: current.pursuit, follows: current.follows, redials: current.redials + 1, startedAt: current.startedAt
        ))
    }

    /// The framework says a connection closed.
    private func connectionClosed(_ reason: String, attempt id: UUID) {
        guard attempt?.id != id else { return attemptFailed(id, error: ProximityHostedError.radio(reason)) }
        guard lastJoined == id else { return }
        pair.link?.end(.lost(reason))
    }

    /// Joins, or comes back, and hands over the link. The task holds neither the session nor the attempt
    /// nor its connection: a send in it may never return.
    private func exchange(
        for attempt: HostedAttempt, with listing: HostedListing, labels: ProximityNamespace.HostedSession
    ) -> Task<Void, Never> {
        let id = attempt.id
        let (secret, name, limits, timing) = (pair.secret, ownName, pair.limits, timing)
        return Task { [weak self, weak attempt] in
            do {
                guard let stream = try await attempt?.connection?.openStream(), attempt != nil else { return }
                let greeting = HostedGuestGreeting(
                    stream: stream, connection: { [weak attempt] in attempt?.connection }, labels: labels,
                    limits: limits, timing: timing
                )
                let answered: () throws -> Void = { [weak self] in
                    guard self?.hostAnswered(id) == true else { throw CancellationError() }
                }
                if let secret {
                    let link = try await greeting.back(to: listing, secret: secret, answered: answered)
                    self?.greeted(id, link: link, secret: nil)
                } else {
                    let (link, new) = try await greeting.join(listing, name: name, answered: answered)
                    self?.greeted(id, link: link, secret: new)
                }
            } catch {
                guard !Task.isCancelled else { return }
                self?.attemptFailed(id, error: error)
            }
        }
    }

    /// The host let this guest in: the link takes the connection over from the attempt.
    private func greeted(_ id: UUID, link: HostedLink, secret: HostedSecret?) {
        guard let attempt, attempt.id == id else { return link.close() }
        attempt.limit?.cancel()
        attempt.answerLimit?.cancel()
        lastJoined = id
        link.start(servingTask: attempt.serving)
        attempt.serving = nil
        let isIn = joined(over: link, secret: secret, route: ProximityHostedRoute(
            interfaces: link.connection?.interfaces ?? [],
            secondsToJoin: (ContinuousClock.now - attempt.startedAt) / .seconds(1), isReturn: secret == nil
        ))
        guard isIn else {
            link.close()
            return attemptFailed(id, error: HostedJoinError.unexpectedMessage)
        }
        attempt.door.settle(link)
    }

    /// Reads the control stream and serves the streams the host opens, both once the join is done.
    private static func serveStreams(of connection: any HostedConnection, past door: HostedDoor) async {
        await withTaskGroup(of: Void.self) { group in
            group.addTask { await door.passed()?.run() }
            group.addTask {
                do {
                    try await connection.serveStreams { stream in
                        await HostedAside.run { await door.passed()?.serve(stream) }
                    }
                } catch {
                    guard !Task.isCancelled else { return }
                    ProximityAudit.log("hosted.guest.streamsEnded", context: ["error": "\(error)"])
                }
            }
        }
    }

    /// The host has answered: its listing may go now, and the dial stays on this connection to its end.
    ///
    /// - Returns: False for a connection that was given up. It must not reveal its key: one dial shows a
    ///   device in the middle one number, however often it was dialed again.
    private func hostAnswered(_ id: UUID) -> Bool {
        guard let attempt, attempt.id == id else { return false }
        attempt.hasAnswer = true
        attempt.answerLimit?.cancel()
        if case .dialing = phase { attempt.limit?.cancel() }
        return true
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
        // The road may still be down when a fresh connection is tried: the next one is, in its turn.
        guard failed.redials == 0 || failed.redials >= HostedAttempt.maximumRedials else { return followListing() }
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
            guard case .dialing = phase else { return moveReturnOn() }
            guard current.follows < HostedPursuit.maximumFollows else { return end(.listingWithdrawn) }
            ProximityAudit.log("hosted.guest.listingReplaced")
            startAttempt(to: sighting, follows: current.follows + 1)
        case .wait:
            guard case .dialing = phase else { return moveReturnOn() }
            waitForReplacement(of: current.id, orEnd: .listingWithdrawn)
        }
    }

    /// The listing a return was trying has gone: on to the next, at once a few times, then at the pace
    /// of any other retry, so listings that come and go cannot keep this guest dialing without a pause.
    private func moveReturnOn() {
        attempt?.cancel()
        attempt = nil
        returnFollows += 1
        guard returnFollows <= HostedPursuit.maximumFollows else { return seekHostSoon() }
        seekHost()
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

    /// Dials the host again, once it is listed with a mark this guest recognizes. Only the pair's host can
    /// make a mark, but anyone can list a copy of the whole listing, and an old one may linger. So each
    /// is tried in turn, the one seen first first and a tried one last: a copy costs one try, and however
    /// many keep coming, the host's own turn comes.
    func seekHost() {
        guard case .returning = phase, let secret = pair.secret else { return }
        // R2: bounded by the radio's cap on listings.
        let own = sightings.filter { secret.recognizes($0.listing) }
        returnQueue.removeAll { key in !own.contains { $0.key == key } }
        returnQueue += own.map(\.key).filter { !returnQueue.contains($0) }
        guard returnsByItself, attempt == nil, retryTask == nil, let key = returnQueue.first,
              let next = own.first(where: { $0.key == key }) else { return }
        returnQueue.removeFirst()
        returnQueue.append(key)
        startAttempt(to: next, follows: 0)
    }
}

// MARK: - HostedGuestGreeting

/// The guest's exchange with a host, up to the host's welcome.
struct HostedGuestGreeting {
    /// The control stream, the guest's first.
    let stream: any HostedByteStream
    /// Its connection; nil once the dial is given up.
    let connection: () -> (any HostedConnection)?
    /// The namespace's hosted-session labels.
    let labels: ProximityNamespace.HostedSession
    /// The app's limits.
    let limits: ProximityHostedLimits
    /// ProximityKit's own waits.
    let timing: HostedTiming

    /// Commits, hears the host, asks `answered` whether to go on, reveals, and gives its name in its first sealed frame.
    func join(
        _ listing: HostedListing, name: String, answered: () throws -> Void
    ) async throws -> (link: HostedLink, secret: HostedSecret?) {
        let join = HostedGuestJoin(to: listing, labels: labels)
        try await HostedFraming.send(HostedJoinMessage.commit(join.commitment).bytes, on: stream)
        let answer = try await HostedFraming.receiveJoinMessage(from: stream)
        let joined = try join.finish(answer)
        try answered()
        try await HostedFraming.send(join.reveal.bytes, on: stream)
        let link = try await link(keys: joined.keys, first: .hello, payload: Data(name.utf8))
        return (link: link, secret: joined.secret)
    }

    /// Comes back: both sides give a fresh random value, and the first sealed frame each way proves the
    /// pair's secret.
    func back(to listing: HostedListing, secret: HostedSecret, answered: () throws -> Void) async throws -> HostedLink {
        let own = HostedJoinMessage.randomField()
        try await HostedFraming.send(HostedJoinMessage.returning(random: own).bytes, on: stream)
        switch try await HostedFraming.receiveJoinMessage(from: stream) {
        case .returnAnswer(let random):
            try answered()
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
        guard let connection = connection() else { throw CancellationError() }
        return HostedLink(
            connection: connection, control: stream, seals: seals, streams: streams, keys: keys,
            isHost: false, messageCeiling: limits.messageBytes, timing: timing
        )
    }
}
