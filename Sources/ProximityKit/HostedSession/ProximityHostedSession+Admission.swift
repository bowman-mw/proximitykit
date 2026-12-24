// ProximityHostedSession+Admission.swift
// ProximityKit/HostedSession
//
// Who gets in: the host's side of the join and of the return, for each connection that arrives. Every
// step after a wait asks again whether the place is still free and still offered to this arrival, so two
// guests at once cannot both have it, and one that stalls cannot take it over later from another.

import Foundation

// MARK: - HostedRetry

/// How often a listener or a browse that died is brought back before the app has to say it is in front.
nonisolated enum HostedRetry {
    /// The most tries in a row.
    static let maximum = 3
}

// MARK: - HostedGate

/// The door both sessions pass before they touch a radio.
nonisolated enum HostedGate {

    /// The namespace's hosted session.
    ///
    /// - Throws: ``ProximityNamespaceError`` when the namespace is unsound, and
    ///   ``ProximityHostedError/notDeclared`` when its family has no hosted session.
    static func hostedSession(
        of namespace: ProximityNamespace, event: String
    ) throws -> ProximityNamespace.HostedSession {
        try ProximityNamespaceGate.refuseUnsound(namespace.soundness, event: event, at: .start)
        guard let hosted = namespace.family.hostedSession else {
            ProximityAudit.log(event, context: ["at": "start", "first": "notDeclared"])
            throw ProximityHostedError.notDeclared
        }
        return hosted
    }
}

// MARK: - HostedArrival

/// One connection that arrived, until it is refused or its link ends.
struct HostedArrival {
    /// When it arrived.
    let arrivedAt = ContinuousClock.now
    /// The id of the listing it came in on. It can only ever be let in through that one.
    let sessionID: String
    /// The connection.
    let connection: any HostedConnection
    /// Serves its streams, and so keeps it alive.
    let serving: Task<Void, Never>
    /// Ends it if it does not finish the join in time.
    let deadline: Task<Void, Never>
    /// The control stream, once it has said something.
    var control: (any HostedByteStream)?
    /// Whether its commitment was answered, from which on it can tell what the number would be.
    var wasAnswered = false
    /// Whether it says it is the guest coming back. Anyone can say so; the proof lets it in.
    var claimsReturn = false

    /// Lets the connection go.
    func cancel() {
        serving.cancel()
        deadline.cancel()
    }

    /// Says no, then lets the connection go. The word may never get out, so nothing waits for it.
    func refuse(flush: Duration) {
        guard let control else { return cancel() }
        let word = Task {
            do {
                try await HostedFraming.send(HostedJoinMessage.refused.bytes, on: control, isLast: true)
            } catch {
                ProximityAudit.log("hosted.host.refusalNotSent", context: ["error": "\(error)"])
            }
        }
        Task {
            _ = await HostedTiming.pause(flush)
            word.cancel()
            cancel()
        }
    }
}

// MARK: - HostedAdmission

/// What the host does with an arrival's first word.
enum HostedAdmission {
    /// Answers its commitment.
    case join(HostedGreeting, HostedHostJoin)
    /// Lets it prove that it holds `secret`.
    case back(HostedGreeting, random: Data, secret: HostedSecret, sessionID: String)
}

// MARK: - Arrivals

extension ProximityHostedSession {

    /// The most connections that may be on their way through the join at once.
    static let maximumArrivals = 4

    /// Takes a connection as an arrival. Nobody is let in here.
    func arrived(_ connection: any HostedConnection) {
        guard let listing, admitted == nil else { return }
        makeRoom()
        guard arrivals.count < Self.maximumArrivals else {
            ProximityAudit.log("hosted.host.arrivalRefused", context: ["waiting": String(arrivals.count)])
            return
        }
        let id = UUID()
        arrivals[id] = HostedArrival(
            sessionID: listing.sessionID, connection: connection, serving: serve(connection, id: id),
            deadline: deadline(for: id, after: timing.joinDeadline)
        )
        connection.watch { [weak self] in self?.connectionEnded(id, reason: $0) }
    }

    /// Frees an arrival's place after `wait`, unless it is in by then.
    @discardableResult
    private func deadline(for id: UUID, after wait: Duration) -> Task<Void, Never> {
        Task { [weak self] in
            guard await HostedTiming.pause(wait), let self, admitted != id else { return }
            ProximityAudit.log("hosted.host.arrivalTimedOut")
            drop(id)
        }
    }

    /// With every place taken, frees the one held longest by a connection that has not said a word, or
    /// that says it is the guest coming back and has not proved it. The guest itself comes last, so it is
    /// the last to go.
    private func makeRoom() {
        guard arrivals.count >= Self.maximumArrivals else { return }
        let unproven = arrivals.filter { $0.value.control == nil || $0.value.claimsReturn }
        guard let oldest = unproven.min(by: { $0.value.arrivedAt < $1.value.arrivedAt }) else { return }
        ProximityAudit.log("hosted.host.arrivalEvicted")
        drop(oldest.key)
    }

    /// Frees an arrival's place, and counts its join when it was answered and is not finished.
    func drop(_ id: UUID, isRefused: Bool = false) {
        guard let arrival = arrivals.removeValue(forKey: id) else { return }
        if isRefused { arrival.refuse(flush: timing.flush) } else { arrival.cancel() }
        guard arrival.wasAnswered else { return }
        joinBrokenOff()
    }

    /// A connection is gone: its link ends if it had one, and its place is free.
    private func connectionEnded(_ id: UUID, reason: String) {
        guard admitted != id else {
            pair.link?.end(.lost(reason))
            return
        }
        drop(id)
    }

    /// Serves an arrival's streams: its first is the control stream, every later one a file's. Holds the
    /// session only between waits, so an app that lets go of it ends it.
    private func serve(_ connection: any HostedConnection, id: UUID) -> Task<Void, Never> {
        Task { [weak self] in
            do {
                try await connection.serveStreams { [weak self] stream in
                    if stream.streamID == HostedGreeting.controlStreamID {
                        await HostedAside.run { [weak self] in
                            let session: () -> ProximityHostedSession? = { [weak self] in self }
                            await Self.greet(stream, id: id, session: session)?.run()
                        }
                    } else if self?.admitted == id, let link = self?.pair.link {
                        await HostedAside.run { await link.serve(stream) }
                    }
                }
            } catch {
                guard !Task.isCancelled else { return }
                ProximityAudit.log("hosted.host.arrivalEnded", context: ["error": "\(error)"])
            }
            self?.connectionEnded(id, reason: "the connection's streams ended")
        }
    }

    /// Reads who is there and lets them in or not.
    ///
    /// - Parameter session: The session, for as long as its app keeps it.
    /// - Returns: The link of a guest that is in.
    private static func greet(
        _ stream: any HostedByteStream, id: UUID, session: () -> ProximityHostedSession?
    ) async -> HostedLink? {
        do {
            let first = try await HostedFraming.receiveJoinMessage(from: stream)
            switch session()?.admission(for: first, on: stream, id: id) {
            case .join(let greeting, let join)?:
                let done = try await greeting.join(join)
                return try session()?.finish(id, link: done.link, secret: done.secret, name: done.name)
            case .back(let greeting, let random, let secret, let sessionID)?:
                let link = try await greeting.returning(random, secret: secret, sessionID: sessionID)
                return try session()?.finish(id, link: link, returningWith: secret)
            case nil:
                return nil
            }
        } catch {
            ProximityAudit.log("hosted.host.joinFailed", context: ["error": "\(error)"])
            session()?.connectionEnded(id, reason: "the join failed: \(error)")
            return nil
        }
    }

    /// Whether an arrival may still be let in through the listing it came in on.
    private func isWelcome(_ id: UUID) -> Bool {
        guard admitted == nil, let arrival = arrivals[id], let listing else { return false }
        return arrival.sessionID == listing.sessionID
    }

    /// What to do with an arrival's first word; nil after refusing it.
    private func admission(
        for first: HostedJoinMessage, on stream: any HostedByteStream, id: UUID
    ) -> HostedAdmission? {
        arrivals[id]?.control = stream
        guard isWelcome(id), let listing, let hosted = namespace.family.hostedSession else {
            refuse(id)
            return nil
        }
        let greeting = HostedGreeting(
            stream: stream, connection: { [weak self] in self?.arrivals[id]?.connection }, labels: hosted,
            limits: pair.limits, timing: timing
        )
        switch (first, listing.audience, pair.secret) {
        case (.commit(let commitment), .anyone, nil) where mayAnswerJoin:
            arrivals[id]?.wasAnswered = true
            return .join(greeting, HostedHostJoin(through: listing, commitment: commitment, labels: hosted))
        case (.returning(let random), .returning, let secret?):
            arrivals[id]?.claimsReturn = true
            deadline(for: id, after: timing.returnProof)
            return .back(greeting, random: random, secret: secret, sessionID: listing.sessionID)
        default:
            refuse(id)
            return nil
        }
    }

    private func refuse(_ id: UUID) {
        ProximityAudit.log("hosted.host.guestRefused")
        drop(id, isRefused: true)
    }

    /// Gives the free place to a guest that finished a first join: only through a listing open to anyone,
    /// and only while there is no pair.
    private func finish(_ id: UUID, link: HostedLink, secret: HostedSecret, name: String) throws -> HostedLink? {
        guard isWelcome(id), case .anyone = listing?.audience, pair.secret == nil else {
            refuse(id)
            return nil
        }
        return try letIn(id, link: link, secret: secret, guest: ProximityDisplayName.peerDisplayName(name, in: namespace))
    }

    /// Gives the place back to the guest it is kept for: only for the very secret the exchange proved.
    private func finish(_ id: UUID, link: HostedLink, returningWith secret: HostedSecret) throws -> HostedLink? {
        guard isWelcome(id), case .returning = listing?.audience, secret.isSame(as: pair.secret) else {
            refuse(id)
            return nil
        }
        return try letIn(id, link: link, secret: nil, guest: "")
    }

    /// Lets a guest in, says so to it, and refuses everyone else who is still at the door.
    private func letIn(_ id: UUID, link: HostedLink, secret: HostedSecret?, guest: String) throws -> HostedLink? {
        guard let arrival = arrivals[id], link.isOpen else { return nil }
        if let secret, !pair.begin(secret: secret, peerName: guest) {
            refuse(id)
            return nil
        }
        try link.enqueue(.welcome)
        arrivals[id]?.wasAnswered = false
        arrival.deadline.cancel()
        link.start(servingTask: arrival.serving)
        let seconds = (ContinuousClock.now - arrival.arrivedAt) / .seconds(1)
        admit(id, link: link, isReturn: secret == nil, seconds: seconds)
        // R2: bounded by the cap on arrivals.
        for other in arrivals.keys where other != id { drop(other, isRefused: true) }
        return link
    }
}

// MARK: - HostedGreeting

/// The host's exchange with one arrival, up to the point where the session decides.
struct HostedGreeting {
    /// The guest opens its first stream before anything else, and QUIC numbers it 0.
    nonisolated static let controlStreamID: UInt64 = 0
    /// The most bytes of the name a guest gives.
    nonisolated static let nameCeiling = 256

    /// The control stream.
    let stream: any HostedByteStream
    /// Its connection; nil once the arrival is gone.
    let connection: () -> (any HostedConnection)?
    /// The namespace's hosted-session labels.
    let labels: ProximityNamespace.HostedSession
    /// The app's limits.
    let limits: ProximityHostedLimits
    /// ProximityKit's own waits.
    let timing: HostedTiming

    /// Answers a commitment, checks the reveal, and reads the guest's name out of its first sealed
    /// frame, which only a device with the same secret and the same transcript could have sealed.
    func join(_ join: HostedHostJoin) async throws -> (link: HostedLink, secret: HostedSecret, name: String) {
        try await HostedFraming.send(join.answer.bytes, on: stream)
        let joined = try join.finish(try await HostedFraming.receiveJoinMessage(from: stream))
        let (link, frame) = try await link(keys: joined.keys)
        guard frame.kind == .hello, let name = String(data: frame.payload, encoding: .utf8) else {
            throw HostedJoinError.unexpectedMessage
        }
        return (link: link, secret: joined.secret, name: name)
    }

    /// Answers a returning guest, whose first sealed frame must be under keys only the pair's secret gives.
    func returning(_ random: Data, secret: HostedSecret, sessionID: String) async throws -> HostedLink {
        let own = HostedJoinMessage.randomField()
        try await HostedFraming.send(HostedJoinMessage.returnAnswer(random: own).bytes, on: stream)
        let keys = secret.returnKeys(sessionID: sessionID, guestRandom: random, hostRandom: own)
        let (link, frame) = try await link(keys: keys)
        guard frame.kind == .back, frame.payload.isEmpty else { throw HostedJoinError.unexpectedMessage }
        return link
    }

    /// Opens the guest's first sealed frame, and makes the link that carries on from it.
    private func link(keys: HostedConnectionKeys) async throws -> (link: HostedLink, frame: HostedFrame) {
        var streams = HostedStreamBook()
        try streams.claim(stream.streamID)
        var seals = try keys.seals(streamID: stream.streamID, asHost: true)
        let bytes = try await HostedFraming.receive(
            from: stream, ceiling: Self.nameCeiling + HostedSeal.overheadBytes
        )
        let frame = try seals.open.open(bytes)
        guard let connection = connection() else { throw CancellationError() }
        let link = HostedLink(
            connection: connection, control: stream, seals: seals, streams: streams, keys: keys,
            isHost: true, messageCeiling: limits.messageBytes, timing: timing
        )
        return (link: link, frame: frame)
    }
}
