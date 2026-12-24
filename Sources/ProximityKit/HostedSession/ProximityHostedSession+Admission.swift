// ProximityHostedSession+Admission.swift
// ProximityKit/HostedSession
//
// Who gets in: the host's side of the join and of the return, for each connection that arrives. Every
// step after a wait asks again whether the place is still free, so two guests at once cannot both have it.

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
    let arrivedAt: ContinuousClock.Instant
    /// Serves its streams, and so keeps it alive.
    let serving: Task<Void, Never>
    /// Ends it if it does not finish the join in time.
    let deadline: Task<Void, Never>

    /// Lets the connection go.
    func cancel() {
        serving.cancel()
        deadline.cancel()
    }
}

// MARK: - Arrivals

extension ProximityHostedSession {

    /// The most connections that may be on their way through the join at once.
    static let maximumArrivals = 4

    /// Takes a connection as an arrival. Nobody is let in here.
    func arrived(_ connection: any HostedConnection) {
        guard listing != nil, admitted == nil, arrivals.count < Self.maximumArrivals else {
            ProximityAudit.log("hosted.host.arrivalRefused", context: ["waiting": String(arrivals.count)])
            return
        }
        let id = UUID()
        let serving = Task { [weak self] in
            do {
                try await connection.serveStreams { [weak self] in await self?.serve($0, of: connection, id: id) }
            } catch {
                guard !Task.isCancelled else { return }
                ProximityAudit.log("hosted.host.arrivalEnded", context: ["error": "\(error)"])
            }
            self?.connectionEnded(id, reason: "the connection's streams ended")
        }
        let deadline = Task { [weak self, timing] in
            guard await HostedTiming.pause(timing.joinDeadline), let self, admitted != id else { return }
            ProximityAudit.log("hosted.host.arrivalTimedOut")
            arrivals.removeValue(forKey: id)?.cancel()
        }
        arrivals[id] = HostedArrival(arrivedAt: .now, serving: serving, deadline: deadline)
        connection.watch { [weak self] in self?.connectionEnded(id, reason: $0) }
    }

    /// A connection is gone: its link ends if it had one, and its place is free.
    private func connectionEnded(_ id: UUID, reason: String) {
        guard admitted != id else {
            pair.link?.end(.lost(reason))
            return
        }
        arrivals.removeValue(forKey: id)?.cancel()
    }

    /// One stream of an arrival: its first is the control stream, every later one a file's.
    private func serve(_ stream: any HostedByteStream, of connection: any HostedConnection, id: UUID) async {
        guard stream.streamID == HostedGreeting.controlStreamID else {
            guard admitted == id else { return }
            await pair.link?.serve(stream)
            return
        }
        do {
            guard let link = try await greet(stream, of: connection, id: id) else {
                try await HostedFraming.send(HostedJoinMessage.refused.bytes, on: stream, isLast: true)
                ProximityAudit.log("hosted.host.guestRefused")
                _ = await HostedTiming.pause(timing.flush)
                arrivals.removeValue(forKey: id)?.cancel()
                return
            }
            await link.run()
        } catch {
            ProximityAudit.log("hosted.host.joinFailed", context: ["error": "\(error)"])
            connectionEnded(id, reason: "the join failed: \(error)")
        }
    }

    /// Reads who is there and lets them in or not.
    ///
    /// - Returns: The link of a guest that is in; nil for one to refuse.
    private func greet(
        _ stream: any HostedByteStream, of connection: any HostedConnection, id: UUID
    ) async throws -> HostedLink? {
        let first = try await HostedFraming.receiveJoinMessage(from: stream)
        guard admitted == nil, let listing, let hosted = namespace.family.hostedSession else { return nil }
        let greeting = HostedGreeting(stream: stream, connection: connection, labels: hosted, limits: pair.limits, timing: timing)
        switch (first, listing.audience, pair.secret) {
        case (.commit(let commitment), .anyone, nil):
            let join = HostedHostJoin(through: listing, commitment: commitment, labels: hosted)
            let (link, secret, name) = try await greeting.join(join)
            // The listing is withdrawn the moment someone is in, so no listing means no place.
            guard admitted == nil, self.listing != nil, let arrival = arrivals[id] else { return nil }
            let guest = ProximityDisplayName.peerDisplayName(name, in: namespace)
            return try letIn(id, arrival, link: link, secret: secret, guest: guest)
        case (.returning(let random), .returning, let secret?):
            let link = try await greeting.returning(random, secret: secret, listing: listing)
            guard admitted == nil, self.listing != nil, let arrival = arrivals[id] else { return nil }
            return try letIn(id, arrival, link: link, secret: nil, guest: "")
        default:
            return nil
        }
    }

    /// Gives the free place to a guest whose join is done, and says so to it.
    private func letIn(
        _ id: UUID, _ arrival: HostedArrival, link: HostedLink, secret: HostedSecret?, guest: String
    ) throws -> HostedLink {
        try link.enqueue(.welcome)
        arrival.deadline.cancel()
        link.start(servingTask: arrival.serving)
        let seconds = (ContinuousClock.now - arrival.arrivedAt) / .seconds(1)
        admit(id, link: link, secret: secret, guest: guest, seconds: seconds)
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
    /// Its connection.
    let connection: any HostedConnection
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
    func returning(_ random: Data, secret: HostedSecret, listing: HostedListing) async throws -> HostedLink {
        let own = HostedJoinMessage.randomField()
        try await HostedFraming.send(HostedJoinMessage.returnAnswer(random: own).bytes, on: stream)
        let keys = secret.returnKeys(sessionID: listing.sessionID, guestRandom: random, hostRandom: own)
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
        let link = HostedLink(
            connection: connection, control: stream, seals: seals, streams: streams, keys: keys,
            isHost: true, messageCeiling: limits.messageBytes, timing: timing
        )
        return (link: link, frame: frame)
    }
}
