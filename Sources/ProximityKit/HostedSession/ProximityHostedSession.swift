// ProximityHostedSession.swift
// ProximityKit/HostedSession
//
// The listening side of a hosted session: one device lists itself under a name and a number, lets in
// the first guest that completes the join, and is then neither seen nor reachable until its app says so.

import Foundation
import Observation

/// A session this device hosts, for one guest at a time.
///
/// The host only listens; it never browses. While it is ``Phase/open`` it lists a name and a number, and
/// nothing else: no key, no fingerprint. The first guest to complete the join is in, and at that moment
/// the listing is withdrawn, so nobody else can see the session or reach it until ``admitAnother()`` or
/// ``stop()``.
///
/// **After a drop** the session stays locked to its guest and lists again with no name and no number,
/// only a mark that guest can recognize. Anyone else who looks learns that some device is there. Only the
/// holder of the pair's secret gets back in. A goodbye from either side ends the pair, and nobody is
/// waited for.
///
/// **When the app comes back to the front,** call ``appBecameActive()``. The system can end a listener
/// while its app is away; that call lists the session again in the same phase, with the same number and
/// the same secret. ProximityKit reads no app lifecycle of its own.
@Observable
public final class ProximityHostedSession {

    /// Where the session is.
    public nonisolated enum Phase: Equatable, Sendable {
        /// Not started.
        case idle
        /// Listed under its name and number; nobody is in.
        case open
        /// One guest is in, by its cleaned name. `isConnected` is false while that guest is away.
        case locked(guest: String, isConnected: Bool)
        /// The session is off the air. After ``ProximityHostedError/radio(_:)``
        /// ``ProximityHostedSession/appBecameActive()`` tries again; after
        /// ``ProximityHostedError/tooManyUnfinishedJoins`` only a new start does.
        case failed(ProximityHostedError)
    }

    /// Where the session is.
    public private(set) var phase: Phase = .idle
    /// The name being listed, cleaned; empty before a start.
    public private(set) var displayName = ""
    /// The number being listed: the same until ``stop()``, whoever comes and goes. Empty before a start.
    public private(set) var number = ""
    /// Whether the session is on the air now: false when locked and connected, and while its listener is
    /// down and should not be, which ``appBecameActive()`` puts right.
    public private(set) var isListed = false
    /// Whether a guest that dropped is waited for.
    public private(set) var isWaitingForReturn = false
    /// The guest that is in: its messages, its files and the number to compare.
    public let pair: ProximityHostedPair

    /// The namespace whose hosted-session radio and labels this session uses.
    @ObservationIgnored let namespace: ProximityNamespace
    /// ProximityKit's own waits.
    @ObservationIgnored let timing: HostedTiming
    /// The radio, made at the first start; a test hands in its own.
    @ObservationIgnored private var transport: (any HostedTransport)?
    /// What should be on the air now; nil when nothing should.
    @ObservationIgnored private(set) var listing: HostedListing?
    /// Connections that have not finished the join, by their own ids.
    @ObservationIgnored var arrivals: [UUID: HostedArrival] = [:]
    /// The connection that is in.
    @ObservationIgnored var admitted: UUID?
    @ObservationIgnored private var listener: (any HostedRadioRun)?
    @ObservationIgnored private var relistTask: Task<Void, Never>?
    @ObservationIgnored private var relistsLeft = HostedRetry.maximum
    /// Joins that were answered and then broken off since the start. Nothing but a new start resets it.
    @ObservationIgnored private(set) var unfinishedJoins = 0

    /// A session that is not started.
    ///
    /// - Parameters:
    ///   - namespace: The host's namespace, whose family must declare a hosted session.
    ///   - limits: The sizes the app accepts.
    public convenience init(namespace: ProximityNamespace, limits: ProximityHostedLimits) {
        self.init(namespace: namespace, limits: limits, timing: HostedTiming(), transport: nil)
    }

    /// A session on a radio and waits of the caller's choosing.
    init(
        namespace: ProximityNamespace, limits: ProximityHostedLimits, timing: HostedTiming,
        transport: (any HostedTransport)?
    ) {
        self.namespace = namespace
        self.timing = timing
        self.transport = transport
        self.pair = ProximityHostedPair(limits: limits, timing: timing)
    }

    isolated deinit {
        relistTask?.cancel()
        listener?.stop()
        // R2: bounded by the cap on arrivals.
        for (id, arrival) in arrivals where id != admitted { arrival.cancel() }
        pair.finish(goodbye: true)
    }

    // MARK: What the app calls

    /// Lists the session and waits for a guest. A session that failed is started afresh.
    ///
    /// - Parameters:
    ///   - displayName: The name to list. Anyone nearby can read it.
    ///   - number: The number to list beside it, the app's own or one ProximityKit draws.
    /// - Throws: ``ProximityNamespaceError`` on an unsound namespace; ``ProximityHostedError/notDeclared``
    ///   when its family has no hosted session, ``ProximityHostedError/busy`` when already started,
    ///   ``ProximityHostedError/unusableName`` or ``ProximityHostedError/unusableNumber``, and
    ///   ``ProximityHostedError/radio(_:)`` when the listener cannot start.
    public func start(displayName: String, number: ProximityHostedNumber) throws {
        let hosted = try HostedGate.hostedSession(of: namespace, event: "hosted.host.namespaceRefused")
        switch phase {
        case .idle, .failed: break
        case .open, .locked: throw ProximityHostedError.busy
        }
        guard let name = HostedListing.listedName(displayName, in: namespace) else {
            throw ProximityHostedError.unusableName
        }
        guard let digits = number.digits() else { throw ProximityHostedError.unusableNumber }
        if transport == nil {
            transport = HostedNetworkTransport(hosted, commonName: namespace.family.radios.tlsCommonName)
        }
        stop()
        unfinishedJoins = 0
        self.displayName = name
        self.number = digits
        relistsLeft = HostedRetry.maximum
        phase = .open
        listing = HostedListing(for: .anyone(name: name, number: digits))
        do {
            try startListening()
        } catch {
            stop()
            throw ProximityHostedError.radio("\(error)")
        }
    }

    /// Ends the pair, if there is one, and lists the session again under the same name and number, so
    /// someone else can join. Does nothing unless the session is locked.
    ///
    /// A person should ask for this, never the app by itself each time a guest leaves: every join is one
    /// more try at a matching number for a device in the middle. ProximityKit counts a guest that leaves
    /// without a word as an unfinished join, but one that says a word first looks like any other guest.
    public func admitAnother() {
        guard case .locked = phase else { return }
        ProximityAudit.log("hosted.host.admitAnother")
        letGo(goodbye: true)
        openAgain()
    }

    /// Ends the pair, if there is one, and the session.
    public func stop() {
        guard phase != .idle else { return }
        letGo(goodbye: true)
        phase = .idle
        displayName = ""
        number = ""
    }

    /// Tells the session its app is in front again. A listener that died while the app was away comes
    /// back as it was: the same phase, number and secret. Files the device had locked go on.
    public func appBecameActive() {
        pair.carryLockedFilesOn()
        guard listing != nil else { return }
        relistsLeft = HostedRetry.maximum
        guard listener == nil else { return }
        relistTask?.cancel()
        relistTask = nil
        relist()
    }
}

// MARK: - The listing

extension ProximityHostedSession {

    /// Puts ``listing`` on the air.
    private func startListening() throws {
        guard let listing, let transport, listener == nil else { return }
        let sessionID = listing.sessionID
        listener = try transport.listen(
            as: listing,
            onConnection: { [weak self] in self?.arrived($0) },
            onChange: { [weak self] in self?.listenerChanged($0, of: sessionID) }
        )
        ProximityAudit.log("hosted.host.listening", context: ["return": String(isWaitingForReturn)])
    }

    /// Takes the session off the air, for good or until something new is listed.
    private func withdraw() {
        listing = nil
        isListed = false
        isWaitingForReturn = false
        relistTask?.cancel()
        relistTask = nil
        listener?.stop()
        listener = nil
    }

    private func listenerChanged(_ change: HostedRadioChange, of sessionID: String) {
        guard listing?.sessionID == sessionID else { return }
        switch change {
        case .ready:
            isListed = true
            relistsLeft = HostedRetry.maximum
        case .waiting(let reason):
            ProximityAudit.log("hosted.host.listenerWaiting", context: ["error": reason])
        case .ended(let reason):
            ProximityAudit.log("hosted.host.listenerDied", context: ["error": reason])
            listener = nil
            isListed = false
            relistSoon(after: reason)
        }
    }

    /// Lists again after a pause, a few times; then waits for the app to come to the front.
    private func relistSoon(after reason: String) {
        guard relistTask == nil else { return }
        guard relistsLeft > 0 else {
            if case .open = phase { phase = .failed(.radio(reason)) }
            return
        }
        relistsLeft -= 1
        relistTask = Task { [weak self, timing] in
            guard await HostedTiming.pause(timing.retryPause), let self else { return }
            relistTask = nil
            relist()
        }
    }

    /// Lists what should be listed, under a fresh id: the old one may still be in a guest's list, on a
    /// name that reaches nobody.
    private func relist() {
        guard let audience = listing?.audience, listener == nil else { return }
        if case .returning = audience, let secret = pair.secret {
            list(returningTo: secret)
        } else {
            listing = HostedListing(for: audience)
        }
        do {
            try startListening()
            if case .failed = phase { phase = .open }
        } catch {
            relistSoon(after: "\(error)")
        }
    }

    /// Sets the listing that only the guest holding `secret` can recognize.
    private func list(returningTo secret: HostedSecret) {
        let sessionID = UUID().uuidString
        listing = HostedListing(
            sessionID: sessionID, for: .returning(mark: secret.returnMark(sessionID: sessionID))
        )
        isWaitingForReturn = true
    }

    /// Opens the session to anyone, under the same name and number.
    private func openAgain() {
        guard unfinishedJoins < HostedJoinLimit.maximumUnfinished else { return failForUnfinishedJoins() }
        phase = .open
        relistsLeft = HostedRetry.maximum
        listing = HostedListing(for: .anyone(name: displayName, number: number))
        relist()
    }

    /// Whether one more join may be answered, those under way counted as if they were broken off.
    var mayAnswerJoin: Bool {
        // R2: bounded by the cap on arrivals.
        let underWay = arrivals.values.filter(\.wasAnswered).count
        return unfinishedJoins + underWay < HostedJoinLimit.maximumUnfinished
    }

    /// A join was answered and not finished. A device in the middle can work out the number it would get
    /// before it finishes, and break off when it is the wrong one, so these are counted, and at the limit
    /// the session leaves the air. A pair that is in keeps its session; nobody new is let in after it.
    func joinBrokenOff() {
        unfinishedJoins += 1
        guard unfinishedJoins >= HostedJoinLimit.maximumUnfinished, pair.secret == nil, listing != nil else { return }
        failForUnfinishedJoins()
    }

    private func failForUnfinishedJoins() {
        ProximityAudit.log("hosted.host.tooManyUnfinishedJoins")
        withdraw()
        phase = .failed(.tooManyUnfinishedJoins)
        // R2: bounded by the cap on arrivals.
        for id in arrivals.keys { drop(id, isRefused: true) }
    }

    /// Drops everything that is going on, but not the name and the number.
    private func letGo(goodbye: Bool) {
        withdraw()
        // R2: bounded by the cap on arrivals. The one that is in is left to its link, whose goodbye it
        // still has to carry.
        for (id, arrival) in arrivals where id != admitted { arrival.cancel() }
        arrivals = [:]
        admitted = nil
        pair.finish(goodbye: goodbye)
    }
}

// MARK: - The guest

extension ProximityHostedSession {

    /// A connection finished the join or the return: it is in, and the session leaves the air.
    ///
    /// - Parameters:
    ///   - id: The arrival.
    ///   - link: Its link.
    ///   - isReturn: Whether it came back to the pair there was.
    ///   - seconds: How long the join took.
    func admit(_ id: UUID, link: HostedLink, isReturn: Bool, seconds: Double) {
        guard admitted == nil, arrivals[id] != nil, let name = pair.peerName else { return }
        admitted = id
        withdraw()
        link.onEnd = { [weak self, weak link] end in
            guard let self, let link, admitted == id else { return }
            linkEnded(link, end)
        }
        phase = .locked(guest: name, isConnected: true)
        pair.attach(link, route: ProximityHostedRoute(
            interfaces: link.connection?.interfaces ?? [], secondsToJoin: seconds, isReturn: isReturn
        ))
        ProximityAudit.log("hosted.host.guestIn", context: ["return": String(isReturn)])
    }

    /// The guest's connection is over. A goodbye ends the pair. A drop waits for the guest, unless it
    /// never showed that it knew it was in: then nobody is, and the session is open again.
    private func linkEnded(_ link: HostedLink, _ end: HostedLinkEnd) {
        guard case .locked(let guest, _) = phase, let id = admitted else { return }
        admitted = nil
        arrivals.removeValue(forKey: id)?.cancel()
        guard case .lost(let reason) = end else {
            ProximityAudit.log("hosted.host.guestLeft")
            // One that came only to leave has had another guess at the number.
            if !link.hasHeardFrame, pair.route?.isReturn == false { unfinishedJoins += 1 }
            pair.finish(goodbye: false)
            phase = .locked(guest: guest, isConnected: false)
            return
        }
        ProximityAudit.log("hosted.host.guestDropped", context: ["reason": reason])
        let isReturn = pair.route?.isReturn ?? false
        guard link.hasHeardFrame || isReturn, let secret = pair.secret else {
            pair.finish(goodbye: false)
            // A join whose guest never spoke afterwards was not finished either.
            unfinishedJoins += 1
            return openAgain()
        }
        pair.detach()
        phase = .locked(guest: guest, isConnected: false)
        relistsLeft = HostedRetry.maximum
        list(returningTo: secret)
        relist()
    }
}
