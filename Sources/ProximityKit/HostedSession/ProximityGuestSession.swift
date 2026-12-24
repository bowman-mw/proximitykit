// ProximityGuestSession.swift
// ProximityKit/HostedSession
//
// The dialing side of a hosted session: one device browses, shows what is listed, dials the row the
// person picks, and finds its way back after a drop.

import Foundation
import Observation

/// A guest of someone else's hosted session.
///
/// The guest only browses and dials; it never listens and is never listed. It joins on a throwaway key
/// made for that one dial. Once it is in, both screens can show ``ProximityHostedPair/checkNumber`` for
/// the two people to compare.
///
/// **The browse stays up while a connection comes up,** even when the app has stopped it: on iOS 26 a
/// QUIC connection over peer-to-peer Wi-Fi may never complete once the browse that found the other
/// device has ended.
///
/// **A listing that goes away while it is dialed** is not waited on. A host that lists again under the
/// same name and number is dialed at once in its place; with nothing in its place, the dial stops.
///
/// **After a drop** the guest looks for the mark only its host can list, dials that by itself, and
/// carries on with whatever file was under way.
///
/// **Anyone can list any name and number.** Until the two people have compared the number, an app does
/// not know whose device it joined, and should send nothing it would mind a stranger reading.
@Observable
public final class ProximityGuestSession {

    /// Where the guest is. Browsing is separate: see ``ProximityGuestSession/isBrowsing``.
    public nonisolated enum Phase: Equatable, Sendable {
        /// Not connected, and nothing under way.
        case idle
        /// Dialing a host, by its cleaned name.
        case dialing(host: String)
        /// In.
        case connected(host: String)
        /// The connection dropped, and the same host is being looked for.
        case returning(host: String)
        /// The last dial failed, or the session is over.
        case ended(ProximityGuestEnd)
    }

    /// Where the guest is.
    public private(set) var phase: Phase = .idle
    /// The open sessions the browse can see right now.
    public private(set) var listings: [ProximityHostedListing] = []
    /// How many listings wait for a dropped guest that is not this device. Nothing else can be told.
    public private(set) var othersWaiting = 0
    /// Whether the app's browse is on.
    public private(set) var isBrowsing = false
    /// Whether to come back by itself after a drop. When false the guest stays
    /// ``Phase/returning(host:)`` until this is true again or its patience ends.
    public var returnsByItself = true { didSet { seekHost() } }
    /// The host that is connected: its messages, its files and the number to compare.
    public let pair: ProximityHostedPair

    /// The namespace whose hosted-session radio and labels this session uses.
    @ObservationIgnored let namespace: ProximityNamespace
    /// The waits and the extra dials the app set.
    @ObservationIgnored let patience: ProximityGuestPatience
    /// ProximityKit's own waits.
    @ObservationIgnored let timing: HostedTiming
    /// The radio, made at the first browse; a test hands in its own.
    @ObservationIgnored private(set) var transport: (any HostedTransport)?
    /// Everything the browse sees now.
    @ObservationIgnored private(set) var sightings: [HostedSighting] = []
    /// The dial under way.
    @ObservationIgnored var attempt: HostedAttempt?
    /// The dial whose connection is, or was last, the live one.
    @ObservationIgnored var lastJoined: UUID?
    /// The keys of the listings a return may try, the next one first.
    @ObservationIgnored var returnQueue: [String] = []
    /// How often this return moved on at once because the listing it tried had gone.
    @ObservationIgnored var returnFollows = 0
    /// Dials a host answered that were never finished, since the app last started browsing.
    @ObservationIgnored private var unfinishedJoins = 0
    /// The host's cleaned name, while there is one.
    @ObservationIgnored private(set) var joinedName = ""
    /// The name this device gives a host.
    @ObservationIgnored private(set) var ownName = ""
    /// Ends the dial, or the search for the host, when the app's patience is over.
    @ObservationIgnored private var patienceTask: Task<Void, Never>?
    /// The pause before the browse, or the return, is tried again.
    @ObservationIgnored private(set) var retryTask: Task<Void, Never>?
    @ObservationIgnored private var browse: (any HostedRadioRun)?
    @ObservationIgnored private var browsesLeft = HostedRetry.maximum

    /// A guest that is neither browsing nor connected.
    ///
    /// - Parameters:
    ///   - namespace: The guest's namespace, whose family must declare the hosts' hosted session.
    ///   - limits: The sizes the app accepts.
    ///   - patience: How long a dial and a return may take, and when a silent connection is given up.
    public convenience init(
        namespace: ProximityNamespace, limits: ProximityHostedLimits, patience: ProximityGuestPatience
    ) {
        self.init(namespace: namespace, limits: limits, patience: patience, timing: HostedTiming(), transport: nil)
    }

    /// A guest on a radio and waits of the caller's choosing.
    init(
        namespace: ProximityNamespace, limits: ProximityHostedLimits, patience: ProximityGuestPatience,
        timing: HostedTiming, transport: (any HostedTransport)?
    ) {
        self.namespace = namespace
        self.patience = patience
        self.timing = timing
        self.transport = transport
        self.pair = ProximityHostedPair(limits: limits, timing: timing)
    }

    isolated deinit {
        patienceTask?.cancel()
        retryTask?.cancel()
        browse?.stop()
        attempt?.cancel()
        pair.finish(goodbye: true)
    }

    // MARK: What the app calls

    /// Starts browsing for open sessions.
    ///
    /// - Throws: ``ProximityNamespaceError`` on an unsound namespace, or
    ///   ``ProximityHostedError/notDeclared`` when its family has no hosted session.
    public func startBrowsing() throws {
        let hosted = try HostedGate.hostedSession(of: namespace, event: "hosted.guest.namespaceRefused")
        if transport == nil {
            transport = HostedNetworkTransport(hosted, commonName: namespace.family.radios.tlsCommonName)
        }
        if !isBrowsing { unfinishedJoins = 0 }
        isBrowsing = true
        browsesLeft = HostedRetry.maximum
        syncBrowse()
    }

    /// Stops browsing and empties ``listings``. A connection stays, and a dial or a return under way
    /// keeps its own browse until it is through.
    public func stopBrowsing() {
        guard isBrowsing else { return }
        isBrowsing = false
        listings = []
        syncBrowse()
    }

    /// Dials a listed session.
    ///
    /// - Parameters:
    ///   - listing: A row of ``listings``.
    ///   - displayName: This device's name, which the host's app shows. Only that host gets it.
    /// - Throws: ``ProximityHostedError/busy`` while a dial, a connection or a return is on,
    ///   ``ProximityHostedError/listingGone``, ``ProximityHostedError/unusableName``, or
    ///   ``ProximityHostedError/tooManyUnfinishedJoins`` until the app stops browsing and starts again.
    public func dial(_ listing: ProximityHostedListing, as displayName: String) throws {
        switch phase {
        case .dialing, .connected, .returning: throw ProximityHostedError.busy
        case .idle, .ended: break
        }
        guard let name = HostedListing.listedName(displayName, in: namespace) else {
            throw ProximityHostedError.unusableName
        }
        guard let sighting = sightings.first(where: { $0.key == listing.id }) else {
            throw ProximityHostedError.listingGone
        }
        guard unfinishedJoins < HostedJoinLimit.maximumUnfinished else {
            throw ProximityHostedError.tooManyUnfinishedJoins
        }
        ownName = name
        joinedName = listing.name
        phase = .dialing(host: listing.name)
        wait(patience.dial, then: .timedOut)
        startAttempt(to: sighting, follows: 0)
    }

    /// Ends the session, the dial or the search for the host, and tells a connected host so.
    public func leave() {
        guard isUnderWay else { return }
        end(.left, goodbye: true)
    }

    /// Lets the connection go without a goodbye, as a lost network would, and comes back by the same
    /// road. For an app's own test screen.
    public func dropConnection() {
        guard let link = pair.link, link.isOpen else { return }
        link.end(.lost("dropped on purpose"))
    }

    /// Tells the session its app is in front again. A browse that died while the app was away comes back,
    /// and files the device had locked go on.
    public func appBecameActive() {
        pair.carryLockedFilesOn()
        guard needsBrowse else { return }
        browsesLeft = HostedRetry.maximum
        syncBrowse()
        seekHost()
    }

    // MARK: State, for the dial

    /// Whether a dial, a connection or a return is on.
    var isUnderWay: Bool {
        switch phase {
        case .dialing, .connected, .returning: return true
        case .idle, .ended: return false
        }
    }

    /// The guest is in.
    ///
    /// - Returns: Whether the link is the pair's now.
    func joined(over link: HostedLink, secret: HostedSecret?, route: ProximityHostedRoute) -> Bool {
        guard isUnderWay, link.isOpen else { return false }
        if let secret, !pair.begin(secret: secret, peerName: joinedName) { return false }
        attempt = nil
        patienceTask?.cancel()
        retryTask?.cancel()
        retryTask = nil
        link.onEnd = { [weak self, weak link] end in
            guard let self, pair.link === link else { return }
            linkEnded(end)
        }
        phase = .connected(host: joinedName)
        pair.attach(link, route: route)
        syncBrowse()
        ProximityAudit.log("hosted.guest.in", context: ["return": String(route.isReturn)])
        return true
    }

    /// The connection is over: for good after a goodbye, else the host is looked for.
    private func linkEnded(_ how: HostedLinkEnd) {
        guard case .connected = phase else { return }
        guard case .lost(let reason) = how else { return end(.hostEnded, goodbye: false) }
        ProximityAudit.log("hosted.guest.dropped", context: ["reason": reason])
        pair.detach()
        returnQueue = []
        returnFollows = 0
        phase = .returning(host: joinedName)
        browsesLeft = HostedRetry.maximum
        wait(patience.return, then: .hostNotFound)
        syncBrowse()
        seekHost()
    }

    /// The dial or the session is over.
    func end(_ how: ProximityGuestEnd, goodbye: Bool = false) {
        guard isUnderWay else { return }
        ProximityAudit.log("hosted.guest.ended", context: ["how": "\(how)"])
        patienceTask?.cancel()
        retryTask?.cancel()
        retryTask = nil
        // A device in the middle can work out the number once it has answered, so these are counted.
        if case .dialing = phase, attempt?.hasAnswer == true { unfinishedJoins += 1 }
        attempt?.cancel()
        attempt = nil
        phase = .ended(how)
        pair.finish(goodbye: goodbye)
        syncBrowse()
    }

    /// Ends the dial or the return once `duration` is over, whatever it is doing then.
    private func wait(_ duration: Duration, then how: ProximityGuestEnd) {
        patienceTask?.cancel()
        patienceTask = Task { [weak self] in
            guard await HostedTiming.pause(duration) else { return }
            self?.end(how)
        }
    }

    /// Looks at what is listed again after a pause.
    func seekHostSoon() {
        guard retryTask == nil else { return }
        retryTask = Task { [weak self, timing] in
            guard await HostedTiming.pause(timing.retryPause), let self else { return }
            retryTask = nil
            syncBrowse()
            seekHost()
        }
    }
}

// MARK: - The browse

extension ProximityGuestSession {

    /// Whether a browse should be running: the app's, or the one a dial or a return stands on.
    private var needsBrowse: Bool {
        if case .connected = phase { return isBrowsing }
        return isBrowsing || isUnderWay
    }

    /// Starts or stops the browse so that it runs exactly when it should.
    private func syncBrowse() {
        guard needsBrowse else {
            browse?.stop()
            browse = nil
            sightings = []
            othersWaiting = 0
            return
        }
        guard browse == nil, let transport else { return }
        browse = transport.browse(
            onSightings: { [weak self] in self?.saw($0) },
            onChange: { [weak self] in self?.browseChanged($0) }
        )
        ProximityAudit.log("hosted.guest.browsing")
    }

    private func browseChanged(_ change: HostedRadioChange) {
        guard browse != nil else { return }
        switch change {
        case .ready: browsesLeft = HostedRetry.maximum
        case .waiting(let reason): ProximityAudit.log("hosted.guest.browseWaiting", context: ["error": reason])
        case .ended(let reason):
            ProximityAudit.log("hosted.guest.browseDied", context: ["error": reason])
            browse = nil
            guard browsesLeft > 0 else { return }
            browsesLeft -= 1
            seekHostSoon()
        }
    }

    /// What the browse sees now.
    private func saw(_ found: [HostedSighting]) {
        guard browse != nil else { return }
        sightings = found
        let rows = isBrowsing ? found.compactMap { ProximityHostedListing($0, in: namespace) } : []
        if rows != listings { listings = rows }
        // R2: bounded by the radio's cap on listings.
        let waiting = found.filter {
            guard case .returning = $0.listing.audience else { return false }
            return pair.secret?.recognizes($0.listing) != true
        }.count
        if waiting != othersWaiting { othersWaiting = waiting }
        followListing()
        seekHost()
    }
}
