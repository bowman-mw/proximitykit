import Combine
import Foundation
import Observation

// MARK: - ProximityTapRendezvousQuestion

/// The question a rendezvous asks once both phones tapped: "Start a hangout with Rae?".
public nonisolated struct ProximityTapRendezvousQuestion: Equatable, Sendable {
    /// The name the other person appears as, exactly as they revealed it. Untrusted display text:
    /// the host sanitizes it before drawing it.
    public let displayName: String
    /// Their companion's look, as their host encoded it.
    public let look: Data
}

/// How a rendezvous conversation ended without a match.
public nonisolated enum ProximityTapRendezvousEnd: Equatable, Sendable {
    /// This person said Not now, or left the question unanswered.
    case declinedHere
    /// The other person said Not now.
    case declinedThere
    /// The link dropped or the peer broke the protocol after the tap.
    case lost
}

// MARK: - ProximityTapRendezvous

/// Meeting someone new by tapping phones, with nothing that identifies either person sent before both
/// say yes (spec §1.5, P1 and P2).
///
/// **What goes on the air.** The pair radio's row under the profile's own TXT mode, advertising only
/// `v`, `mode` and the radio's per-posture `sid` — no name, no fingerprint, no mesh fields. The
/// radio mints a fresh Bonjour instance name, TLS identity and `sid` at every ``start()``, and this
/// engine mints fresh X25519 secrets with them, so every rotation is a new stranger to anyone
/// listening. It rotates at every start (a Home visit) and at least every
/// ``TapRendezvousFormat/rotationInterval`` while running; a rotation waits only while a question is
/// up, at most ``questionTimeout``.
///
/// **What crosses, and when** (``TapRendezvousLink``): ephemeral hellos; a sealed, fresh Nearby
/// Interaction token per link; at the tap, the name and companion; and only after both people said
/// yes, the long-term keys — the first time this engine even reaches them — signed over the
/// rendezvous transcript. ``onMatched`` then hands the host the peer it may admit.
///
/// **One link at a time** (the pair radio's single tunnel). The side with the lower `sid` dials;
/// a link that never comes within 3 m gives up after ``idleLinkTimeout`` and lets the next nearby phone
/// go first for ``coolingSeconds``; with nobody else around the same phone is tried again after
/// ``retrySeconds``. A link that drops never forgets its peer: the radio reports an advertisement once,
/// so a forgotten peer would stay a stranger until one side rotated. Only the browser losing it does.
///
/// **Measuring that stops** (before a tap) is tried again, not waited out: the provider runs again each time the
/// peer times out, and a link whose session ended, or that went silent with the peer within 3 m, ends at once so
/// the next one measures with fresh tokens. After ``maxQuickEnds`` such links in a row with no distance, a link
/// waits out ``idleLinkTimeout`` again, so a phone that may not measure does not dial without pause.
///
/// **How near is a tap** is the app's: the hold of its pair profile's policy
/// (``ProximityConnectionPolicy/Confirmation/whenClose(_:)``). Each phone measures its own whole hold, so
/// between two apps with different holds both must be met. A profile whose policy has no hold never starts.
///
/// `@MainActor` (the module default). The host starts and stops it from its run policy only.
@Observable
public final class ProximityTapRendezvous {

    /// Whether the radio is up.
    public private(set) var isRunning = false
    /// Strength (0 far … 1 touching) of a Fernlet within 3 m, or `nil` when none is: the rings.
    public private(set) var closeness: Double?
    /// The question, once both phones tapped and revealed.
    public private(set) var question: ProximityTapRendezvousQuestion?
    /// This person said yes and the other has not answered yet.
    public private(set) var isWaitingForPeer = false

    /// This phone measured the tap (the host plays its one firm haptic).
    @ObservationIgnored public var onTap: (() -> Void)?
    /// Both said yes and the peer's card verified.
    @ObservationIgnored public var onMatched: ((ProximityTapRendezvousMatch) -> Void)?
    /// A conversation that reached the tap ended without a match.
    @ObservationIgnored public var onEnded: ((ProximityTapRendezvousEnd) -> Void)?
    /// This person's companion look, read at the tap. Empty by default.
    @ObservationIgnored public var companionLook: () -> Data = { Data() }
    /// The name this person appears as, read at the tap; `nil` reads the host's
    /// ``ProximityHost/proximityDisplayName``.
    @ObservationIgnored public var revealedName: (() -> String)?

    /// A link with no reading within 3 m for this long gives up.
    static let idleLinkTimeout: TimeInterval = 30
    /// A link whose peer was last read within 3 m, with no reading at all for this long, has stopped measuring.
    /// The rings go after as long with no distance.
    static let silenceTimeout: TimeInterval = 8
    /// How many links in a row may end early for lost measuring before one reads a distance.
    static let maxQuickEnds = 3
    /// A peer declined, matched or refused is not dialed or accepted again for this long; one whose link
    /// only dropped or idled out lets every other peer go first for as long.
    static let coolingSeconds: TimeInterval = 45
    /// The least wait before dialing a peer whose link dropped, idled out or never formed.
    static let retrySeconds: TimeInterval = 5
    /// A dial that has not connected for this long is given up, so a phone that left without a goodbye
    /// cannot hold the one tunnel.
    static let dialTimeout: TimeInterval = 10
    /// An unanswered question counts as Not now, and a yes the other never answered ends, after this long.
    static let questionTimeout: TimeInterval = 120
    /// Cap on browsed advertisements and cooling entries (Power of 10 rule 3).
    static let maxTracked = 32

    /// Held weakly: the host owns this engine, and an engine that outlives it does nothing.
    @ObservationIgnored private weak var host: (any ProximityHost)?
    /// The profile it advertises and signs under.
    @ObservationIgnored public nonisolated let profile: ProximityTapRendezvousProfile
    @ObservationIgnored private let radio: any ProximityPairRadioSession
    @ObservationIgnored private let makeRanging: () -> any RangingProvider
    @ObservationIgnored private let now: () -> Date
    @ObservationIgnored private let profileIsOfNamespace: Bool
    @ObservationIgnored private(set) var secrets = TapRendezvousSecrets.fresh()
    @ObservationIgnored private var discovered: [UUID: PeerHandle] = [:]
    @ObservationIgnored private var cooling: [String: Date] = [:]
    /// When each peer whose link only dropped, idled out or never formed did so, by session id.
    @ObservationIgnored private var dropped: [String: Date] = [:]
    /// The dial that is out, until its tunnel comes up or it fails.
    @ObservationIgnored private var dialing: (peer: PeerHandle, sessionID: String, since: Date)?
    @ObservationIgnored private var active: ActiveLink?
    @ObservationIgnored private var rotationTask: Task<Void, Never>?
    @ObservationIgnored private var watchdogTask: Task<Void, Never>?
    /// Links ended early for lost measuring since one last read a distance (``maxQuickEnds``).
    @ObservationIgnored private var quickEnds = 0
    /// How many rotations have run since construction (a start counts as one).
    @ObservationIgnored private(set) var rotations = 0

    /// A rendezvous on the host's pair radio, ranging with the host's provider.
    public convenience init(host: any ProximityHost, profile: ProximityTapRendezvousProfile) {
        self.init(host: host, profile: profile, makeRadio: nil, makeRanging: nil, now: Date.init)
    }

    /// The seam a unit test builds through: a radio and ranging of its own, and a clock.
    init(
        host: any ProximityHost,
        profile: ProximityTapRendezvousProfile,
        makeRadio: (() -> any ProximityPairRadioSession)?,
        makeRanging: (() -> any RangingProvider)?,
        now: @escaping () -> Date
    ) {
        self.host = host
        self.profile = profile
        self.now = now
        self.profileIsOfNamespace = ProximityPairSession.check(profile.pair, isOf: host.proximityNamespace)
        self.radio = makeRadio?() ?? NetworkPairSession(namespace: host.proximityNamespace, profile: profile.pair)
        self.makeRanging = makeRanging ?? { [weak host] in host?.makeProximityRangingProvider() ?? NoopRangingProvider() }
        wireRadio()
    }

    deinit {
        rotationTask?.cancel()
        watchdogTask?.cancel()
    }

    // MARK: Lifecycle

    /// Brings the radio up under fresh secrets. A no-op while running.
    public func start() {
        guard !isRunning else { return }
        guard profileIsOfNamespace else {
            ProximityAudit.log("\(profile.pair.auditArea).profile.namespaceMismatch", context: ["at": "start"])
            return
        }
        guard profile.pair.policy.hold != nil else {
            // Nobody could ever tap, so nobody is told this phone is here.
            ProximityAudit.log("\(profile.pair.auditArea).profile.hasNoHold", context: [:])
            return
        }
        isRunning = true
        bringUp()
    }

    /// Stands everything down and forgets every secret, peer and question.
    public func stop() {
        guard isRunning else { return }
        isRunning = false
        tearDown(why: "stopped")
        rotationTask?.cancel()
        rotationTask = nil
        watchdogTask?.cancel()
        watchdogTask = nil
        cooling.removeAll()
        dropped.removeAll()
    }

    /// The person's answer to ``question``.
    public func answer(_ yes: Bool) {
        guard let active, question != nil else { return }
        let identity = yes ? longTermIdentity() : nil
        guard !yes || identity != nil else {
            apply(active.link.answer(false, identity: nil), to: active)
            return
        }
        question = nil
        isWaitingForPeer = yes
        apply(active.link.answer(yes, identity: identity), to: active)
    }

    /// Takes back a yes while waiting for the other person (Not now on the waiting sheet): the link ends
    /// and the other phone sees it drop. Nothing long-term was sent — a card goes only after both said
    /// yes, and then the match has already happened. A no-op with no conversation up.
    public func withdraw() {
        guard let active, active.link.isInConversation else { return }
        end(active, reason: .declinedHere, why: "withdrawn", cools: true)
    }

    /// Drops this rotation's posture, secrets and peers and comes back up as a stranger.
    func rotate() {
        guard isRunning else { return }
        if let active, active.link.isInConversation, now().timeIntervalSince(active.tappedAt ?? now()) < Self.questionTimeout {
            armRotation(after: 5)
            return
        }
        tearDown(why: "rotated")
        bringUp()
    }

    private func bringUp() {
        secrets = .fresh()
        quickEnds = 0
        rotations += 1
        do {
            try radio.start(advertisement: [
                ProximityPairAdvertisement.versionKey: ProximityPairAdvertisement.version,
                ProximityPairAdvertisement.modeKey: profile.pair.advertisementMode
            ])
        } catch {
            ProximityAudit.log("\(profile.pair.auditArea).radioDidNotStart", context: ["error": "\(error)"])
            isRunning = false
            return
        }
        armRotation(after: TapRendezvousFormat.rotationInterval)
        armWatchdog()
    }

    private func tearDown(why: String) {
        if let active { end(active, reason: nil, why: why) }
        radio.stop()
        dialing = nil
        discovered.removeAll()
        closeness = nil
        question = nil
        isWaitingForPeer = false
    }

    private func armRotation(after seconds: TimeInterval) {
        rotationTask?.cancel()
        rotationTask = Task { @MainActor [weak self] in
            do {
                try await Task.sleep(for: .seconds(seconds))
            } catch {
                return   // cancelled: a stop or a newer rotation owns the clock
            }
            self?.rotate()
        }
    }

    /// Every five seconds: give up an idle link, time out a question, and dial the next peer.
    private func armWatchdog() {
        watchdogTask?.cancel()
        watchdogTask = Task { @MainActor [weak self] in
            // R2: bounded by cancellation; stop() and every rotation cancel it.
            while !Task.isCancelled {
                do {
                    try await Task.sleep(for: .seconds(5))
                } catch {
                    return   // cancelled by stop() or a rotation
                }
                self?.sweep()
            }
        }
    }

    /// The watchdog's one pass (also a test seam).
    func sweep() {
        let date = now()
        cooling = cooling.filter { $0.value > date }
        dropped = dropped.filter { $0.value.addingTimeInterval(Self.coolingSeconds) > date }
        if let dialing, date.timeIntervalSince(dialing.since) >= Self.dialTimeout {
            self.dialing = nil
            radio.endTunnel(dialing.peer)
            noteDropped(dialing.sessionID)
            audit("dial.timedOut")
        }
        if let active {
            if let tappedAt = active.tappedAt, date.timeIntervalSince(tappedAt) >= Self.questionTimeout {
                // An unanswered question is Not now; a yes the other never answered ends the link.
                if question != nil {
                    active.questionTimedOut = true
                    answer(false)
                } else {
                    end(active, reason: .lost, why: "peerAnswerTimedOut", cools: true)
                }
            } else if !active.link.hasTapped, date.timeIntervalSince(active.lastCloseAt) >= Self.idleLinkTimeout {
                end(active, reason: nil, why: "idle")
            } else if !active.link.hasTapped {
                checkSilence(of: active, at: date)
            }
        }
        dialNextIfIdle()
    }

    /// Clears rings no distance backs any more, and ends a link that went silent with the peer within 3 m. A
    /// suspended session is left to resume.
    private func checkSilence(of entry: ActiveLink, at date: Date) {
        guard let distanceAt = entry.lastDistanceAt, date.timeIntervalSince(distanceAt) >= Self.silenceTimeout else { return }
        closeness = nil
        guard entry.lastDistanceWasClose, !entry.isSuspended, let readingAt = entry.lastReadingAt,
              date.timeIntervalSince(readingAt) >= Self.silenceTimeout else { return }
        measuringWasLost(on: entry, why: "silent")
    }

    /// Measuring stopped on `entry` and will not come back on it: clears the rings and, before a tap, ends the link
    /// so a fresh one can measure, at most ``maxQuickEnds`` times in a row. After the tap the conversation needs no
    /// distance, and the peer's own ranging stops as it finishes.
    private func measuringWasLost(on entry: ActiveLink, why: String) {
        guard active === entry, !entry.link.hasTapped else { return }
        closeness = nil
        guard quickEnds < Self.maxQuickEnds else { return }
        quickEnds += 1
        end(entry, reason: nil, why: why)
    }

    // MARK: Radio

    private func wireRadio() {
        radio.onPeerDiscovered = { [weak self] peer in self?.handleDiscovered(peer) }
        radio.onPeerLost = { [weak self] peer in self?.handleLost(peer) }
        radio.onPeerChannelReady = { [weak self] channel in self?.handleChannelReady(channel) }
        radio.onPeerDisconnected = { [weak self] peer, _ in self?.handleDisconnected(peer) }
        radio.resolveDialer = { [weak self] sessionID in self?.peer(advertising: sessionID) }
        radio.shouldAcceptDialer = { [weak self] peer in self?.mayAccept(peer) ?? false }
        radio.onTransportError = { [weak self] message in
            guard let self else { return }
            ProximityAudit.log("\(self.profile.pair.auditArea).radioFailed", context: ["error": message])
            self.stop()
        }
    }

    private func sessionID(of peer: PeerHandle) -> String? {
        ProximityPairAdvertisement.sessionID(from: peer.discoveryInfo, mode: profile.pair.advertisementMode)
    }

    private func handleDiscovered(_ peer: PeerHandle) {
        guard isRunning, let sid = sessionID(of: peer), sid != radio.advertisedSessionID,
              discovered[peer.id] != nil || discovered.count < Self.maxTracked else { return }
        discovered[peer.id] = peer
        dialNextIfIdle()
    }

    /// A tunnel, or a dial, went down. The peer is still on the air, so it stays in ``discovered``: the
    /// radio will not report an unchanged advertisement again.
    private func handleDisconnected(_ peer: PeerHandle) {
        if let dialing, dialing.peer.isSameEndpoint(as: peer) {
            self.dialing = nil
            noteDropped(dialing.sessionID)
            audit("dial.failed")
        }
        guard let active, active.peer.isSameEndpoint(as: peer) else { return }
        end(active, reason: active.link.hasTapped ? .lost : nil, why: "disconnected")
    }

    /// The browser lost the peer: it left the air.
    private func handleLost(_ peer: PeerHandle) {
        discovered.removeValue(forKey: peer.id)
        guard let active, active.peer.isSameEndpoint(as: peer) else { return }
        end(active, reason: active.link.hasTapped ? .lost : nil, why: "leftTheAir")
    }

    private func peer(advertising sessionID: String) -> PeerHandle? {
        guard !sessionID.isEmpty else { return nil }
        return discovered.values.first { self.sessionID(of: $0) == sessionID }
    }

    private func isCooling(_ sid: String) -> Bool {
        (cooling[sid] ?? .distantPast) > now()
    }

    /// Remembers that `sid`'s link or dial came to nothing, for ``dialNextIfIdle()``'s order and wait.
    private func noteDropped(_ sid: String) {
        guard dropped[sid] != nil || dropped.count < Self.maxTracked else { return }
        dropped[sid] = now()
    }

    private func mayAccept(_ peer: PeerHandle) -> Bool {
        let refusal: String?
        if !isRunning {
            refusal = "notRunning"
        } else if active != nil {
            refusal = "linkUp"
        } else if let sid = sessionID(of: peer) {
            refusal = isCooling(sid) ? "cooling" : radio.hasConnectingPeers(besides: peer) ? "connecting" : nil
        } else {
            refusal = "unknownPeer"
        }
        guard let refusal else { return true }
        // The radio writes `pair.quic.helloRefused` with `ownerRefused`; this line says which rule it was.
        audit("dialer.refused", ["reason": refusal])
        return false
    }

    /// One `<auditArea>.<event>` line. No line this engine writes through here carries a peer's name,
    /// key, session id or ranging token: a context holds this engine's own reasons, counts of seconds,
    /// yes-or-no answers and the system's error text.
    private func audit(_ event: String, _ context: [String: String] = [:]) {
        ProximityAudit.log("\(profile.pair.auditArea).\(event)", context: context)
    }

    /// The lower `sid` dials, so two phones that see each other open one tunnel, not two. Peers not tried
    /// lately go first; then the one whose link dropped longest ago, once ``retrySeconds`` have passed.
    private func dialNextIfIdle() {
        guard isRunning, active == nil, !radio.hasConnectingPeers(besides: nil) else { return }
        let own = radio.advertisedSessionID
        guard !own.isEmpty else { return }
        let date = now()
        let next = discovered.values
            .compactMap { peer in sessionID(of: peer).map { (peer, $0, dropped[$0] ?? .distantPast) } }
            .filter { own < $0.1 && !isCooling($0.1) && date.timeIntervalSince($0.2) >= Self.retrySeconds }
            .min { ($0.2, $0.1) < ($1.2, $1.1) }
        guard let next else { return }
        dialing = (peer: next.0, sessionID: next.1, since: date)
        audit("dial.started")
        radio.dial(next.0, helloSID: own)
    }

    private func handleChannelReady(_ channel: NetworkPeerChannel) {
        let dialed = dialing != nil
        dialing = nil
        guard isRunning, let hold = profile.pair.policy.hold, active == nil, let sid = sessionID(of: channel.peer) ?? discoveredSID(for: channel.peer) else {
            audit("link.notTaken", ["reason": !isRunning ? "notRunning" : active != nil ? "linkUp" : "unknownPeer"])
            radio.endTunnel(channel.peer)
            return
        }
        let entry = ActiveLink(
            peer: channel.peer, channel: channel, ranging: makeRanging(), sessionID: sid,
            link: TapRendezvousLink(secrets: secrets, profile: profile, connect: hold), openedAt: now()
        )
        active = entry
        // The dialing side's link opens when its hello is written, before the other phone has ruled on
        // it: a `dialed` link that ends `disconnected` within a second or two was refused there.
        audit("link.opened", ["role": dialed ? "dialed" : "accepted"])
        subscribe(entry)
        channel.notifyConnected()
        apply(entry.link.begin(), to: entry)
        let ranging = entry.ranging
        let area = profile.pair.auditArea
        Task { @MainActor [weak self, weak entry] in
            let token: Data
            do {
                token = try await ranging.myDiscoveryToken()
            } catch {
                // No token to offer: the other phone never starts ranging against this one, so neither
                // measures. Silent before 0.3.1.
                ProximityAudit.log("\(area).ranging.tokenFailed", context: ["error": "\(error)"])
                return
            }
            ProximityAudit.log("\(area).ranging.tokenReady", context: [:])
            guard let self, let entry, self.active === entry else { return }
            self.apply(entry.link.setLocalRangingToken(token), to: entry)
        }
    }

    private func discoveredSID(for peer: PeerHandle) -> String? {
        discovered.values.first { $0.isSameEndpoint(as: peer) }.flatMap(sessionID(of:))
    }

    private func subscribe(_ entry: ActiveLink) {
        entry.channel.inbound
            .sink { [weak self, weak entry] frame in
                Task { @MainActor [weak self, weak entry] in
                    guard let self, let entry, self.active === entry else { return }
                    self.apply(entry.link.receive(frame.data), to: entry)
                }
            }
            .store(in: &entry.cancellables)
        entry.ranging.distance
            .sink { [weak self, weak entry] distance in
                Task { @MainActor [weak self, weak entry] in
                    guard let self, let entry, self.active === entry else { return }
                    guard case .meters(let meters, _) = distance else {
                        self.noteReadingWithoutDistance(on: entry)
                        return
                    }
                    self.handleDistance(meters, on: entry)
                }
            }
            .store(in: &entry.cancellables)
        entry.ranging.state
            .sink { [weak self, weak entry] state in
                Task { @MainActor [weak self, weak entry] in
                    guard let self, let entry, self.active === entry else { return }
                    self.handleRangingState(state, on: entry)
                }
            }
            .store(in: &entry.cancellables)
        entry.ranging.peerRemovals
            .sink { [weak self, weak entry] removal in
                Task { @MainActor [weak self, weak entry] in
                    guard let self, let entry, self.active === entry else { return }
                    self.handlePeerRemoval(removal, on: entry)
                }
            }
            .store(in: &entry.cancellables)
    }

    /// The provider dropped the peer. A timeout is the provider's to retry; a peer that ended its own session never
    /// measures on this link again.
    private func handlePeerRemoval(_ removal: RangingPeerRemoval, on entry: ActiveLink) {
        audit("ranging.peerRemoved", [
            "reason": removal.rawValue, "measured": String(entry.hasDistance),
            "seconds": Self.seconds(from: entry.openedAt, to: now())
        ])
        guard removal == .peerEnded else { return }
        measuringWasLost(on: entry, why: "peerStoppedMeasuring")
    }

    /// The provider's lifecycle: an audit line each, the rings cleared by a suspension, and the link ended by an
    /// invalidation.
    private func handleRangingState(_ state: RangingState, on entry: ActiveLink) {
        switch state {
        case .invalidated(let reason):
            // The framework's own code and text. Nothing restarts an invalidated session on this link.
            audit("ranging.invalidated", ["error": reason])
            measuringWasLost(on: entry, why: "measuringEnded")
        case .fallback(rssiOnly: false):
            guard !entry.isSuspended else { return }
            entry.isSuspended = true
            closeness = nil
            audit("ranging.suspended")
        case .fallback(rssiOnly: true):
            guard !entry.auditedUnsupported else { return }
            entry.auditedUnsupported = true
            audit("ranging.unsupported")
        case .running:
            guard entry.isSuspended else { return }
            entry.isSuspended = false
            // The silence is counted from here: nothing could be read while it was suspended.
            if entry.lastReadingAt != nil { entry.lastReadingAt = now() }
            audit("ranging.resumed")
        case .idle:
            break
        }
    }

    /// Ranging reported the other phone with no distance: the first time on a link, before any distance.
    private func noteReadingWithoutDistance(on entry: ActiveLink) {
        entry.lastReadingAt = now()
        guard !entry.hasDistance, !entry.auditedNoDistance else { return }
        entry.auditedNoDistance = true
        audit("ranging.noDistanceYet", ["seconds": Self.seconds(from: entry.openedAt, to: now())])
    }

    /// Whole seconds between two instants, for an audit line.
    private static func seconds(from start: Date, to end: Date) -> String {
        String(Int(max(0, end.timeIntervalSince(start)).rounded()))
    }

    private func handleDistance(_ meters: Double, on entry: ActiveLink) {
        let date = now()
        let isClose = meters <= TapRendezvousFormat.closeDistanceMeters
        if !entry.hasDistance {
            entry.hasDistance = true
            quickEnds = 0
            audit("ranging.firstDistance", ["close": String(isClose), "seconds": Self.seconds(from: entry.openedAt, to: date)])
        }
        entry.lastReadingAt = date
        entry.lastDistanceAt = date
        entry.lastDistanceWasClose = isClose
        if isClose {
            entry.lastCloseAt = date
            entry.wasClose = true
        }
        let look = companionLook()
        let name = revealedName?() ?? host?.proximityDisplayName ?? ""
        apply(entry.link.distance(meters, at: date) { (name, look) }, to: entry)
    }

    // MARK: Outputs

    private func apply(_ outputs: [TapRendezvousLinkOutput], to entry: ActiveLink) {
        if entry.link.tokenSent, !entry.auditedTokenSent {
            entry.auditedTokenSent = true
            audit("ranging.tokenSent")
        }
        // R2: bounded by one link step's outputs (at most five).
        for output in outputs {
            guard active === entry else { return }
            perform(output, on: entry)
        }
    }

    private func perform(_ output: TapRendezvousLinkOutput, on entry: ActiveLink) {
        switch output {
        case .send(let bytes):
            let channel = entry.channel
            let peer = entry.peer
            Task { @MainActor [weak self, weak entry] in
                do {
                    try await channel.send(bytes, to: peer, mode: .reliable)
                } catch {
                    guard let self, let entry, self.active === entry else { return }
                    self.end(entry, reason: entry.link.hasTapped ? .lost : nil, why: "sendFailed")
                }
            }
        case .startRanging(let token):
            let ranging = entry.ranging
            let area = profile.pair.auditArea
            audit("ranging.peerTokenReceived")
            ranging.retryAfterTimeouts()
            Task { @MainActor in
                do {
                    try await ranging.start(with: token)
                    // `hardware` false is a provider that measures nothing and started nothing.
                    ProximityAudit.log(
                        "\(area).ranging.started", context: ["hardware": String(ranging.isHardwareSupported)])
                } catch {
                    // A phone without UWB, or a token NI refused: no rings, and no tap, on this link.
                    ProximityAudit.log("\(area).ranging.didNotStart", context: ["error": "\(error)"])
                }
            }
        case .close(let strength):
            closeness = strength
        case .notClose:
            closeness = nil
        case .tapped:
            entry.tappedAt = now()
            onTap?()
        case .ask(let name, let look):
            question = ProximityTapRendezvousQuestion(displayName: name, look: look)
        case .matched(let match):
            end(entry, reason: nil, why: "matched", cools: true)
            guard let host, !host.isBlockedFingerprint(match.fingerprint) else { return }
            onMatched?(match)
        case .end(let reason):
            var detail: String?
            if case .refused(let rule) = reason { detail = rule }
            end(entry, reason: Self.publicEnd(reason), why: Self.auditWhy(reason, on: entry), detail: detail, cools: true)
        }
    }

    /// Why a link the state machine ended did, as ``end(_:reason:why:detail:cools:)``'s `why`. A broken
    /// protocol is `refused`, and the line's `detail` is the rule that broke, in the link's own words.
    private static func auditWhy(_ reason: TapRendezvousLinkEnd, on entry: ActiveLink) -> String {
        switch reason {
        case .declinedHere: return entry.questionTimedOut ? "questionTimedOut" : "declinedHere"
        case .declinedThere: return "declinedThere"
        case .refused: return "refused"
        }
    }

    private static func publicEnd(_ reason: TapRendezvousLinkEnd) -> ProximityTapRendezvousEnd {
        switch reason {
        case .declinedHere: return .declinedHere
        case .declinedThere: return .declinedThere
        case .refused: return .lost
        }
    }

    /// Ends `entry`: stops its ranging, ends its tunnel and clears what it drew. `cools` leaves the peer
    /// alone for ``coolingSeconds`` (a Not now, a match, a broken protocol); otherwise the link only
    /// dropped or idled out, and the peer may be tried again soon. `why` is the `reason` of the
    /// `<auditArea>.link.ended` line: `idle` (no reading within 3 m for ``idleLinkTimeout``),
    /// `measuringEnded`, `peerStoppedMeasuring`, `silent` (``silenceTimeout``),
    /// `disconnected`, `leftTheAir`, `sendFailed`, `declinedHere`, `declinedThere`, `questionTimedOut`,
    /// `peerAnswerTimedOut`, `withdrawn`, `refused` (with `detail`, the rule that broke), `matched`, `rotated` or
    /// `stopped`.
    private func end(
        _ entry: ActiveLink, reason: ProximityTapRendezvousEnd?, why: String, detail: String? = nil, cools: Bool = false
    ) {
        guard active === entry else { return }
        active = nil
        var context = [
            "reason": why,
            "measured": String(entry.hasDistance),
            "close": String(entry.wasClose),
            "tapped": String(entry.link.hasTapped),
            "seconds": Self.seconds(from: entry.openedAt, to: now())
        ]
        if let detail { context["detail"] = detail }
        audit("link.ended", context)
        entry.cancellables.removeAll()
        let ranging = entry.ranging
        Task { @MainActor in await ranging.stop() }
        radio.endTunnel(entry.peer)
        if !cools {
            noteDropped(entry.sessionID)
        } else if cooling.count < Self.maxTracked {
            cooling[entry.sessionID] = now().addingTimeInterval(Self.coolingSeconds)
        }
        closeness = nil
        question = nil
        isWaitingForPeer = false
        if let reason, entry.link.hasTapped { onEnded?(reason) }
    }

    private func longTermIdentity() -> TapRendezvousLongTermIdentity? {
        guard let host else { return nil }
        let identity = host.makeProximityIdentity()
        do {
            try identity.ensureProvisioned()
        } catch {
            ProximityAudit.log("\(profile.pair.auditArea).identity.provisionFailed", context: ["error": "\(error)"])
            return nil
        }
        let purpose = profile.cardSignature
        return TapRendezvousLongTermIdentity(
            signingKey: identity.localSigningPublicKey,
            keyAgreementKey: identity.localKeyAgreementPublicKey,
            sign: { try identity.sign($0, purpose: purpose) }
        )
    }

    // MARK: Test seams

    /// What the radio was last started advertising, for the rotation and hygiene cells.
    var advertisedSessionIDForTesting: String { radio.advertisedSessionID }
}

// MARK: - ActiveLink

/// The one live link: its tunnel, its ranging and its state machine.
private final class ActiveLink {
    let peer: PeerHandle
    let channel: NetworkPeerChannel
    let ranging: any RangingProvider
    let sessionID: String
    var link: TapRendezvousLink
    var cancellables: Set<AnyCancellable> = []
    var lastCloseAt: Date
    var tappedAt: Date?
    /// When the link opened, for the seconds its audit lines carry.
    let openedAt: Date
    /// Whether ranging has read any distance on this link, and one within 3 m.
    var hasDistance = false
    var wasClose = false
    /// When ranging last read the peer at all, and last read a distance, and whether that one was within 3 m.
    var lastReadingAt: Date?
    var lastDistanceAt: Date?
    var lastDistanceWasClose = false
    /// Whether the provider last reported itself suspended.
    var isSuspended = false
    /// The question went unanswered for the whole timeout, so its Not now was the engine's.
    var questionTimedOut = false
    /// Lines written at most once on a link.
    var auditedTokenSent = false
    var auditedNoDistance = false
    var auditedUnsupported = false

    init(
        peer: PeerHandle, channel: NetworkPeerChannel, ranging: any RangingProvider, sessionID: String,
        link: TapRendezvousLink, openedAt: Date
    ) {
        self.peer = peer
        self.channel = channel
        self.ranging = ranging
        self.sessionID = sessionID
        self.link = link
        self.lastCloseAt = openedAt
        self.openedAt = openedAt
    }
}
