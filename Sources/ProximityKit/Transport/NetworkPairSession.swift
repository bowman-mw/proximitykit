import CryptoKit
import Foundation
import Network
import os

// MARK: - ProximityPairRadioSession

/// The pair session's radio, as the surface ``ProximityPairSession`` actually drives.
///
/// The seam the recipe radio's owner once did not have. `MeshNetworkManager` has held its radio
/// behind `MeshTransportSession` since P2 item 8 and presence behind ``PresenceRadioSession`` since
/// P9 item 2 (held, since plan step A1.1, by ``ProximityPresenceSession``); the recipe manager
/// constructed its session inline, which is why not one of its advertise, dial, admission or
/// stand-down decisions was reachable without starting a real radio.
/// Everything the session asks of a radio is here and nothing else is: no browse internals, no
/// tunnels, no framework type.
///
/// The hooks are settable rather than delegate methods because that is the shape all three radios
/// already publish, and because the session wires them once at construction and never again.
@MainActor
protocol ProximityPairRadioSession: AnyObject {

    /// A peer appeared in the browse results, with its advertisement.
    var onPeerDiscovered: ((PeerHandle) -> Void)? { get set }
    /// A peer left the browse results.
    var onPeerLost: ((PeerHandle) -> Void)? { get set }
    /// A tunnel came up and its channel is live.
    var onPeerChannelReady: ((NetworkPeerChannel) -> Void)? { get set }
    /// A tunnel went down, with a diagnostic reason.
    var onPeerDisconnected: ((PeerHandle, String) -> Void)? { get set }
    /// The listener or browser failed to start.
    var onTransportError: ((String) -> Void)? { get set }
    /// Resolves an inbound dialer's claimed session id to the browsed peer it names, or nil to
    /// refuse. Fails closed when unwired.
    var resolveDialer: ((String) -> PeerHandle?)? { get set }
    /// The owner's inbound admission gate — the hard 2-device cap's first layer, asked once the
    /// dialer has resolved to a browsed peer. **Fails closed** when unwired, exactly as the
    /// retired advertiser's `?? false` did.
    var shouldAcceptDialer: ((PeerHandle) -> Bool)? { get set }

    /// Whether discovery is standing down right now.
    var isDiscoveryPaused: Bool { get }
    /// The session id this radio is advertising — minted per ``start()`` and per
    /// ``resumeDiscovery()``, empty while the radio is down.
    var advertisedSessionID: String { get }
    /// Peers this radio currently holds a tunnel to.
    var connectedPeers: [PeerHandle] { get }

    /// Brings the radio up, advertising the owner's `advertisement` fields beside this radio's own
    /// session id.
    func start(advertisement: [String: String]) throws
    /// Replaces the owner's fields on a running radio. An unpaused radio re-registers under a wholly
    /// new posture (instance name, TLS identity and `sid`), so the old record and the new one cannot be
    /// linked by name; a paused one keeps the fields for its resume. A stood-down radio ignores it.
    func republish(advertisement: [String: String])
    /// Re-registers a running, unpaused radio under a wholly new posture with its owner's fields as they
    /// are. A paused or stood-down radio ignores it: its resume, or its next start, mints one anyway.
    func rotatePosture()
    /// Tears the radio down and drops everything it held.
    func stop()
    /// Opens a tunnel to a browsed peer, claiming `helloSID`.
    func dial(_ peer: PeerHandle, helloSID: String)
    /// Ends a peer's tunnel at the owner's request.
    func endTunnel(_ peer: PeerHandle)
    /// Whether any peer other than `peer` is mid-connect — the connecting-window half of the hard
    /// 2-device cap: a dial in flight, or an inbound connection whose dial hello has been read and is
    /// being ruled on.
    func hasConnectingPeers(besides peer: PeerHandle?) -> Bool
    /// Stands the listener and the browser down, keeping every live tunnel.
    func pauseDiscovery()
    /// Reopens a paused radio under a freshly minted posture, announcing again each peer it browses
    /// after the resume, changed or not: the owner forgets a peer whose disconnect it heard while the
    /// radio was paused.
    func resumeDiscovery()
    /// The channel this radio would hand the owner for `peer`, built exactly as the live path
    /// builds one — the seam a unit test uses to stand a connection up with no radio.
    func channel(for peer: PeerHandle) -> NetworkPeerChannel
    /// Whether this device opened the tunnel it holds to `peer`, rather than answering one. An inbound
    /// connection is `peer` only by the session id its unsigned hello names, which is public, so it is no
    /// evidence that it is the device a person picked.
    func dialed(_ peer: PeerHandle) -> Bool
}

extension ProximityPairRadioSession {
    /// Fails closed: a radio that does not say is taken to have answered.
    func dialed(_ peer: PeerHandle) -> Bool { false }
}

// MARK: - ProximityPairPosture

/// The ephemeral identity one pair-session radio wears: the Bonjour instance name it is found by,
/// the TLS identity it presents, and the session id it advertises.
///
/// **Deliberately not a ``PresenceEpochPosture``.** That type carries an `epoch` and anchors its
/// certificate to `IdentityService.presenceEpochStart`; its whole contract is "this rotates every
/// 900 s, on a boundary every device agrees on". The recipe radio's lifetime is a Food-tab visit,
/// and it mints one of these per `start()` and per resume, and when its owner's record changes or its
/// owner asks — wearing a type whose contract said otherwise would be a silent mismatch, and a rotation
/// timer here would be a second timer on a subsystem that is allowed one.
///
/// **What it improves on, and what it does not.** The retired radio advertised the *persistent,
/// device-name-derived* peer identity, so a passive Bonjour scanner could link a person's
/// sightings across days and places and read their device's name off the air. This name is 12 hex
/// characters of fresh entropy and means nothing. It does **not** make an advertiser unlinkable:
/// the TXT record still carries the user's chosen display name, on purpose, because the picker on
/// the other phone shows it. What the ephemeral posture removes is the identifier the user never
/// chose.
///
/// Nothing here is persisted: no keychain row, no file, no `UserDefaults` key. A dropped posture
/// is gone.
nonisolated struct ProximityPairPosture {

    /// The service instance name this radio is found by.
    let instanceName: String

    /// The session id advertised in the TXT record and claimed in a ``ProximityPairDialHello``.
    let sessionID: String

    /// The TLS identity the listener presents. Accept-any validated by both ends — certificate
    /// validation is not the authentication decision here; the coordinator's signed identity
    /// introduction is.
    let tlsIdentity: EphemeralMeshTLSIdentity.Minted

    /// A freshly minted posture: a random instance name, a random session id, and a new key pair.
    ///
    /// - Parameters:
    ///   - instanceNamePrefix: The host namespace's `family.radios.meshInstanceNamePrefix`, which the
    ///     random instance name begins with, as the mesh radio's does.
    ///   - commonName: The host namespace's `family.radios.tlsCommonName`, the certificate's subject
    ///     and issuer.
    ///   - now: The instant the certificate's validity is anchored to.
    /// - Throws: ``MeshTransportError/tlsIdentityUnavailable`` when the platform refuses the mint,
    ///   which the caller reports as a start failure rather than advertising without an identity.
    static func minted(
        instanceNamePrefix: String, commonName: String, now: Date = Date()
    ) throws -> ProximityPairPosture {
        ProximityPairPosture(
            instanceName: MeshLinkAdvertisement.randomInstanceName(prefix: instanceNamePrefix),
            sessionID: UUID().uuidString,
            tlsIdentity: try EphemeralMeshTLSIdentity.mint(commonName: commonName, now: now)
        )
    }
}

// MARK: - PairTunnelInterface

/// The kind of network interface a pair tunnel's connection runs over, as the `interface` key of
/// `pair.quic.connected` names it: a frozen diagnostic token, never localized and never on the wire.
///
/// Read once, at activation, off the connection's current path: its first available interface, the
/// one the path prefers, in Network.framework's own classification. It names the interface's kind
/// only, never its name or an address, so the line says whether a pairing ran over Wi-Fi or the
/// loopback without saying where. `cellular` is here so the mapping is total, though every pair
/// connection prohibits it; `unknown` is a connection that reported no path.
nonisolated enum PairTunnelInterface: String, CaseIterable, Sendable {

    /// A Wi-Fi interface.
    case wifi
    /// A wired Ethernet interface.
    case wiredEthernet
    /// The loopback interface: both ends on one machine, as two simulators on one Mac are.
    case loopback
    /// A cellular interface, which the pair radio's connections prohibit.
    case cellular
    /// Any other kind, or a kind this module does not know yet.
    case other
    /// The connection reported no path, or its path no interface.
    case unknown

    /// The token for an interface kind, `unknown` for none.
    ///
    /// - Parameter type: The kind of the path's first available interface, or nil.
    init(_ type: NWInterface.InterfaceType?) {
        guard let type else {
            self = .unknown
            return
        }
        switch type {
        case .wifi: self = .wifi
        case .wiredEthernet: self = .wiredEthernet
        case .loopback: self = .loopback
        case .cellular: self = .cellular
        case .other: self = .other
        @unknown default: self = .other
        }
    }
}

// MARK: - NetworkPairSession

/// The pair session's radio (Fernlet's recipe-share radio), its Network.framework/QUIC surface: one
/// listener, one browser, and the single short-lived pairwise tunnel the hard 2-device cap allows,
/// multiplexed into a ``NetworkPeerChannel``.
///
/// The third radio of plan §17.1, and — like ``NetworkPresenceSession`` — a separate, much smaller
/// session than ``NetworkMeshSession`` rather than a parameterization of it. What the three share
/// is reused by symbol: ``ProximityQUICParameters``, ``NetworkMeshWire``,
/// ``MeshSessionIdentityMap``, ``MeshLinkKey``, ``MeshTunnelConvergence``,
/// ``MeshTransferStreamTable`` and ``NetworkPeerChannel`` itself. What makes it its own type:
///
/// * **One tunnel, and the pause that goes with it.** Recipe sharing links two Fernlets at a time,
///   and while a pairing is held this radio goes *quiet* — ``pauseDiscovery()`` stands the
///   listener and the browser down so a third Fernlet can neither see this one nor invite it.
///   That is shipped, user-visible behaviour (``ProximityPairDiscoveryGate`` is its contract), and
///   it is precisely what a naive transport swap loses silently: the bytes still flow, the share
///   still lands, and the only symptom is a third device that can suddenly see a paired one.
/// * **There is no signed channel introduction.** The mesh authenticates a tunnel with
///   ``MeshChannelIntroduction`` against its roster before a single app frame crosses. This radio
///   does not: `ProximityCoordinator`'s signed identity introduction, inside the channel, is the
///   pair session's handshake (a plain signed envelope: the session passes the coordinator no peer
///   key to seal it to), and the payloads after it are sealed to the verified peer.
/// * **There IS a per-transfer stream, which presence has none of.** A shared recipe crosses as
///   ONE sealed frame — there is no chunking and no resume — but a recipe carrying a picture
///   (FernletSocial's `ProximityRecipeSharePayload.maxImageBytes`, 512 KiB, base64'd into the JSON) clears
///   ``MeshTransferStreamTable/bulkFloorBytes`` and earns a stream of its own, exactly as a friend
///   photo does on the mesh. A text-only recipe stays on the control stream.
/// * **No timer at all.** The posture is minted per `start()` and per resume, when the owner's record
///   changes and when the owner asks (``rotatePosture()``), and never on a clock of this radio's own,
///   which is what keeps the proximity subsystem's one-timer rule true after the migration.
///
/// ## Inbound peer resolution
///
/// The retired radio resolved an inbound peer for free: an invitation arrives bearing the peer the
/// browser already found. QUIC does not — an inbound connection carries a connection id that
/// belongs to no browse result — so the dialer opens with one ``ProximityPairDialHello`` naming the
/// session id it advertises, and the owner resolves that id to a peer it has already browsed
/// through ``resolveDialer``, then rules on it through ``shouldAcceptDialer``. A hello that names
/// no such peer, or names this device itself, is refused before any channel or handle exists. See
/// ``ProximityPairDialHello`` for why that frame discloses nothing the air did not.
///
/// Until its hello is read, an inbound connection is only *pending*: booked at its arrival
/// (`pair.quic.pendingBooked`), it holds one of ``maxPendingInbound`` places and no place in the
/// connecting window, which counts it only once it has delivered a readable hello
/// (``hasConnectingPeers(besides:)``). It stops being pending when its hello is admitted or refused,
/// when its connection ends, when it goes ``helloDeadlineSeconds`` without a readable hello, or when
/// the radio stops, and each of those writes one `pair.quic.pendingEnded` line naming which. A
/// refusal writes `pair.quic.helloRefused` first, with its ``HelloRefusal`` and how many
/// connections were pending.
///
/// ## Glare
///
/// Two Fernlets that sight each other at the same moment can both dial. Refusing the inbound on
/// both sides ends with **zero** tunnels — the refusal closes the peer's connection, so each
/// side's own dial dies at the other end. So a second connection under a held key is **collapsed
/// rather than refused**, by the mesh's own rule (``MeshTunnelConvergence``) applied to the only
/// pair of values both devices hold and agree on before any handshake has run: the two advertised
/// instance names. Both sides compute the same verdict from the same two strings.
///
/// ## Security posture
///
/// TLS presents the posture's identity with an accept-any validator, exactly as the other two
/// radios do and for the same reason. `prohibitedInterfaceTypes` is `[.cellular]` on every
/// listener, browser and connection — the local-link claim, enforced by the OS. The ALPN is this
/// radio's own, so a recipe connection and a mesh or presence connection can never negotiate.
///
/// **Fail closed without an owner.** A session whose owner wired no ``resolveDialer`` resolves
/// nobody, and one whose owner wired no ``shouldAcceptDialer`` admits nobody.
///
/// `@MainActor`; framework callbacks arrive `@Sendable` and hop in.
@MainActor
final class NetworkPairSession: ProximityPairRadioSession, NetworkChannelHost {

    /// The radio's QUIC service type, its pair profile's `radio.serviceType` (Fernlet's recipe
    /// profile: the host namespace's `family.radios.pair.serviceType`). A frozen wire token: it
    /// must also appear in the app's Info.plist `NSBonjourServices` or discovery is silently dead on
    /// device.
    ///
    /// Deliberately **not** a reuse of the retired radio's `_fernlet-recipe._tcp`/`._udp`. Those
    /// entries survive until P9 item 4 deletes them, and reusing a name during the migration
    /// window would put this listener and the old advertiser on one service type, where each would
    /// browse the other's registrations as a peer.
    nonisolated let serviceType: String

    /// ALPN for the radio's protocol, its pair profile's `radio.alpn` (Fernlet's recipe profile: the
    /// host namespace's `family.radios.pair.alpn`). A frozen wire token, distinct from the
    /// mesh's `fernlet-mesh-v1` and presence's `fernlet-near-v1` so no two radios can negotiate.
    nonisolated let alpn: String

    /// The TXT `mode` value the pair profile advertises and believes (Fernlet's recipe profile:
    /// `recipe`): the sighting audit's `recipe` context says whether a browsed record carries it.
    nonisolated let advertisementMode: String

    /// The start of every Bonjour instance name this radio's postures advertise, the host
    /// namespace's `family.radios.meshInstanceNamePrefix`, shared with the mesh radio.
    nonisolated let instanceNamePrefix: String

    /// The subject and issuer of every TLS certificate this radio's postures mint, the host
    /// namespace's `family.radios.tlsCommonName`.
    nonisolated let tlsCommonName: String

    /// The host namespace's ``ProximityNamespace/soundness``, the verdict it recorded when it was
    /// built: ``start(advertisement:)`` refuses to bring the radio up under an unsound namespace.
    nonisolated let namespaceSoundness: ProximityNamespace.Soundness

    /// Hard ceiling on one inbound frame, enforced before the bytes reach any channel or decoder.
    /// The same value the other two transports enforce, so all three refuse identically.
    nonisolated static let maxInboundWireBytes = NetworkMeshSession.maxInboundWireBytes

    /// The QUIC stream id the control stream always has — RFC 9000 §2.1 numbers client-initiated
    /// bidirectional streams 0, 4, 8 … and a recipe dialer opens exactly one before anything else.
    nonisolated static let controlStreamID: UInt64 = 0

    /// Live tunnels this radio may hold: **one**, because recipe sharing links two Fernlets at a
    /// time.
    ///
    /// The owner enforces that cap at four layers of its own; this copy is the floor that still
    /// holds when the owner's does not — a radio whose owner is wired wrong, or not wired at all,
    /// must not seat a second device.
    nonisolated static let maxTunnels = 1

    /// Inbound connections that may be pending at once: booked at their arrival, before any hello can
    /// be read, and held until their hello is ruled on, they end, or ``helloDeadlineSeconds`` reaps
    /// them.
    ///
    /// A pending connection holds one of these and, until it has delivered a readable dial hello, no
    /// place in the connecting window (``hasConnectingPeers(besides:)``): a connection that has said
    /// nothing cannot refuse anyone. One past it is refused before its owning task starts, so the
    /// framework closes it: with the listener's limit lifted
    /// (``ProximityQUICParameters/listenerNewConnectionLimit``) this is the cap on what an inbound flood
    /// can make this radio hold.
    nonisolated static let maxPendingInbound = 2

    /// Seconds a pending inbound connection may go without delivering a readable dial hello, whether it
    /// never opened its control stream or opened it and never finished the hello, before the radio drops
    /// it.
    ///
    /// **Why five.** A dialer writes its hello in the first flight on its control stream, straight after
    /// the QUIC handshake (`runInitiator`: open the stream, send one frame of at most
    /// ``ProximityPairDialHello/maxEncodedBytes``), so over a link-local radio a live dialer's hello
    /// lands milliseconds after its connection does. Five seconds is half the mesh's
    /// ``NetworkMeshSession/introductionDeadlineSeconds``, which allows a two-round-trip signed
    /// introduction where this is one frame and no round trip, so a phone that just woke is not cut off
    /// mid-hello; and it is well inside the dialing owner's 12 s pre-connect timeout, so a place a silent
    /// connection held is free again with seven seconds of a real dial's window left. Before it, QUIC's
    /// idle timeout (``MeshHeartbeatSchedule/idleTimeoutMilliseconds``) was meant to be the reaper, and
    /// is none: it fails a connection that never opened a stream, but that connection's
    /// `inboundStreams` neither returns nor throws (measured; see
    /// ``ProximityQUICParameters/listenerNewConnectionLimit``), so it held its place until ``stop()``.
    ///
    /// **Still no timer.** The deadline is applied where a pending place is next needed and where a
    /// hello is ruled on: each arrival, and each ruling whether or not its read yielded a hello, first
    /// drops every pending connection past it but the one being ruled on, which its own ruling ends, on
    /// the instant that event read. A stalled connection nothing needs a place from waits for the next
    /// arrival or ruling, and refuses nobody meanwhile.
    nonisolated static let helloDeadlineSeconds: TimeInterval = 5

    /// Frames one tunnel may deliver before its receive loop retires (Power of 10 rule 2). Three
    /// orders of magnitude above a recipe exchange, which is a signed introduction and one share.
    nonisolated static let maxInboundFramesPerConnection = 2_000

    /// Browse results considered in one callback. Bounded for the same reason the other radios
    /// bound theirs: a crowded room is untrusted input.
    nonisolated static let maxBrowsedEndpoints = MeshSessionIdentityMap.maxTrackedEndpoints

    /// Bytes of per-session salt behind ``peerLabel(for:)`` — 256 bits, drawn once per session.
    nonisolated static let peerLabelSaltByteCount = 32

    /// Characters of the salted digest one peer label carries.
    nonisolated static let peerLabelLength = 12

    /// The label a peer gets when this session has no salt to hide it behind — the fail-closed
    /// direction, and the only branch of ``peerLabel(for:)`` that is not a digest.
    nonisolated static let unlabelledPeer = "unlabelled"

    /// Frozen diagnostic English for the benign close that collapses a double dial.
    ///
    /// Deliberately not a ``MeshTransportError``: nothing failed and nothing was refused. It leads
    /// with its own token so a log reader — and the tier-2 runner's grep — can tell a collapsed
    /// duplicate from a rejected peer at a glance. Never localized, never user copy.
    nonisolated static let redundantTunnelCloseReason =
        "redundantTunnelClosed: a duplicate recipe-share connection to one peer was collapsed."

    /// This radio's log, under the host namespace's `installation.logSubsystem`.
    private let logger: Logger

    // MARK: Hooks

    /// A peer appeared in the browse results, with its advertisement.
    var onPeerDiscovered: ((PeerHandle) -> Void)?
    /// A peer left the browse results.
    var onPeerLost: ((PeerHandle) -> Void)?
    /// A tunnel came up and its channel is live.
    var onPeerChannelReady: ((NetworkPeerChannel) -> Void)?
    /// A tunnel went down, with a diagnostic reason.
    var onPeerDisconnected: ((PeerHandle, String) -> Void)?
    /// Invoked with frozen diagnostic English when the listener or browser fails to start. Without
    /// it a missing `NSBonjourServices` entry or a declined Local Network prompt is silent.
    var onTransportError: ((String) -> Void)?
    /// Resolves an inbound dialer's claimed session id to the browsed peer it names, or nil to
    /// refuse the connection. **Fails closed**: a radio nobody has wired resolves nobody.
    var resolveDialer: ((String) -> PeerHandle?)?
    /// The owner's inbound admission gate. **Fails closed** for the same reason.
    var shouldAcceptDialer: ((PeerHandle) -> Bool)?

    // MARK: State

    /// One live or in-flight tunnel. `controlStream != nil` is the readiness test: a connection
    /// that never got one is still connecting, and one that had a stream and lost it disconnected.
    private struct Tunnel {

        /// The peer this tunnel carries.
        let peer: PeerHandle

        /// The channel the owner was handed, or will be handed at activation.
        let channel: NetworkPeerChannel

        /// Which end opened this connection, named from **this** device: `.initiator` is a tunnel
        /// ``dial(_:helloSID:)`` opened, `.responder` one ``serveInbound(stream:pendingKey:)``
        /// accepted. The discriminator the glare tie-break ranks against an arriving connection.
        let role: MeshChannelRole

        /// The peer's control stream, recorded at activation.
        var controlStream: Network.QUIC.Stream<QUICStream>?

        /// The connection every per-transfer stream is opened on. Recorded at activation beside
        /// the control stream, which is what makes "a transfer stream can never carry a frame from
        /// a connection this radio has not admitted" structural rather than checked.
        var connection: NetworkConnection<QUIC>?

        /// Which frames earn a stream of their own, and how many may be open at once. Held **in**
        /// the tunnel so a budget can never outlive the link it bounded.
        var transfers = MeshTransferStreamTable()

        /// Owns the connection: cancelling it is how the connection is torn down.
        var task: Task<Void, Never>?

        /// Owns the inbound transfer-stream acceptor on the dialing side. The listening side has
        /// no such task — its `inboundStreams` acceptor is already running and routes every stream
        /// past the control one itself.
        var transferAcceptorTask: Task<Void, Never>?

        /// Cancels every task this tunnel owns.
        func cancelTasks() {
            task?.cancel()
            transferAcceptorTask?.cancel()
        }
    }

    /// How far a pending inbound connection has got toward the dial hello that resolves it: the
    /// `stage` of `pair.quic.pendingEnded`, a frozen diagnostic token, never on the wire.
    nonisolated enum InboundStage: String, Sendable {
        /// Booked at its arrival; the dialer has opened no stream yet.
        case awaitingStream
        /// Its control stream has arrived and the hello is being read off it.
        case readingHello
        /// A readable hello has been read off it and the connection is being ruled on: the only stage
        /// the connecting window counts.
        case helloDelivered
    }

    /// Why an inbound hello was refused: the `reason` of `pair.quic.helloRefused`, a frozen
    /// diagnostic token, never on the wire and never localized.
    nonisolated enum HelloRefusal: String, CaseIterable, Error, Sendable {
        /// No readable dial hello came off the control stream: a first frame that was not one, or a
        /// stream that ended first.
        case unreadable
        /// The hello resolves to no browsed peer: its session id is this device's own, the owner's
        /// resolver names nobody for it, or the peer it names has aged out of the identity map.
        case unresolved
        /// The owner's admission gate refused the peer: the two-device cap's inbound layer, or a peer
        /// the owner would not take.
        case ownerRefused
        /// A tunnel to the same peer is held and the glare rule keeps it, or cannot rank the pair,
        /// which keeps it too.
        case keptEstablished
        /// A tunnel to another device is held: the radio's own one-tunnel floor.
        case tunnelHeld
    }

    /// Why a pending inbound connection stopped being pending: the `reason` of
    /// `pair.quic.pendingEnded`, a frozen diagnostic token.
    nonisolated enum PendingEnd: String, Sendable {
        /// Its hello was admitted, and the connection is the peer's tunnel now.
        case admitted
        /// Its hello was refused; `pair.quic.helloRefused` names why.
        case refused
        /// Its connection ended before a hello was ruled on.
        case connectionEnded
        /// It went ``helloDeadlineSeconds`` without delivering a readable hello.
        case helloDeadline
        /// The radio stopped.
        case stopped
    }

    /// One inbound connection booked and not yet admitted, refused, ended, reaped or stopped.
    private struct PendingInbound {

        /// When it was booked: the instant ``helloDeadlineSeconds`` runs from.
        let bookedAt: Date

        /// How far it has got toward its hello.
        var stage: InboundStage

        /// Owns the connection: cancelling it closes the connection, and an admission hands it to the
        /// tunnel.
        let task: Task<Void, Never>
    }

    private var tunnels: [MeshLinkKey: Tunnel] = [:]
    private var pendingInbound: [MeshLinkKey: PendingInbound] = [:]
    private var identities = MeshSessionIdentityMap()
    private var browsedEndpoints: [MeshLinkKey: Bonjour.Endpoint] = [:]
    private var browsedRecords: [MeshLinkKey: MeshEndpointRecord] = [:]
    private var listener: NetworkListener<QUIC>?
    private var browser: NetworkBrowser<Bonjour>?
    private var listenerTask: Task<Void, Never>?
    private var browserTask: Task<Void, Never>?
    private var listenerIsReady = false
    private var listenerIsAdvertised = false

    /// The owner profile's ``ProximityPairProfile/auditArea``: the `radio` value of this radio's
    /// step lines (``auditStep(_:error:)``) and of its advertised, sighted, connected and refused
    /// lines, so a host that runs several pair radios can tell whose line it reads. A kind of radio,
    /// the same on every device, never a peer.
    private let auditArea: String

    /// The posture this radio is wearing — the ONLY source of the advertised instance name, the
    /// TLS identity and the session id. Minted here, per ``start()``, per ``resumeDiscovery()`` and per
    /// re-registration (``republishListener()``), and dropped by ``stop()``.
    private var posture: ProximityPairPosture?

    /// The owner's half of the TXT record, recorded at ``start(advertisement:)`` so a resume can
    /// republish it under the new posture without asking the owner again.
    private var ownerFields: [String: String] = [:]

    /// The instance name the PREVIOUS posture advertised, kept across exactly one browse cycle.
    ///
    /// A re-mint withdraws a registration and publishes another, and an mDNS cache does not forget
    /// the withdrawn one at the same instant: an echo of THIS device's own previous name passes a
    /// filter that knows only the current one, and the owner's second layer compares the CURRENT
    /// `sid`, so the stale record matches neither. The user's own device then sits in the user's
    /// own picker and fails at the connect timeout. Cleared by the first browse cycle after the
    /// mint, so at most two names are ever excluded.
    private var previousInstanceName: String?

    /// The browsed records a resume owes the owner a sighting of: the next browse result for each is
    /// announced whether or not its advertisement changed, once.
    ///
    /// While this radio is paused its browser is down, but the owner still hears from it: a tunnel that
    /// ends reports a disconnect, and the owner forgets a disconnected peer, its picker row and its
    /// discovered handle both. A peer whose failure was one-sided (it refused the hello, so it never
    /// paired, never paused and never re-minted its posture) then comes back to the resumed browser
    /// under the very record ``recordBrowsed(key:instanceName:advertisement:at:)`` already holds, and an
    /// announcement on change alone would keep it out of the owner's picker, and its dial unresolvable,
    /// until a refresh or a stop. So ``resumeDiscovery()`` files every record here. A peer the owner
    /// still lists is announced under the handle id it already has, which the owner files over the same
    /// row. ``noteLost(_:)`` files a peer that left the browser while its tunnel was up, for the same reason,
    /// and drops any other; ``stop()`` drops them all. Bounded by ``browsedRecords``, whose keys it
    /// is a subset of when filed.
    private var owedSightings: Set<MeshLinkKey> = []

    /// The inbound connection whose hello is being adjudicated right now, excluded from the
    /// connecting window for exactly that adjudication.
    ///
    /// ``acceptInbound(_:)`` has to book a pending connection BEFORE the hello can be read — there
    /// is nothing to read it with otherwise — so by the time the owner's gate is asked, the very
    /// connection it is ruling on is already sitting in `pendingInbound`. Without this exclusion
    /// ``hasConnectingPeers(besides:)`` answers "something else is mid-connect" about the
    /// connection itself, and an owner whose gate ends in that question refuses **every** inbound
    /// dial there is. The retired radio had no such window: it asked its invitation gate first and
    /// registered the pending peer only after an accept.
    ///
    /// Set and cleared inside one synchronous main-actor run
    /// (``adjudicateInbound(_:pendingKey:)``), so one slot is enough for the two connections
    /// ``maxPendingInbound`` allows: they adjudicate strictly one after the other. A connection is
    /// hello-bearing only inside its own ruling (``ruleOnHello(_:pendingKey:now:)``), which ends it as
    /// pending whatever the verdict, so the other's ruling never finds it in the window; the cap rests
    /// on ``admitInbound(at:)``'s one-tunnel floor and the owner's held connection, not on that count.
    private var adjudicatingInbound: MeshLinkKey?

    private(set) var isRunning = false

    /// Whether ``pauseDiscovery()`` is holding this radio.
    ///
    /// **Cleared by ``stop()``.** ``ProximityPairDiscoveryGate``'s three "unchanged" rows —
    /// `refreshRequested`, `transportErrorWhileListening` and `stopped` — all resolve through the
    /// radio's own `stop()`/`start()` rather than through the gate, which is only true if the flag
    /// resets in this teardown. A pause that survived a stop would leave the next `start()`
    /// advertising behind a radio that believes it is open, or not advertising at all.
    private(set) var isDiscoveryPaused = false

    /// Set only by ``runWithoutRadiosForTesting(advertisement:)``: every decision this class makes
    /// runs, and the two framework objects are not built.
    ///
    /// A unit test must never bring up a real `NetworkListener` — it registers a Bonjour service on
    /// the machine running the suite. The alternative to this flag is a test that reaches past the
    /// production entry points and sets the state they would have set, which is how a cell comes to
    /// pass over the very line it was written for (the pause/resume re-mint is exactly such a
    /// line). Shipping code never reads it and nothing sets it in shipping code.
    private var radiosSuppressed = false

    /// The random salt every peer label in this session's diagnostics is taken under.
    ///
    /// Drawn once at construction and never again: not persisted, not advertised, not on the wire,
    /// and gone with the session. It is what makes ``peerLabel(for:)`` opaque *to a reader who
    /// holds the peer's name* — a ``MeshLinkKey`` under this radio is the browsed Bonjour
    /// endpoint's id, which contains the peer's advertised instance name verbatim, and an unsalted
    /// digest of it would be recomputable by anyone who can hash.
    private let peerLabelSalt: [UInt8] =
        PresenceEpochPosture.systemEntropy(NetworkPairSession.peerLabelSaltByteCount)

    /// The session id this radio is advertising, or "" while it is down.
    var advertisedSessionID: String { posture?.sessionID ?? "" }

    /// Peers this radio currently holds a tunnel to, in no particular order.
    var connectedPeers: [PeerHandle] { tunnels.values.map(\.peer) }

    /// A radio that speaks the host's wire under a pair profile: it advertises and browses the
    /// profile's service type and negotiates its ALPN, tests a browsed record for the profile's TXT
    /// mode, and logs under the namespace's subsystem and mints every posture with the namespace's
    /// mesh instance-name prefix and common name. Each value is read once, here: the service type and
    /// ALPN off the profile's radio, the TXT mode the sighting audit tests for off the profile, and
    /// the instance-name prefix, TLS common name, log subsystem and soundness verdict off the
    /// namespace. Building a radio starts nothing.
    ///
    /// - Parameters:
    ///   - namespace: The host's protocol identity, as its pair session holds it.
    ///   - profile: The pair session's profile, which the session has checked against `namespace`.
    init(namespace: ProximityNamespace, profile: ProximityPairProfile) {
        serviceType = profile.radio.serviceType
        alpn = profile.radio.alpn
        advertisementMode = profile.advertisementMode
        auditArea = profile.auditArea
        instanceNamePrefix = namespace.family.radios.meshInstanceNamePrefix
        tlsCommonName = namespace.family.radios.tlsCommonName
        namespaceSoundness = namespace.soundness
        logger = Logger(subsystem: namespace.installation.logSubsystem, category: "proximity.pair.quic")
    }

    /// Cancels every task this radio owns (memory-lifecycle rule ML1). ``stop()`` already does it;
    /// this is for the owner that is released without calling it.
    isolated deinit {
        listenerTask?.cancel()
        browserTask?.cancel()
        for tunnel in tunnels.values { tunnel.cancelTasks() }
        for pending in pendingInbound.values { pending.task.cancel() }
    }

    // MARK: - Lifecycle

    /// Brings the radio up under a freshly minted posture, advertising `advertisement` beside the
    /// posture's own session id.
    ///
    /// Throws rather than reporting, because the owner's `start()` is the one caller and it stands
    /// the radio down on a failure — the `didNotStart*` shape P8 item 0's device finding (b)
    /// fixed.
    ///
    /// Refuses first, under an unsound namespace (``namespaceSoundness``): it throws
    /// ``ProximityNamespaceError`` and audits `pair.quic.namespaceUnsound` (at `start`) before it
    /// mints a posture, listens or advertises anything.
    func start(advertisement: [String: String]) throws {
        try ProximityNamespaceGate.refuseUnsound(
            namespaceSoundness, event: "pair.quic.namespaceUnsound", at: .start)
        guard !isRunning else { return }
        ownerFields = advertisement
        posture = try ProximityPairPosture.minted(
            instanceNamePrefix: instanceNamePrefix, commonName: tlsCommonName)
        isRunning = true
        isDiscoveryPaused = false
        do {
            try startListener()
        } catch {
            isRunning = false
            posture = nil
            throw error
        }
    }

    /// Replaces the owner's fields (SEC-L29: the friend tags rotate every presence epoch, and the
    /// name comes and goes with the host's setting). ``ProximityPairRadioSession`` requirement.
    ///
    /// An unchanged record is not re-registered: re-registering mints a posture, and a posture minted
    /// for nothing is a registration flap a scanner can see. A paused radio only keeps the fields:
    /// ``resumeDiscovery()`` publishes them under its own fresh posture.
    func republish(advertisement: [String: String]) {
        guard isRunning, advertisement != ownerFields else { return }
        ownerFields = advertisement
        guard !isDiscoveryPaused else { return }
        republishListener()
    }

    /// Re-registers under a fresh posture with the owner's fields unchanged. ``ProximityPairRadioSession``
    /// requirement.
    ///
    /// Only the listener is replaced: the browser, the browsed records and every tunnel are kept. The
    /// owner decides when, and asks for none during a dial (``ProximityPairSession/rotatePosture()``).
    func rotatePosture() {
        guard isRunning, !isDiscoveryPaused else { return }
        republishListener()
    }

    /// Tears the radio down and drops everything it was holding — including the posture and the
    /// pause flag, so a stood-down radio keeps no name, no identity and no hold to come back up
    /// under. Each pending inbound connection it drops writes its `pair.quic.pendingEnded` line.
    func stop() {
        let stopped = isRunning
        for tunnel in tunnels.values { tunnel.cancelTasks() }
        endEveryPendingInbound(.stopped)
        cancelListener()
        cancelBrowser()
        tunnels.removeAll()
        browsedEndpoints.removeAll()
        browsedRecords.removeAll()
        owedSightings.removeAll()
        identities.removeAll()
        ownerFields.removeAll()
        posture = nil
        isRunning = false
        isDiscoveryPaused = false
        guard stopped else { return }
        ProximityAudit.log("pair.quic.stopped", context: [:])
    }

    /// Stands the listener AND the browser down while keeping every live tunnel — the whole of
    /// "the radio closes once two devices connect".
    ///
    /// Both halves are load-bearing. Standing the **listener** down is the only way to withdraw
    /// the Bonjour registration, so a third Fernlet stops seeing this one; standing the **browser**
    /// down is what stops this one seeing a third. What the pause deliberately does NOT touch is
    /// the pairing: an outbound tunnel is its own connection and an inbound one is owned by its own
    /// task, neither by the listener, so a share in flight is untouched by the very event that
    /// closes the door behind it. ``ProximityPairTransfer``'s pause rows are the wall against getting
    /// that wrong.
    func pauseDiscovery() {
        guard isRunning, !isDiscoveryPaused else { return }
        isDiscoveryPaused = true
        cancelBrowser()
        cancelListener()
        ProximityAudit.log("pair.quic.paused", context: ["tunnels": String(tunnels.count)])
    }

    /// Reopens a paused radio under a **wholly new posture**: a fresh instance name, a fresh TLS
    /// identity and a fresh session id.
    ///
    /// Re-minting rather than re-advertising the old name is deliberate. A pause and its resume
    /// bracket a pairing, and the device is on the air on both sides of it; coming back under the
    /// same name would hand any passive scanner in the room "the device that went quiet at 19:04 is
    /// the device that came back at 19:11", which is exactly the link the ephemeral posture exists
    /// to break. The cost is one key pair per pairing, on a radio that mints one per tab visit
    /// anyway.
    ///
    /// It also files every browsed record in ``owedSightings``, so the resumed browser's first
    /// sighting of each is announced even when the record is unchanged: the owner may have forgotten
    /// that peer while the radio was paused.
    func resumeDiscovery() {
        guard isRunning, isDiscoveryPaused else { return }
        do {
            // Mint BEFORE the flag clears. A mint that threw with the flag already down would
            // leave an unpaused radio wearing the PRE-PAUSE posture and answering
            // `advertisedSessionID` with a `sid` it has already withdrawn — which the owner would
            // then write into a dial hello. The flag clears only once there is a posture to wear.
            let fresh = try ProximityPairPosture.minted(
                instanceNamePrefix: instanceNamePrefix, commonName: tlsCommonName)
            previousInstanceName = posture?.instanceName
            posture = fresh
            isDiscoveryPaused = false
            owedSightings = Set(browsedRecords.keys)
            try startListener()
            ProximityAudit.log("pair.quic.resumed", context: auditContext(for: fresh))
        } catch {
            report("The recipe-share listener could not be resumed: \(error)")
        }
    }

    // MARK: - Dialing

    /// Opens a tunnel to a browsed peer and writes the dial hello claiming `helloSID`.
    ///
    /// The owner's call, not this radio's — the recipe radio dials only when the user has picked a
    /// recipient, and the decision of when belongs with the gates that own it.
    ///
    /// A dial this radio cannot make is a **dial refusal and nothing more**: it is logged and the
    /// call returns. It is emphatically not a ``report(_:)``, because that hook is the owner's
    /// START-failure door and it stands the whole radio down. The reachable miss is routine — a
    /// peer whose registration went away between the picker row being drawn and the user tapping
    /// it — and the owner already surfaces that as its own connect timeout.
    func dial(_ peer: PeerHandle, helloSID: String) {
        guard isRunning else { return }
        guard let key = identities.key(for: peer) else {
            // The peer's identity aged out of the bounded map between the picker row being drawn
            // and the tap. The only branch of this audit that cannot name its peer: there is no
            // key left to take a label from.
            ProximityAudit.log(
                "pair.quic.dialRefused",
                context: ["peer": Self.unlabelledPeer, "reason": "identityAgedOut"]
            )
            return
        }
        guard let endpoint = browsedEndpoints[key] else {
            auditDialRefused(key, reason: "noBrowsedEndpoint")
            return
        }
        guard tunnels[key] == nil, tunnels.count < Self.maxTunnels else {
            auditDialRefused(key, reason: "tunnelHeld")
            return
        }
        auditStep("dialStarted")
        let connection = NetworkConnection(
            to: endpoint,
            using: ProximityQUICParameters.connection(alpn: alpn)
        ).start()
        let channel = prepareChannel(for: key)
        tunnels[key] = Tunnel(peer: channel.peer, channel: channel, role: .initiator)
        tunnels[key]?.task = Task { @MainActor [weak self] in
            await self?.runInitiator(connection, key: key, helloSID: helloSID)
        }
    }

    /// Ends a peer's tunnel at the owner's request, without reporting it back to the owner.
    ///
    /// `notifyOwner: false` is the load-bearing half: this is an eviction the owner *asked* for,
    /// and the disconnect hook fires synchronously, so telling the owner would re-enter its own
    /// eviction path from inside it.
    func endTunnel(_ peer: PeerHandle) {
        guard let key = identities.key(for: peer) else { return }
        endTunnel(key, reason: "This peer's recipe-share connection was closed locally.", notifyOwner: false)
    }

    /// Whether any peer other than `peer` is mid-connect.
    ///
    /// The connecting-window half of the hard 2-device cap, and the QUIC counterpart of the
    /// retired radio's pending-connection set. Two populations count: a tunnel whose control
    /// stream has not arrived yet (our own dial, in flight) and an inbound connection that has
    /// delivered a readable dial hello and is being ruled on — every one of those **except** the
    /// connection currently being adjudicated, which is the one the caller is ruling on; a connection
    /// that counted itself would refuse every inbound dial there is (see ``adjudicatingInbound``). The
    /// second population lives only inside a ruling: its own ruling marks a connection hello-bearing
    /// and ends it as pending in the same synchronous run, so outside the test seam that books one
    /// (``bookPendingInboundForTesting(_:)``) no other ruling and no caller outside one ever finds one.
    ///
    /// **A pending connection that has delivered no hello does not count.** It has said nothing, not
    /// even that it is a dialer, and it cannot be promoted until it does. Counting it let a silent
    /// twin of a dialer's own connection (on a cold start, Network.framework racing a second attempt
    /// across the service's addresses is the likeliest source) refuse that dialer's hello, and let any
    /// device on the network that opened a connection and stayed silent refuse every hello for as long
    /// as it held its place: until the radio stopped, for one that never opened a stream (QUIC's idle
    /// timeout fails such a connection without ending it), or up to that timeout's 90 s, for one that
    /// opened its stream. The cap rests on neither population of pending connection: a second device is
    /// held off by ``admitInbound(at:)``'s one-tunnel floor and by the owner's own held connection, both
    /// of which a promotion meets synchronously, in the run that read its hello.
    func hasConnectingPeers(besides peer: PeerHandle?) -> Bool {
        // R2: bounded by maxPendingInbound.
        for (key, pending) in pendingInbound where key != adjudicatingInbound && pending.stage == .helloDelivered {
            return true
        }
        let excluded = peer.flatMap { identities.key(for: $0) }
        for (key, tunnel) in tunnels where key != excluded && tunnel.controlStream == nil {
            return true
        }
        return false
    }

    /// Hands a START failure to the owner's transport-error hook, which stands the radio down.
    /// Never a per-dial or per-connection refusal — see ``dial(_:helloSID:)``.
    func reportTransportError(_ message: String) {
        report(message)
    }

    // MARK: - NetworkChannelHost

    /// Sends one frame to the paired peer.
    ///
    /// A recipe crosses as ONE sealed frame, and which pipe it rides is decided by its size alone:
    /// a frame at or above ``MeshTransferStreamTable/bulkFloorBytes`` — a recipe carrying a
    /// picture — takes a stream of its own, and everything smaller rides the tunnel's control
    /// stream in order. `mode` is accepted and ignored: this radio negotiates no datagram flow, and
    /// delivering a frame more reliably than asked is always allowed while dropping it silently is
    /// not.
    func send(_ data: Data, to peer: PeerHandle, mode: PeerDeliveryMode) async throws {
        guard let key = identities.key(for: peer), let tunnel = tunnels[key] else {
            throw PeerTransportError.unexpectedState
        }
        guard data.count <= Self.maxInboundWireBytes else {
            throw PeerTransportError.sendFailed(
                reason: MeshTransportError.oversizedFrame(byteCount: data.count).diagnosticDescription
            )
        }
        if let claim = claimTransferStream(key, byteCount: data.count) {
            try await sendOverTransferStream(data, key: key, claim: claim)
            return
        }
        guard let stream = tunnel.controlStream else {
            throw PeerTransportError.sendFailed(
                reason: MeshTransportError.noControlStream.diagnosticDescription
            )
        }
        var frame = NetworkMeshWire.header(for: data.count)
        frame.append(data)
        do {
            try await stream.send(frame)
        } catch {
            throw PeerTransportError.sendFailed(reason: error.localizedDescription)
        }
    }

    /// How many per-transfer streams are open on the peer's tunnel, outbound plus inbound.
    ///
    /// Zero on a settled tunnel. The read exists so a test — and a Lane C transcript — can assert
    /// that a picture recipe released its slot rather than infer it from a later send succeeding.
    func openTransferCount(for peer: PeerHandle) -> Int {
        guard let key = identities.key(for: peer), let tunnel = tunnels[key] else { return 0 }
        return tunnel.transfers.outbound.openCount + tunnel.transfers.inbound.openCount
    }

    // MARK: - Peer labels

    /// The opaque, session-scoped label this radio names `key` by in **every** diagnostic line it
    /// writes — the audit rows and the `os.Logger` lines alike.
    ///
    /// The first ``peerLabelLength`` hexadecimal characters of SHA-256 over this session's random
    /// ``peerLabelSalt`` followed by the key's bytes. The same rule, and the same three reasons, as
    /// `NetworkPresenceSession.peerLabel(for:)`: a ``MeshLinkKey`` looks opaque and is not (it is
    /// the browsed endpoint id, which carries the peer's advertised instance name verbatim); an
    /// unsalted digest is recomputable by anyone holding that public name; and the label must stay
    /// stable within the session so a sighting, a collapse and a teardown read as one peer's story.
    func peerLabel(for key: MeshLinkKey) -> String {
        guard !peerLabelSalt.isEmpty else { return Self.unlabelledPeer }
        var hasher = SHA256()
        hasher.update(data: Data(peerLabelSalt))
        hasher.update(data: Data(key.rawValue.utf8))
        let hexadecimal = PresenceEpochPosture.hexadecimal(Array(hasher.finalize()))
        return String(hexadecimal.prefix(Self.peerLabelLength))
    }

    // MARK: - Test seam

    /// The instance name this radio is advertising right now, or nil while it is down.
    var advertisedInstanceNameForTesting: String? { posture?.instanceName }

    /// The certificate this radio is presenting right now, or nil while it is down — the read that
    /// lets a cell say a resume re-minted the identity and not only the name.
    var advertisedCertificateForTesting: Data? { posture?.tlsIdentity.certificateDER }

    /// The TXT fields this radio would put on the air right now.
    var advertisedFieldsForTesting: [String: String] {
        guard let posture else { return [:] }
        return ProximityPairAdvertisement.publishedFields(
            from: ownerFields, sessionID: posture.sessionID
        )
    }

    /// Fails `key`'s outbound dial exactly as a connection error before (or after) its channel
    /// opened does in ``runInitiator(_:key:helloSID:)``.
    func failDialForTesting(_ key: MeshLinkKey) {
        endDial(key, reason: "The outbound recipe-share connection ended: test")
    }

    /// How many tunnels are live.
    var tunnelCountForTesting: Int { tunnels.count }

    /// How many inbound connections are mid-hello.
    var pendingInboundCountForTesting: Int { pendingInbound.count }

    /// Which end of a peer's surviving connection this radio is holding, or nil for no tunnel.
    func tunnelRoleForTesting(at key: MeshLinkKey) -> MeshChannelRole? { tunnels[key]?.role }

    /// Brings this radio up WITHOUT a listener or a browser: it wears a freshly minted posture and
    /// reads as running, which is every precondition ``dial(_:helloSID:)``, ``admitInbound(at:)``
    /// and ``resolveInbound(_:)`` test, and nothing at all that touches Bonjour.
    ///
    /// ``start(advertisement:)`` creates a real `NetworkListener`, which a unit test must never do.
    @discardableResult
    func runWithoutRadiosForTesting(advertisement: [String: String] = [:]) throws -> ProximityPairPosture {
        radiosSuppressed = true
        try start(advertisement: advertisement)
        guard let posture else { throw MeshTransportError.tlsIdentityUnavailable }
        return posture
    }

    /// The session-stable handle for an endpoint key, minting the identity exactly as a browse
    /// result does.
    func handleForTesting(_ key: MeshLinkKey) -> PeerHandle { handle(for: key) }

    /// Records a browsed endpoint's instance name exactly as ``noteBrowsed(_:key:at:)`` records it,
    /// minus the framework endpoint a unit test cannot build. That name is the peer's half of the
    /// tie-break.
    func noteBrowsedNameForTesting(_ key: MeshLinkKey, instanceName: String) {
        browsedRecords[key] = MeshEndpointRecord(
            key: key,
            instanceName: instanceName,
            advertisement: [:],
            lastSeenAt: Date()
        )
    }

    /// Drives one whole SIGHTING exactly as a browse result drives it — the record, the
    /// `pair.quic.sighted` audit line and the owner's discovery callback — minus the framework
    /// endpoint a unit test cannot build.
    func noteBrowsedForTesting(
        _ key: MeshLinkKey,
        instanceName: String,
        advertisement: [String: String]
    ) {
        recordBrowsed(key: key, instanceName: instanceName, advertisement: advertisement, at: Date())
    }

    /// Drops an endpoint from the browse results exactly as ``observe(_:)`` does.
    func noteLostForTesting(_ key: MeshLinkKey) { noteLost(key) }

    /// Books a tunnel exactly as ``dial(_:helloSID:)`` and ``serveInbound(stream:pendingKey:)``
    /// record one, minus the framework connection and stream a unit test cannot build.
    func bookTunnelForTesting(_ key: MeshLinkKey, role: MeshChannelRole) {
        let channel = prepareChannel(for: key)
        tunnels[key] = Tunnel(peer: channel.peer, channel: channel, role: role)
    }

    /// Runs the glare gate ``serveInbound(stream:pendingKey:)`` runs, and answers exactly what it
    /// answers: may an inbound connection that resolved to `key` take that key's tunnel slot?
    func admitInboundForTesting(at key: MeshLinkKey) -> Bool {
        admitInbound(at: key)
    }

    /// Runs the whole inbound resolution ``serveInbound(stream:pendingKey:)`` runs on a decoded
    /// hello: the self-dial refusal, the owner's resolver and the owner's admission gate.
    func resolveInboundForTesting(_ hello: ProximityPairDialHello) -> PeerHandle? {
        resolveInbound(hello)
    }

    /// Books a pending inbound connection whose dial hello has been READ — the stage
    /// ``ruleOnHello(_:pendingKey:now:)`` marks a connection at before it rules on it, and the only one
    /// the connecting window counts — through the booking an arrival takes, now, behind a stub task.
    ///
    /// Until the hello deadline (0.1.1) this booked a connection as an arrival is booked, before any
    /// hello, and the window counted every pending connection. A connection at that stage
    /// (``InboundStage/awaitingStream``) no longer counts, so this books the one a second dialer's
    /// ruling must still count; ``bookPendingInboundForTesting(_:stage:at:)`` books any stage at a
    /// chosen instant. A cell that drives the deadline books through that one alone: this one reads the
    /// clock, and its booking applies the deadline at that instant.
    func bookPendingInboundForTesting(_ pendingKey: MeshLinkKey) {
        bookPendingInbound(pendingKey, stage: .helloDelivered, at: Date()) { Task { @MainActor in } }
    }

    /// Books a pending inbound connection at `stage`, booked at `now`, exactly as ``acceptInbound(_:)``
    /// books an arrival — the hello deadline applied at `now` first, then the cap, then the
    /// `pair.quic.pendingBooked` line — minus the framework connection a unit test cannot build: a
    /// stub task stands in for the connection's, and a drop cancels it as it would a real one.
    ///
    /// - Returns: Whether it was booked: false when the key is already pending or the pending places
    ///   are full.
    @discardableResult
    func bookPendingInboundForTesting(_ pendingKey: MeshLinkKey, stage: InboundStage, at now: Date) -> Bool {
        bookPendingInbound(pendingKey, stage: stage, at: now) { Task { @MainActor in } }
    }

    /// How far a pending inbound connection has got toward its hello, or nil when it is not pending.
    func pendingInboundStageForTesting(_ pendingKey: MeshLinkKey) -> InboundStage? {
        pendingInbound[pendingKey]?.stage
    }

    /// Applies the hello deadline at a caller-chosen `now`, exactly as an arrival and a ruling apply it.
    func expireStalledInboundForTesting(now: Date) {
        expireStalledInbound(now: now)
    }

    /// Runs the whole synchronous ruling ``serveInbound(stream:pendingKey:connection:)`` runs on what
    /// it read off a control stream — `hello`, or nil for no readable one — at `now`: the stage mark,
    /// the hello deadline, the adjudication, and then the refusal's `pair.quic.helloRefused` line and
    /// drop, or the admission out of the pending map. Answers the key it admitted, or nil. The tunnel an
    /// admission then builds is the live path's, which needs a framework stream.
    func ruleOnHelloForTesting(
        _ hello: ProximityPairDialHello?,
        pendingKey: MeshLinkKey,
        now: Date
    ) -> MeshLinkKey? {
        ruleOnHello(hello, pendingKey: pendingKey, now: now)?.key
    }

    /// Runs the adjudication ``serveInbound(stream:pendingKey:connection:)`` runs on a decoded
    /// hello — the owner's gate asked with this connection excluded from the connecting window —
    /// and answers the key it admitted, or nil for a refusal. Unlike the live path it neither logs
    /// a refusal nor drops the refused connection: ``ruleOnHelloForTesting(_:pendingKey:now:)`` does.
    func adjudicateInboundForTesting(
        _ hello: ProximityPairDialHello,
        pendingKey: MeshLinkKey
    ) -> MeshLinkKey? {
        guard case .admitted(let key, _) = adjudicateInbound(hello, pendingKey: pendingKey) else { return nil }
        return key
    }

    /// Runs the browser-failure classifier ``browserStateChanged(_:)`` routes a `.failed` through,
    /// minus the framework error a unit test cannot build.
    func reportBrowserFailureForTesting(_ message: String) {
        reportBrowserFailure(message)
    }

    /// Runs the withdrawn-registration path ``listenerRegistrationChanged(_:)``'s `.remove` branch
    /// runs, minus the framework endpoint a unit test cannot build.
    func republishListenerForTesting() {
        republishListener()
    }

    /// Runs what ``listenerStateChanged(_:)`` runs for `.ready`, minus the framework state a unit
    /// test cannot build.
    func noteListenerReadyForTesting() { listenerBecameReady() }

    /// Runs what ``listenerStateChanged(_:)`` runs for `.waiting`, with the error's text.
    func noteListenerWaitingForTesting(_ error: String) { auditStep("listenerWaiting", error: error) }

    /// Runs what ``listenerRegistrationChanged(_:)`` runs for `.add`.
    func noteRegistrationConfirmedForTesting() { registrationWasConfirmed() }

    /// Runs what ``browserStateChanged(_:)`` runs for `.ready`.
    func noteBrowserReadyForTesting() { auditStep("browserReady") }

    /// Runs what ``browserStateChanged(_:)`` runs for `.waiting`, with the error's text.
    func noteBrowserWaitingForTesting(_ error: String) { auditStep("browserWaiting", error: error) }

    /// Whether this radio holds a browser right now — the read that lets a cell say a browser
    /// failure stood the browser down without standing the radio down.
    var hasBrowserForTesting: Bool { browser != nil }

    /// Claims one outbound transfer slot on a booked tunnel — the **budget** half of what
    /// ``send(_:to:mode:)`` does, minus the framework connection a unit test cannot build. Nil
    /// means "send it on the control stream", whether because the frame is under the floor or
    /// because the direction is full.
    func claimOutboundTransferForTesting(_ key: MeshLinkKey, byteCount: Int) -> MeshTransferID? {
        guard var tunnel = tunnels[key],
              let id = tunnel.transfers.openOutbound(reliableByteCount: byteCount) else { return nil }
        tunnels[key] = tunnel
        return id
    }

    /// Releases one outbound transfer slot, exactly as ``sendOverTransferStream(_:key:claim:)``'s
    /// `defer` releases it on both the success and the failure path.
    func releaseOutboundTransferForTesting(_ key: MeshLinkKey, id: MeshTransferID) {
        tunnels[key]?.transfers.closeOutbound(id)
    }

    /// Takes one inbound transfer slot on a tunnel, exactly as the acceptor takes one — the read
    /// that lets a cell drive the budget to exhaustion without a framework stream.
    func claimInboundTransferForTesting(_ key: MeshLinkKey) -> MeshTransferID? {
        claimInboundTransfer(key)
    }

    /// The channel this radio would hand the owner for `peer`, built exactly as the live path
    /// builds one. ``ProximityPairRadioSession`` requirement.
    func channel(for peer: PeerHandle) -> NetworkPeerChannel {
        NetworkPeerChannel(peer: peer, host: self)
    }

    /// ``ProximityPairRadioSession`` requirement: the role this device's tunnel to `peer` was opened in.
    func dialed(_ peer: PeerHandle) -> Bool {
        guard let key = identities.key(for: peer) else { return false }
        return tunnels[key]?.role == .initiator
    }
}

// MARK: - Listener and browser

private extension NetworkPairSession {

    /// Brings up the QUIC listener over Bonjour under the posture's name and identity.
    func startListener() throws {
        guard let posture else { throw MeshTransportError.tlsIdentityUnavailable }
        guard !radiosSuppressed else {
            ProximityAudit.log("pair.quic.advertised", context: auditContext(for: posture))
            return
        }
        let fields = ProximityPairAdvertisement.publishedFields(
            from: ownerFields, sessionID: posture.sessionID
        )
        let listener = try NetworkListener(
            for: .bonjour(
                name: posture.instanceName,
                type: serviceType,
                txtRecord: NWTXTRecord(fields)
            ),
            using: ProximityQUICParameters.listener(
                alpn: alpn,
                identity: posture.tlsIdentity.identity
            )
        ).newConnectionLimit(ProximityQUICParameters.listenerNewConnectionLimit)
        self.listener = listener
        listener.onStateUpdate { [weak self] _, state in
            Task { @MainActor in self?.listenerStateChanged(state) }
        }
        listener.onServiceRegistrationUpdate { [weak self] _, change in
            Task { @MainActor in self?.listenerRegistrationChanged(change) }
        }
        listenerTask = Task { @MainActor [weak self, listener] in
            do {
                try await listener.run { connection in
                    self?.acceptInbound(connection)
                }
            } catch {
                // A cancel is this radio tidying itself, never a failure: ``pauseDiscovery()``
                // cancels this task every time a pairing forms, because standing the listener down
                // is the only way to withdraw a Bonjour registration. Reporting a
                // `CancellationError` would hand the owner a start failure and stand the whole
                // radio down on the very event that is supposed to keep it up and quiet.
                guard !Task.isCancelled else { return }
                self?.report("The recipe-share listener stopped: \(error)")
            }
        }
        ProximityAudit.log("pair.quic.advertised", context: auditContext(for: posture))
    }

    /// Stands the listener down and forgets it, keeping every tunnel.
    func cancelListener() {
        listenerTask?.cancel()
        listenerTask = nil
        listener = nil
        listenerIsReady = false
        listenerIsAdvertised = false
    }

    /// Stands the browser down and forgets it, keeping every tunnel.
    func cancelBrowser() {
        browserTask?.cancel()
        browserTask = nil
        browser = nil
    }

    /// Starts browsing once the listener is both ready and advertised — browsing earlier finds
    /// peers this device cannot yet be found by.
    func startBrowser() {
        guard isRunning, !isDiscoveryPaused, browser == nil else { return }
        auditStep("browserStarted")
        guard !radiosSuppressed else { return }
        let browser = NetworkBrowser(
            for: .bonjour(serviceType, includeTxtRecord: true),
            using: ProximityQUICParameters.connection(alpn: alpn).parameters
        )
        self.browser = browser
        browser.onStateUpdate { [weak self] _, state in
            Task { @MainActor in self?.browserStateChanged(state) }
        }
        browserTask = Task { @MainActor [weak self, browser] in
            do {
                try await browser.run { endpoints in
                    self?.observe(endpoints)
                }
            } catch {
                // Same rule as the listener task above: ``pauseDiscovery()`` and ``stop()`` both
                // cancel this one, and a cancellation reported as a start failure stands the radio
                // down on the way down.
                guard !Task.isCancelled else { return }
                self?.reportBrowserFailure("The recipe-share browser stopped: \(error)")
            }
        }
    }

    func listenerStateChanged(_ state: NetworkListener<QUIC>.State) {
        guard isRunning, !isDiscoveryPaused else { return }
        switch state {
        case .ready:
            listenerBecameReady()
        case .waiting(let error):
            logger.debug("recipe listener waiting: \(error.localizedDescription, privacy: .public)")
            auditStep("listenerWaiting", error: error.localizedDescription)
        case .failed(let error):
            report("The recipe-share listener failed: \(error.localizedDescription)")
        case .setup, .cancelled:
            break
        @unknown default:
            break
        }
    }

    func listenerRegistrationChanged(_ change: NetworkListener<QUIC>.ServiceRegistrationChange) {
        guard isRunning, !isDiscoveryPaused else { return }
        switch change {
        case .add:
            registrationWasConfirmed()
        case .remove:
            listenerIsAdvertised = false
            republishListener()
        @unknown default:
            break
        }
    }

    /// Re-mints and re-listens after the service registration was withdrawn under a running,
    /// unpaused radio.
    ///
    /// Left silent this is P8 item 0's device finding (b) in its exact shape: nothing on the air,
    /// `listenerIsAdvertised` the only thing that noticed, and the owner's `isListening` — which is
    /// its `isRunning` — answering yes forever. This radio publishes exactly once per
    /// `start()`/`resumeDiscovery()` and owns no timer, so nothing would ever republish it;
    /// ``NetworkPresenceSession`` survives the same event only because its 900 s epoch boundary
    /// republishes its listener anyway.
    ///
    /// Coming back under a FRESH posture rather than re-publishing the withdrawn name is the same
    /// decision ``resumeDiscovery()`` makes, for the same reason: a name that went away and came
    /// back is a link. ``startListener()`` writes the `pair.quic.advertised` line that says the
    /// radio is back, and a republish that cannot mint or cannot listen reaches ``report(_:)``, so
    /// the failure is an honest stand-down and never a silently dark radio. There is no flap loop
    /// in it: a `.remove` follows an `.add`, and a republish that never registers never gets one.
    func republishListener() {
        ProximityAudit.log("pair.quic.registrationWithdrawn", context: [:])
        cancelListener()
        do {
            let fresh = try ProximityPairPosture.minted(
                instanceNamePrefix: instanceNamePrefix, commonName: tlsCommonName)
            previousInstanceName = posture?.instanceName
            posture = fresh
            try startListener()
        } catch {
            report("The recipe-share listener could not be republished: \(error)")
        }
    }

    func startBrowserWhenReady() {
        guard listenerIsReady, listenerIsAdvertised else { return }
        startBrowser()
    }

    /// The listener can take connections: `pair.quic.listenerReady`, then the browser if the
    /// registration is confirmed too.
    func listenerBecameReady() {
        listenerIsReady = true
        auditStep("listenerReady")
        startBrowserWhenReady()
    }

    /// Bonjour confirmed the registration, so other devices can find this one:
    /// `pair.quic.registered`, then the browser if the listener is ready too.
    /// `pair.quic.advertised` is written earlier, when the listener is built, and proves neither.
    func registrationWasConfirmed() {
        listenerIsAdvertised = true
        auditStep("registered")
        startBrowserWhenReady()
    }

    /// One `pair.quic.<step>` line for a step of bringing this radio up or of a dial
    /// (`listenerReady`, `registered`, `listenerWaiting`, `browserStarted`, `browserReady`,
    /// `browserWaiting`, `dialStarted`). Its context is the radio's kind (`radio`, the profile's
    /// audit area) and, for a wait, the system's own error text (`error`): no peer, name, key or
    /// session id. A wait is where a device with Wi-Fi off, or with Local Network refused, stops,
    /// and it stood down nothing, so before 0.3.1 nothing said so.
    func auditStep(_ step: String, error: String? = nil) {
        var context = ["radio": auditArea]
        if let error { context["error"] = error }
        ProximityAudit.log("pair.quic.\(step)", context: context)
    }

    func browserStateChanged(_ state: NetworkBrowser<Bonjour>.State) {
        guard isRunning, !isDiscoveryPaused else { return }
        switch state {
        case .failed(let error):
            reportBrowserFailure("The recipe-share browser failed: \(error.localizedDescription)")
        case .waiting(let error):
            logger.debug("recipe browser waiting: \(error.localizedDescription, privacy: .public)")
            auditStep("browserWaiting", error: error.localizedDescription)
        case .ready:
            auditStep("browserReady")
        case .setup, .cancelled:
            break
        @unknown default:
            break
        }
    }

    /// The diagnostic context for one posture: this device's OWN instance name and certificate
    /// digest, under `FernletAuditLog`'s `.private` redaction.
    ///
    /// Every value here is ours, which is the whole of the exception — it is what a tier-2 runner
    /// reads a pause and its resume off, on each device, with no byte in common. No PEER's name is
    /// logged anywhere in this file; a browsed peer is named by ``peerLabel(for:)``.
    func auditContext(for posture: ProximityPairPosture) -> [String: String] {
        [
            "name": posture.instanceName,
            "certificate": Self.certificateDigest(of: posture),
            "radio": auditArea
        ]
    }

    /// The first 16 hexadecimal characters of the SHA-256 of a posture's certificate — a per-mint
    /// label for a diagnostic line, never an identity and never on the wire. Not a cryptographic
    /// decision: nothing compares two of these.
    static func certificateDigest(of posture: ProximityPairPosture) -> String {
        let digest = SHA256.hash(data: posture.tlsIdentity.certificateDER)
        return String(PresenceEpochPosture.hexadecimal(Array(digest)).prefix(16))
    }

    func report(_ message: String) {
        logger.error("\(message, privacy: .public)")
        onTransportError?(message)
    }

    /// A BROWSER failure, which is not a start failure and must not stand the radio down while
    /// anything is in flight.
    ///
    /// The browser is the *find* half. Under the retired transport this door was reachable only
    /// from `didNotStartBrowsingForPeers` — at start and nowhere else — so routing it to the
    /// owner's stand-down hook was right by construction. A QUIC browser fails at runtime too (an
    /// interface going away mid-evening), and a stand-down cancels every tunnel and every pending
    /// connection: a browse failure arriving while the user's dial was in flight would abort the
    /// tap and clear the picker, for an event a dial in flight does not need a browser for.
    ///
    /// So the browser is stood down here and audited, and the message still reaches the owner —
    /// which records it as a diagnostic and, since the fix, applies its stand-down only when
    /// nothing is held and nothing is mid-connect. A browser stood down under a live pairing is
    /// re-created by the next ``resumeDiscovery()``; one stood down under a dial, by the owner's
    /// own refresh.
    func reportBrowserFailure(_ message: String) {
        cancelBrowser()
        let busy = !tunnels.isEmpty || hasConnectingPeers(besides: nil)
        ProximityAudit.log("pair.quic.browserFailed", context: ["busy": String(busy), "radio": auditArea])
        report(message)
    }

    /// The one audit line for a dial this radio would not make. A refusal, never a failure: it
    /// never reaches ``report(_:)`` and never stands the radio down.
    func auditDialRefused(_ key: MeshLinkKey, reason: String) {
        ProximityAudit.log(
            "pair.quic.dialRefused",
            context: ["peer": peerLabel(for: key), "reason": reason]
        )
    }
}

// MARK: - Discovery

private extension NetworkPairSession {

    /// One browse result set: refresh what is known, announce arrivals, announce departures.
    ///
    /// The local advertisement is filtered out by instance name — the posture's, which is minted
    /// here, plus the one a re-mint has just withdrawn — rather than by session id alone, so an
    /// echo of this device's own registration is dropped before it can reach the owner even if the
    /// TXT record has not arrived with it. See ``previousInstanceName``.
    func observe(_ endpoints: [Bonjour.Endpoint]) {
        guard isRunning, !isDiscoveryPaused else { return }
        let now = Date()
        // At most two names, and the second only until this cycle ends.
        let ownNames = Set([posture?.instanceName, previousInstanceName].compactMap { $0 })
        previousInstanceName = nil
        var seen: Set<MeshLinkKey> = []
        for endpoint in endpoints.prefix(Self.maxBrowsedEndpoints) where !ownNames.contains(endpoint.name) {
            let key = MeshLinkKey(endpoint.id)
            seen.insert(key)
            noteBrowsed(endpoint, key: key, at: now)
        }
        for key in Array(browsedEndpoints.keys) where !seen.contains(key) {
            noteLost(key)
        }
    }

    /// Records a browsed endpoint and announces it when it is new, its advertisement changed, or a
    /// resume owes the owner its sighting (``owedSightings``).
    ///
    /// Re-announcing on change is load-bearing: a Bonjour peer is routinely seen before its TXT
    /// record arrives, so a first sighting can carry no `name` and no `sid` at all, and the owner
    /// would never re-evaluate it if the late record went unannounced.
    func noteBrowsed(_ endpoint: Bonjour.Endpoint, key: MeshLinkKey, at now: Date) {
        browsedEndpoints[key] = endpoint
        recordBrowsed(
            key: key,
            instanceName: endpoint.name,
            advertisement: ProximityPairAdvertisement.advertisement(from: endpoint.txtRecord.dictionary),
            at: now
        )
    }

    /// The framework-free half of ``noteBrowsed(_:key:at:)``: everything a browse result does to
    /// this session's own state, the audit line included, with no `Bonjour.Endpoint` in sight.
    func recordBrowsed(
        key: MeshLinkKey,
        instanceName: String,
        advertisement: [String: String],
        at now: Date
    ) {
        let previous = browsedRecords[key]?.advertisement
        let owed = owedSightings.remove(key) != nil
        browsedRecords[key] = MeshEndpointRecord(
            key: key,
            instanceName: instanceName,
            advertisement: advertisement,
            lastSeenAt: now
        )
        guard owed || previous != advertisement else { return }
        // The line names the peer by ``peerLabel(for:)`` and never by the endpoint key, which
        // CONTAINS the instance name the peer advertises; and it says only whether the record was
        // a recipe advertisement at all. Neither the peer's chosen name nor its session id is a
        // value a log is a good place to accumulate.
        ProximityAudit.log(
            "pair.quic.sighted",
            context: [
                "peer": peerLabel(for: key),
                "recipe": String(ProximityPairAdvertisement.isAdvertisement(advertisement, mode: advertisementMode)),
                "radio": auditArea
            ]
        )
        onPeerDiscovered?(handle(for: key))
    }

    /// Drops an endpoint that left the browse results. Its cache entry survives only while a
    /// tunnel to it does, so a live pairing is never stranded without an endpoint to answer on. The owner
    /// forgets the peer either way, so an entry that survives owes it the next sighting: coming back under
    /// the same advertisement would otherwise read as no change, and the peer would stay unknown.
    func noteLost(_ key: MeshLinkKey) {
        let peer = handle(for: key)
        browsedEndpoints.removeValue(forKey: key)
        if tunnels[key] == nil {
            browsedRecords.removeValue(forKey: key)
            owedSightings.remove(key)
        } else if browsedRecords[key] != nil {
            owedSightings.insert(key)
        }
        onPeerLost?(peer)
    }

    /// The session-stable handle for an endpoint.
    ///
    /// `advertisedFingerprint` is always nil: this radio publishes no `fp` and believes no inbound
    /// one. `displayHint` is deliberately **empty**, which is this handle's way of saying "no name
    /// from the transport".
    ///
    /// Under the retired transport the hint was a name a person had chosen for their phone
    /// (`UIDevice.current.name` — "Alex's iPhone"), and every reader of it rendered it as one.
    /// The only two tokens this radio could put there instead are the peer's random Bonjour
    /// instance name and the endpoint key that CONTAINS that name, and both are exactly what
    /// P9-2-A's salted peer labelling exists to keep out of anything anyone reads. An absent hint
    /// makes ``ProximityPairAdvertisedName/received(_:hint:)`` fall through to the picker's existing
    /// placeholder, the host's peer-name floor, for a peer that published no `name`, which is the
    /// right answer.
    func handle(for key: MeshLinkKey) -> PeerHandle {
        let identity = identities.identity(for: key)
        let record = browsedRecords[key]
        return PeerHandle(
            id: identity.id,
            displayHint: "",
            discoveryInfo: record?.advertisement,
            advertisedFingerprint: nil,
            endpoint: identity.endpoint
        )
    }

    /// The channel for an endpoint, reusing the live one so a reconnect does not orphan the
    /// publishers an owner is already subscribed to.
    func prepareChannel(for key: MeshLinkKey) -> NetworkPeerChannel {
        if let existing = tunnels[key]?.channel { return existing }
        return NetworkPeerChannel(peer: handle(for: key), host: self)
    }
}

// MARK: - Tunnels

private extension NetworkPairSession {

    /// Dialing side: open the control stream, write the dial hello, then read app frames.
    ///
    /// The channel is handed to the owner as soon as the hello is written rather than after any
    /// acknowledgement, because there is none to wait for: a responder that refuses the hello
    /// cancels its connection, which surfaces here as an ended tunnel and, above, as the owner's
    /// pre-connect timeout. That is the same shape the retired radio had — an invitation that is
    /// declined produces a disconnect, not a rejection message.
    func runInitiator(_ connection: NetworkConnection<QUIC>, key: MeshLinkKey, helloSID: String) async {
        do {
            let stream = try await connection.openStream()
            let hello = try ProximityPairDialHello.encoded(sessionID: helloSID)
            var frame = NetworkMeshWire.header(for: hello.count)
            frame.append(hello)
            try await stream.send(frame)
            activate(key, stream: stream, connection: connection)
            startTransferAcceptor(on: connection, key: key)
            try await receiveFrames(for: key, from: stream)
        } catch {
            guard !Task.isCancelled else { return }
            endDial(key, reason: "The outbound recipe-share connection ended: \(error.localizedDescription)")
        }
    }

    /// Ends an outbound tunnel whose connection failed, and, when it failed **before its channel
    /// opened**, announces the peer's browsed record to the owner once more (0.2.0).
    ///
    /// The owner forgets a peer at every disconnect, and a resume is what files an owed sighting so the
    /// forgotten peer is listed again (F1). A dial that fails before its channel opens never paired, so
    /// the radio never paused and never resumes: the peer's unchanged record was never announced again
    /// and the picker lost a row that is still on the air, until a refresh. Re-announcing it here, from
    /// the record the radio still holds for an endpoint still browsed, puts the row back.
    func endDial(_ key: MeshLinkKey, reason: String) {
        let openedChannel = tunnels[key]?.controlStream != nil
        endTunnel(key, reason: reason)
        // Still on the air means still in the browse results. A radio whose framework objects are
        // suppressed holds no endpoint at all, so there the record it keeps is the whole answer.
        guard !openedChannel, isRunning, browsedEndpoints[key] != nil || radiosSuppressed,
              let record = browsedRecords[key] else { return }
        owedSightings.insert(key)
        recordBrowsed(
            key: key, instanceName: record.instanceName, advertisement: record.advertisement,
            at: record.lastSeenAt)
    }

    /// Takes an inbound QUIC connection as *pending*: nothing is admitted, no channel exists and no
    /// handle is minted for an owner until the dial hello has resolved to a browsed peer the owner
    /// accepts.
    func acceptInbound(_ connection: NetworkConnection<QUIC>) {
        guard isRunning, !isDiscoveryPaused else { return }
        let pendingKey = MeshLinkKey(connection.id)
        bookPendingInbound(pendingKey, stage: .awaitingStream, at: Date()) {
            Task { @MainActor [weak self] in
                await self?.runResponder(connection, pendingKey: pendingKey)
            }
        }
    }

    /// Books one arrival as pending at `stage`, at `now`, starting the task that owns its connection
    /// only once a place is free: the hello deadline is applied at `now` first, so a place a stalled
    /// connection held is free again for this one, then the ``maxPendingInbound`` cap, then the
    /// `pair.quic.pendingBooked` line, which names the connection and how many are pending with it.
    ///
    /// A connection refused here was never pending: its owning task is never started, so the framework
    /// closes it, and only the debug log names it.
    ///
    /// - Returns: Whether it was booked.
    @discardableResult
    func bookPendingInbound(
        _ pendingKey: MeshLinkKey,
        stage: InboundStage,
        at now: Date,
        start: () -> Task<Void, Never>
    ) -> Bool {
        expireStalledInbound(now: now)
        guard pendingInbound[pendingKey] == nil, pendingInbound.count < Self.maxPendingInbound else {
            logger.debug(
                "recipe connection refused pre-hello for \(self.peerLabel(for: pendingKey), privacy: .public)"
            )
            return false
        }
        pendingInbound[pendingKey] = PendingInbound(bookedAt: now, stage: stage, task: start())
        ProximityAudit.log(
            "pair.quic.pendingBooked",
            context: ["connection": peerLabel(for: pendingKey), "pending": String(pendingInbound.count)]
        )
        return true
    }

    /// Listening side: serve the peer's control stream, and every later stream as a transfer.
    ///
    /// The control stream is the peer's stream 0 and only ever that — the dialer opens exactly one
    /// before anything else — so the id alone names it, and any other stream is a per-transfer
    /// stream carrying a picture recipe. Its arrival moves the pending connection to
    /// ``InboundStage/readingHello``; a connection that ends before a hello is ruled on writes its
    /// `pair.quic.pendingEnded` line here.
    func runResponder(_ connection: NetworkConnection<QUIC>, pendingKey: MeshLinkKey) async {
        do {
            try await connection.inboundStreams { stream in
                guard stream.streamID == Self.controlStreamID else {
                    await self.serveTransferStream(stream, on: connection)
                    return
                }
                guard self.pendingInbound[pendingKey] != nil else { return }
                self.pendingInbound[pendingKey]?.stage = .readingHello
                await self.serveInbound(stream: stream, pendingKey: pendingKey, connection: connection)
            }
        } catch {
            guard !Task.isCancelled else { return }
            endPendingInbound(pendingKey, .connectionEnded)
        }
    }

    /// Reads the dial hello and, only if it resolves to a browsed peer the owner accepts and
    /// ``admitInbound(at:)`` gives it the slot, promotes the pending connection to a real tunnel.
    ///
    /// Every other outcome drops the pending connection whole: no channel is built and no handle is
    /// minted for an owner. That is the "no leakage" property, and it holds by construction —
    /// everything downstream needs a resolved ``PeerHandle`` this path does not have.
    ///
    /// The ruling is ``ruleOnHello(_:pendingKey:now:)``, synchronous from the moment the hello has
    /// been read, so nothing can change between the hello's arrival and its verdict.
    func serveInbound(
        stream: Network.QUIC.Stream<QUICStream>,
        pendingKey: MeshLinkKey,
        connection: NetworkConnection<QUIC>
    ) async {
        let hello = await readDialHello(from: stream)
        guard let admitted = ruleOnHello(hello, pendingKey: pendingKey, now: Date()) else { return }
        let key = admitted.key
        let channel = prepareChannel(for: key)
        tunnels[key] = Tunnel(peer: channel.peer, channel: channel, role: .responder, task: admitted.task)
        activate(key, stream: stream, connection: connection)
        do {
            try await receiveFrames(for: key, from: stream)
        } catch {
            guard !Task.isCancelled else { return }
            endTunnel(key, reason: "The inbound recipe-share connection ended: \(error.localizedDescription)")
        }
    }

    /// The ruling on what a pending connection's control stream yielded — `hello`, or nil when no
    /// readable hello came off it — at `now`, writing its outcome: the admission hands back the key
    /// and the task owning the connection; a refusal writes one `pair.quic.helloRefused` line naming
    /// its ``HelloRefusal`` and drops the connection.
    ///
    /// A connection no longer pending (reaped, or the radio stopped, while its hello was being read)
    /// was ended, and logged, by whatever dropped it, so it is left alone. Every ruling applies the
    /// deadline before its verdict, to every connection but the one it rules on, so a refusal's
    /// `pending` count names only connections that could still deliver, and the ruled connection is
    /// ruled on however long its read took: a hello that was read marks its connection
    /// ``InboundStage/helloDelivered`` BEFORE the deadline is applied, a stage the deadline never
    /// touches, and a read that yielded no hello spares its connection, which then gets its own
    /// ``HelloRefusal/unreadable`` refusal.
    func ruleOnHello(
        _ hello: ProximityPairDialHello?,
        pendingKey: MeshLinkKey,
        now: Date
    ) -> (key: MeshLinkKey, task: Task<Void, Never>)? {
        guard pendingInbound[pendingKey] != nil else { return nil }
        guard let hello else {
            expireStalledInbound(now: now, sparing: pendingKey)
            refuseHello(pendingKey, reason: .unreadable)
            return nil
        }
        pendingInbound[pendingKey]?.stage = .helloDelivered
        expireStalledInbound(now: now)
        switch adjudicateInbound(hello, pendingKey: pendingKey) {
        case .admitted(let key, let task):
            return (key, task)
        case .refused(let reason):
            refuseHello(pendingKey, reason: reason)
            return nil
        case .notPending:
            return nil
        }
    }

    /// The whole SYNCHRONOUS half of inbound adjudication, run with `pendingKey` excluded from
    /// the connecting window: check the pending entry, resolve the hello to a browsed peer the owner
    /// accepts, take that peer's tunnel slot, and hand back the task owning the connection — or the
    /// one ``HelloRefusal`` the chain stopped at.
    ///
    /// The pending entry is checked BEFORE ``admitInbound(at:)`` and removed after, so the one
    /// guard in the chain with an effect (it may close a tunnel) can never run for a connection
    /// that has already been dropped — which is also what refuses a SECOND hello on one connection.
    /// It neither logs a refusal nor drops the refused connection; ``ruleOnHello(_:pendingKey:now:)``
    /// does both.
    ///
    /// There is deliberately no suspension point between the set and the `defer`: see
    /// ``adjudicatingInbound`` for why one slot is then enough.
    func adjudicateInbound(_ hello: ProximityPairDialHello, pendingKey: MeshLinkKey) -> PairInboundVerdict {
        adjudicatingInbound = pendingKey
        defer { adjudicatingInbound = nil }
        guard pendingInbound[pendingKey] != nil else { return .notPending }
        let peer: PeerHandle
        switch resolution(of: hello) {
        case .success(let resolved): peer = resolved
        case .failure(let refusal): return .refused(refusal)
        }
        guard let key = identities.key(for: peer) else { return .refused(.unresolved) }
        if let refusal = inboundAdmission(at: key) { return .refused(refusal) }
        guard let owning = releasePendingInbound(pendingKey, .admitted) else { return .notPending }
        return .admitted(key: key, task: owning)
    }

    /// The owner-facing half of inbound resolution: the browsed peer the hello names, if the owner
    /// accepts it, or nil. See ``resolution(of:)``.
    func resolveInbound(_ hello: ProximityPairDialHello) -> PeerHandle? {
        guard case .success(let peer) = resolution(of: hello) else { return nil }
        return peer
    }

    /// The owner-facing half of inbound resolution, with the refusal it ends in: refuse our OWN
    /// session id, then ask the owner's resolver for the browsed peer that id names
    /// (``HelloRefusal/unresolved``), then ask the owner's admission gate
    /// (``HelloRefusal/ownerRefused``).
    ///
    /// Both hooks fail closed, and the self-dial refusal is this radio's own: a session id we are
    /// advertising can only reach us from an echo of our own registration or from a replay, and
    /// neither is a peer.
    func resolution(of hello: ProximityPairDialHello) -> Result<PeerHandle, HelloRefusal> {
        guard hello.sessionID != posture?.sessionID,
              let peer = resolveDialer?(hello.sessionID) else { return .failure(.unresolved) }
        guard shouldAcceptDialer?(peer) == true else { return .failure(.ownerRefused) }
        return .success(peer)
    }

    /// Whether an inbound connection that resolved to `key` may take that key's one tunnel slot,
    /// closing whatever it displaces. See ``inboundAdmission(at:)``.
    func admitInbound(at key: MeshLinkKey) -> Bool {
        inboundAdmission(at: key) == nil
    }

    /// Whether an inbound connection that resolved to `key` may take that key's one tunnel slot,
    /// closing whatever it displaces — nil to admit it, or the refusal — the glare resolution the
    /// type's ## Glare section describes.
    ///
    /// With no tunnel under `key`, the one-tunnel floor decides: a tunnel to another device refuses it
    /// (``HelloRefusal/tunnelHeld``). With one, the verdict is the mesh's ``MeshTunnelConvergence``,
    /// computed over the two advertised **instance names** in place of the mesh's two session ids.
    /// They are the same shape of value — a random token each side publishes and the other browses —
    /// and they are the only pair of facts both devices hold and agree on here, because this radio
    /// runs no signed channel introduction and so has no verified identity to rank at this point.
    ///
    /// `.keepEstablished` drops the arriving connection and disturbs nothing
    /// (``HelloRefusal/keptEstablished``); `.keepIncoming` (and the unrepresentable `.keepBoth`) ends
    /// the held tunnel with the owner TOLD, which is load-bearing rather than incidental: the owner's
    /// channel-ready gate answers "already connected" for a device it still holds a record for, so a
    /// yield that stayed quiet would hand the fresh channel to an owner that dropped it and leave a
    /// coordinator waiting on a dead connection. Refuses when either name is missing, keeping the
    /// established tunnel, which is the fail-closed direction.
    func inboundAdmission(at key: MeshLinkKey) -> HelloRefusal? {
        guard let established = tunnels[key] else {
            return tunnels.count < Self.maxTunnels ? nil : .tunnelHeld
        }
        guard let localName = posture?.instanceName,
              let peerName = browsedRecords[key]?.instanceName else { return .keptEstablished }
        let verdict = MeshTunnelConvergence.resolve(
            incomingRole: .responder,
            establishedRole: established.role,
            localSessionID: localName,
            peerSessionID: peerName
        )
        guard verdict != .keepEstablished else {
            auditRedundantTunnelClosed(key, kept: "established")
            return .keptEstablished
        }
        endTunnel(key, reason: Self.redundantTunnelCloseReason)
        auditRedundantTunnelClosed(key, kept: "incoming")
        return nil
    }

    /// The one audit line for a collapsed duplicate, naming the peer by ``peerLabel(for:)`` and
    /// which half survived.
    func auditRedundantTunnelClosed(_ key: MeshLinkKey, kept: String) {
        ProximityAudit.log(
            "pair.quic.redundantTunnelClosed",
            context: ["peer": peerLabel(for: key), "kept": kept]
        )
    }

    /// Refuses a pending connection's hello: its `pair.quic.helloRefused` line, then the drop. A
    /// connection no longer pending was already ended, and logged, by whatever dropped it.
    func refuseHello(_ pendingKey: MeshLinkKey, reason: HelloRefusal) {
        guard pendingInbound[pendingKey] != nil else { return }
        auditHelloRefused(pendingKey, reason: reason)
        endPendingInbound(pendingKey, .refused)
    }

    /// The one audit line for an inbound connection refused at the hello. Named by the PENDING
    /// key — a connection id, not a browsed endpoint — because a refused dialer is by definition
    /// one this radio never resolved to a peer.
    ///
    /// `reason` is the ``HelloRefusal`` the ruling stopped at, and `pending` how many inbound
    /// connections were pending as it was refused, this one included: a refusal beside a second
    /// pending connection reads `pending=2`, and that connection's own lines say what it was.
    func auditHelloRefused(_ pendingKey: MeshLinkKey, reason: HelloRefusal) {
        ProximityAudit.log(
            "pair.quic.helloRefused",
            context: [
                "connection": peerLabel(for: pendingKey),
                "reason": reason.rawValue,
                "pending": String(pendingInbound.count),
                "radio": auditArea
            ]
        )
    }

    /// Reads exactly one length-framed ``ProximityPairDialHello``, or nil for anything else.
    ///
    /// The frame's own ceiling is ``ProximityPairDialHello/maxEncodedBytes``, which is far below
    /// ``maxInboundWireBytes``: a first frame the size of a payload is not a hello, and refusing it
    /// here is what keeps an unresolved connection from ever allocating one.
    func readDialHello(from stream: Network.QUIC.Stream<QUICStream>) async -> ProximityPairDialHello? {
        do {
            let header = try await stream.receive(exactly: NetworkMeshWire.headerByteCount).content
            let length = try NetworkMeshWire.payloadLength(
                from: header,
                ceiling: ProximityPairDialHello.maxEncodedBytes
            )
            let payload = try await stream.receive(exactly: length).content
            return ProximityPairDialHello.decoded(payload)
        } catch {
            return nil
        }
    }

    /// Takes a connection out of the pending map with its one `pair.quic.pendingEnded` line — the
    /// connection, why (``PendingEnd``), the stage it had reached (``InboundStage``) and how many stay
    /// pending — and hands back the task that owns it, or nil when it was not pending, writing nothing.
    @discardableResult
    func releasePendingInbound(_ key: MeshLinkKey, _ end: PendingEnd) -> Task<Void, Never>? {
        guard let pending = pendingInbound.removeValue(forKey: key) else { return nil }
        ProximityAudit.log(
            "pair.quic.pendingEnded",
            context: [
                "connection": peerLabel(for: key),
                "reason": end.rawValue,
                "stage": pending.stage.rawValue,
                "pending": String(pendingInbound.count)
            ]
        )
        return pending.task
    }

    /// Drops a pending inbound connection with its `pair.quic.pendingEnded` line, cancelling the
    /// task that owns it. Idempotent and silent for a connection no longer pending, and safe to call
    /// from inside that task — cancelling itself is how the connection is closed.
    func endPendingInbound(_ key: MeshLinkKey, _ end: PendingEnd) {
        releasePendingInbound(key, end)?.cancel()
    }

    /// Drops every pending inbound connection, in key order, each with its line. Bounded by
    /// ``maxPendingInbound``.
    func endEveryPendingInbound(_ end: PendingEnd) {
        // R2: bounded by maxPendingInbound.
        for key in pendingInbound.keys.sorted(by: { $0.rawValue < $1.rawValue }) {
            endPendingInbound(key, end)
        }
    }

    /// Drops every pending inbound connection that has gone more than ``helloDeadlineSeconds`` since
    /// it was booked without delivering a readable hello, each as ``PendingEnd/helloDeadline``, except
    /// `ruled`: the connection a ruling on no readable hello is about to refuse, which that refusal ends.
    ///
    /// `now` is the instant the calling event read — an arrival's or a ruling's — so the radio owns no
    /// clock and a test hands in its own. Bounded by ``maxPendingInbound``.
    func expireStalledInbound(now: Date, sparing ruled: MeshLinkKey? = nil) {
        let stalled = pendingInbound.filter {
            $0.key != ruled && $0.value.stage != .helloDelivered
                && now.timeIntervalSince($0.value.bookedAt) > Self.helloDeadlineSeconds
        }
        // R2: bounded by maxPendingInbound.
        for key in stalled.keys.sorted(by: { $0.rawValue < $1.rawValue }) {
            endPendingInbound(key, .helloDeadline)
        }
    }

    /// Records the control stream and the connection, then hands the channel to the owner.
    ///
    /// The connection is recorded HERE and nowhere else, which is what makes "a transfer stream
    /// can never carry a frame from a connection this radio has not admitted" structural: a stream
    /// arriving on an unadmitted connection resolves to no tunnel in
    /// ``serveTransferStream(_:on:)`` and is refused before a byte is read.
    ///
    /// Its `pair.quic.connected` line names how many tunnels are live and the kind of interface the
    /// connection runs over (``PairTunnelInterface``), read off the connection's current path.
    func activate(
        _ key: MeshLinkKey,
        stream: Network.QUIC.Stream<QUICStream>,
        connection: NetworkConnection<QUIC>
    ) {
        guard var tunnel = tunnels[key] else { return }
        tunnel.controlStream = stream
        tunnel.connection = connection
        tunnels[key] = tunnel
        let interface = PairTunnelInterface(connection.currentPath?.availableInterfaces.first?.type)
        ProximityAudit.log(
            "pair.quic.connected",
            context: ["tunnels": String(tunnels.count), "interface": interface.rawValue, "radio": auditArea]
        )
        onPeerChannelReady?(tunnel.channel)
    }

    /// Reads length-framed app frames off a control stream and routes them to the channel.
    func receiveFrames(for key: MeshLinkKey, from stream: Network.QUIC.Stream<QUICStream>) async throws {
        for _ in 0..<Self.maxInboundFramesPerConnection {
            guard !Task.isCancelled, tunnels[key] != nil else { return }
            let header = try await stream.receive(exactly: NetworkMeshWire.headerByteCount).content
            let length = try NetworkMeshWire.payloadLength(from: header, ceiling: Self.maxInboundWireBytes)
            let payload = try await stream.receive(exactly: length).content
            tunnels[key]?.channel.receive(payload, at: Date())
        }
        throw MeshTransportError.frameBudgetSpent
    }

    /// Ends a tunnel, telling the channel either way and the owner unless it asked for the end.
    func endTunnel(_ key: MeshLinkKey, reason: String, notifyOwner: Bool = true) {
        guard let tunnel = tunnels.removeValue(forKey: key) else { return }
        tunnel.cancelTasks()
        logger.notice(
            "recipe tunnel ended for \(self.peerLabel(for: key), privacy: .public): \(reason, privacy: .public)"
        )
        tunnel.channel.notifyDisconnected(reason: reason)
        guard notifyOwner else { return }
        onPeerDisconnected?(tunnel.peer, reason)
    }
}

// MARK: - Inbound verdicts

/// What one adjudication decided about a pending inbound connection's dial hello.
private enum PairInboundVerdict {

    /// Admitted under `key`; `task` owns the connection and is the tunnel's now.
    case admitted(key: MeshLinkKey, task: Task<Void, Never>)

    /// Refused, for the reason given.
    case refused(NetworkPairSession.HelloRefusal)

    /// The connection is no longer pending: whatever dropped it ended it and wrote its line.
    case notPending
}

// MARK: - Per-transfer streams

/// One claimed outbound recipe transfer: the budget slot it holds and the connection its stream is
/// opened on.
///
/// The two are claimed together and released together, so a slot cannot be taken for a tunnel whose
/// connection has already gone.
private struct PairTransferClaim {

    /// The budget slot this transfer holds, released when it finishes however it finishes.
    let id: MeshTransferID

    /// The connection to open this transfer's stream on.
    let connection: NetworkConnection<QUIC>
}

private extension NetworkPairSession {

    /// Claims a transfer stream for one outbound frame, or answers nil to send it on the control
    /// stream.
    ///
    /// Both answers mean the same thing to the caller — a recipe under
    /// ``MeshTransferStreamTable/bulkFloorBytes`` and a recipe that arrived while the direction was
    /// full both ride the control stream — which is why they are one value.
    func claimTransferStream(_ key: MeshLinkKey, byteCount: Int) -> PairTransferClaim? {
        guard var tunnel = tunnels[key], let connection = tunnel.connection,
              let id = tunnel.transfers.openOutbound(reliableByteCount: byteCount) else { return nil }
        tunnels[key] = tunnel
        return PairTransferClaim(id: id, connection: connection)
    }

    /// Writes one length-framed payload on a stream of its own and waits for the peer's ack.
    ///
    /// **The ack is not a protocol feature, it is what keeps the stream open.** A
    /// `Network.QUIC.Stream`'s lifetime is its Swift object's: returning the moment the last write
    /// returns releases the stream, and a peer that had not finished reading sees it reset. Reading
    /// one byte back is the shortest thing that holds the object until the payload has landed — and
    /// it turns a peer that vanished mid-share into a thrown send, which the owner already renders
    /// as "Could not send that recipe."
    func sendOverTransferStream(
        _ payload: Data,
        key: MeshLinkKey,
        claim: PairTransferClaim
    ) async throws {
        defer { tunnels[key]?.transfers.closeOutbound(claim.id) }
        do {
            let stream = try await claim.connection.openStream()
            try await stream.send(NetworkMeshWire.header(for: payload.count))
            try await stream.send(payload, endOfStream: true)
            _ = try await stream.receive(exactly: MeshTransferStreamTable.ack.count)
            noteTransfer("sent", bytes: payload.count, key: key)
        } catch {
            noteTransfer("failed", bytes: payload.count, key: key)
            throw PeerTransportError.sendFailed(reason: error.localizedDescription)
        }
    }

    /// Starts the dialing side's inbound-stream acceptor.
    ///
    /// It exists because that side has none: it opens its own control stream, so every stream
    /// arriving *at* it is a per-transfer stream and there is nothing to disambiguate. The
    /// listening side needs no equivalent — its `inboundStreams` acceptor is already running and
    /// routes past the control stream itself.
    func startTransferAcceptor(on connection: NetworkConnection<QUIC>, key: MeshLinkKey) {
        guard var tunnel = tunnels[key], tunnel.transferAcceptorTask == nil else { return }
        tunnel.transferAcceptorTask = Task { @MainActor [weak self] in
            await self?.acceptTransferStreams(on: connection, key: key)
        }
        tunnels[key] = tunnel
    }

    /// Serves every stream the peer opens after the control stream.
    func acceptTransferStreams(on connection: NetworkConnection<QUIC>, key: MeshLinkKey) async {
        do {
            try await connection.inboundStreams { stream in
                await self.serveTransferStream(stream, on: connection)
            }
        } catch {
            guard !Task.isCancelled else { return }
            logger.debug(
                "recipe transfer acceptor ended for \(self.peerLabel(for: key), privacy: .public)"
            )
        }
    }

    /// Reads one whole transfer, hands it to the peer's channel as a single frame, and acks it.
    ///
    /// **Nothing crosses from a connection this radio has not admitted, structurally.** A tunnel
    /// records its connection only at ``activate(_:stream:connection:)``, which is only ever
    /// reached once the dial hello resolved to a browsed peer the owner accepted — so a stream
    /// opened by an unresolved connection resolves to no tunnel here, is refused, and never reaches
    /// a channel or a decoder. (Identity itself is decided a layer up, by the coordinator's sealed
    /// introduction; this is admission, not authentication.)
    ///
    /// A refused or failed transfer is dropped rather than fatal, and the stream goes back un-acked
    /// so the sender's write fails loudly. Neither branch touches the tunnel: never disconnect at
    /// this layer, or one malformed transfer could end a pairing mid-share.
    func serveTransferStream(
        _ stream: Network.QUIC.Stream<QUICStream>,
        on connection: NetworkConnection<QUIC>
    ) async {
        guard let key = tunnelKey(for: connection), let id = claimInboundTransfer(key) else {
            ProximityAudit.log("pair.quic.transferStreamRefused", context: [:])
            return
        }
        defer { tunnels[key]?.transfers.closeInbound(id) }
        do {
            let header = try await stream.receive(exactly: NetworkMeshWire.headerByteCount).content
            let length = try NetworkMeshWire.payloadLength(from: header, ceiling: Self.maxInboundWireBytes)
            let payload = try await stream.receive(exactly: length).content
            tunnels[key]?.channel.receive(payload, at: Date())
            noteTransfer("received", bytes: length, key: key)
            try await stream.send(MeshTransferStreamTable.ack, endOfStream: true)
        } catch {
            ProximityAudit.log("pair.quic.transferStreamFailed", context: [:])
        }
    }

    /// Takes one inbound transfer slot on a tunnel, or answers nil when the peer already holds
    /// ``MeshTransferStreamTable/maxConcurrentInbound``.
    func claimInboundTransfer(_ key: MeshLinkKey) -> MeshTransferID? {
        guard var tunnel = tunnels[key], let id = tunnel.transfers.openInbound() else { return nil }
        tunnels[key] = tunnel
        return id
    }

    /// The tunnel a connection belongs to, by object identity. Bounded by ``maxTunnels``.
    func tunnelKey(for connection: NetworkConnection<QUIC>) -> MeshLinkKey? {
        for candidate in tunnels.keys.sorted(by: { $0.rawValue < $1.rawValue })
        where tunnels[candidate]?.connection === connection {
            return candidate
        }
        return nil
    }

    /// Records one transfer crossing: the verb, the payload size, and the opaque peer label. Byte
    /// counts only — no payload, no recipe title, no peer name.
    func noteTransfer(_ verb: String, bytes: Int, key: MeshLinkKey) {
        ProximityAudit.log(
            "pair.quic.transferStream",
            context: ["verb": verb, "bytes": String(bytes), "peer": peerLabel(for: key)]
        )
    }
}
