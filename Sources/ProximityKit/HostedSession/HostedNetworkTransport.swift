// HostedNetworkTransport.swift
// ProximityKit/HostedSession
//
// The hosted session's radio: a QUIC listener or browse over Bonjour, on the family's hosted-session
// service type and ALPN and the parameters every other radio of this package uses, so it is local only
// (cellular is refused) and works over peer-to-peer Wi-Fi where there is any. The one file of the
// folder that names Network.framework's local-link API; `Scripts/local-link-scan.py` holds it to that.

import Foundation
import Network

// MARK: - HostedNetworkTransport

/// The radio of one hosted or guest session.
final class HostedNetworkTransport: HostedTransport {

    /// The most listings one browse keeps.
    static let maximumSightings = 32

    private let serviceType: String
    private let alpn: String
    private let commonName: String
    /// What the browse saw last, by its own names, for a dial to look up.
    private var endpoints: [String: Bonjour.Endpoint] = [:]

    /// The radio `hosted` names, its certificates under the family's common name.
    init(_ hosted: ProximityNamespace.HostedSession, commonName: String) {
        self.serviceType = hosted.radio.serviceType
        self.alpn = hosted.radio.alpn
        self.commonName = commonName
    }

    func listen(
        as listing: HostedListing,
        onConnection: @escaping @MainActor @Sendable (any HostedConnection) -> Void,
        onChange: @escaping @MainActor @Sendable (HostedActivityChange) -> Void
    ) throws -> any HostedActivity {
        let listener = HostedNetworkListener(
            listing: listing, serviceType: serviceType, alpn: alpn, commonName: commonName,
            onConnection: onConnection, onChange: onChange
        )
        try listener.startListener()
        return listener
    }

    func browse(
        onSightings: @escaping @MainActor @Sendable ([HostedSighting]) -> Void,
        onChange: @escaping @MainActor @Sendable (HostedActivityChange) -> Void
    ) -> any HostedActivity {
        endpoints = [:]
        let browse = HostedNetworkBrowse(serviceType: serviceType, alpn: alpn, onChange: onChange) { [weak self] found in
            onSightings(self?.sightings(of: found) ?? [])
        }
        browse.start()
        return browse
    }

    func dial(_ sighting: HostedSighting) throws -> any HostedConnection {
        guard let endpoint = endpoints[sighting.endpointID] else { throw ProximityHostedError.listingGone }
        let connection = NetworkConnection(to: endpoint, using: ProximityQUICParameters.connection(alpn: alpn))
        return HostedNetworkConnection(connection: connection.start())
    }

    /// The listings among `found`, and the endpoints a dial will need. Anything else is dropped unread.
    private func sightings(of found: [Bonjour.Endpoint]) -> [HostedSighting] {
        endpoints = [:]
        // R2: bounded by `maximumSightings`.
        return found.prefix(Self.maximumSightings).compactMap { endpoint in
            guard let listing = HostedListing(fields: endpoint.txtRecord.dictionary) else { return nil }
            endpoints[endpoint.id] = endpoint
            return HostedSighting(
                endpointID: endpoint.id, listing: listing,
                interfaces: endpoint.result.interfaces.map(HostedInterfaceName.describe)
            )
        }
    }
}

// MARK: - HostedNetworkListener

/// One listing on the air. Stopping it is the only way to withdraw the listing.
final class HostedNetworkListener: HostedActivity {

    private let listing: HostedListing
    private let serviceType: String
    private let alpn: String
    private let commonName: String
    private let onConnection: @MainActor @Sendable (any HostedConnection) -> Void
    private let onChange: @MainActor @Sendable (HostedActivityChange) -> Void
    private var listenerTask: Task<Void, Never>?
    private var isStopped = false

    /// A listener that is not up yet.
    init(
        listing: HostedListing, serviceType: String, alpn: String, commonName: String,
        onConnection: @escaping @MainActor @Sendable (any HostedConnection) -> Void,
        onChange: @escaping @MainActor @Sendable (HostedActivityChange) -> Void
    ) {
        self.listing = listing
        self.serviceType = serviceType
        self.alpn = alpn
        self.commonName = commonName
        self.onConnection = onConnection
        self.onChange = onChange
    }

    deinit { listenerTask?.cancel() }

    /// Brings the listener up under a fresh instance name and certificate.
    func startListener() throws {
        guard listenerTask == nil, !isStopped else { return }
        let listener = try NetworkListener(
            for: .bonjour(name: Self.instanceName(), type: serviceType, txtRecord: NWTXTRecord(listing.fields)),
            using: ProximityQUICParameters.listener(
                alpn: alpn, identity: EphemeralMeshTLSIdentity.mint(commonName: commonName).identity
            )
        ).newConnectionLimit(ProximityQUICParameters.listenerNewConnectionLimit)
        listener.onStateUpdate { [weak self] _, state in
            Task { @MainActor in self?.stateChanged(state) }
        }
        listener.onServiceRegistrationUpdate { [weak self] _, change in
            Task { @MainActor in self?.registrationChanged(change) }
        }
        listenerTask = Task { @MainActor [weak self, listener] in
            do {
                try await listener.run { connection in
                    self?.onConnection(HostedNetworkConnection(connection: connection))
                }
                self?.ended("the listener returned")
            } catch {
                self?.ended("the listener stopped: \(error)")
            }
        }
    }

    func stop() {
        isStopped = true
        listenerTask?.cancel()
        listenerTask = nil
    }

    /// Says once that the listener died. A stop is not a death.
    private func ended(_ reason: String) {
        guard !isStopped else { return }
        stop()
        onChange(.ended(reason))
    }

    private func stateChanged(_ state: NetworkListener<QUIC>.State) {
        guard !isStopped else { return }
        switch state {
        case .waiting(let error): onChange(.waiting("\(error)"))
        case .failed(let error): ended("the listener failed: \(error)")
        case .cancelled: ended("the listener was cancelled")
        case .setup, .ready: break
        @unknown default: break
        }
    }

    /// The listing is on the air only once it is registered, so that is what counts as ready; a
    /// registration taken away from under a running listener leaves it unreachable, which is a death.
    private func registrationChanged(_ change: NetworkListener<QUIC>.ServiceRegistrationChange) {
        guard !isStopped else { return }
        switch change {
        case .add: onChange(.ready)
        case .remove: ended("the listing was taken off the air")
        @unknown default: break
        }
    }

    /// A Bonjour instance name that means nothing: 16 random hex characters.
    private static func instanceName() -> String {
        String(UUID().uuidString.replacingOccurrences(of: "-", with: "").prefix(16)).lowercased()
    }
}

// MARK: - HostedNetworkBrowse

/// One browse for the family's hosted sessions.
final class HostedNetworkBrowse: HostedActivity {

    private let serviceType: String
    private let alpn: String
    private let onChange: @MainActor @Sendable (HostedActivityChange) -> Void
    private let onFound: @MainActor @Sendable ([Bonjour.Endpoint]) -> Void
    private var browserTask: Task<Void, Never>?
    private var isStopped = false

    /// A browse that is not up yet.
    init(
        serviceType: String, alpn: String,
        onChange: @escaping @MainActor @Sendable (HostedActivityChange) -> Void,
        onFound: @escaping @MainActor @Sendable ([Bonjour.Endpoint]) -> Void
    ) {
        self.serviceType = serviceType
        self.alpn = alpn
        self.onChange = onChange
        self.onFound = onFound
    }

    deinit { browserTask?.cancel() }

    /// Starts browsing.
    func start() {
        guard browserTask == nil, !isStopped else { return }
        let browser = NetworkBrowser(
            for: .bonjour(serviceType, includeTxtRecord: true),
            using: ProximityQUICParameters.connection(alpn: alpn).parameters
        )
        browser.onStateUpdate { [weak self] _, state in
            Task { @MainActor in self?.stateChanged(state) }
        }
        browserTask = Task { @MainActor [weak self, browser] in
            do {
                try await browser.run { endpoints in
                    self?.found(endpoints)
                }
                self?.ended("the browse returned")
            } catch {
                self?.ended("the browse stopped: \(error)")
            }
        }
    }

    func stop() {
        isStopped = true
        browserTask?.cancel()
        browserTask = nil
    }

    private func found(_ endpoints: [Bonjour.Endpoint]) {
        guard !isStopped else { return }
        onFound(endpoints)
    }

    /// Says once that the browse died. A stop is not a death.
    private func ended(_ reason: String) {
        guard !isStopped else { return }
        stop()
        onChange(.ended(reason))
    }

    private func stateChanged(_ state: NetworkBrowser<Bonjour>.State) {
        guard !isStopped else { return }
        switch state {
        case .ready: onChange(.ready)
        case .waiting(let error): onChange(.waiting("\(error)"))
        case .failed(let error): ended("the browse failed: \(error)")
        case .setup, .cancelled: break
        @unknown default: break
        }
    }
}

// MARK: - HostedNetworkConnection

/// One QUIC connection. Letting go of the last reference closes it: the framework has no other way.
nonisolated struct HostedNetworkConnection: HostedConnection {
    /// The framework's connection.
    let connection: NetworkConnection<QUIC>

    var interfaces: [String] {
        (connection.currentPath?.availableInterfaces ?? []).map(HostedInterfaceName.describe)
    }

    func openStream() async throws -> any HostedByteStream {
        HostedNetworkStream(stream: try await connection.openStream())
    }

    func serveStreams(_ handler: @escaping @MainActor @Sendable (any HostedByteStream) async -> Void) async throws {
        try await connection.inboundStreams { stream in
            await handler(HostedNetworkStream(stream: stream))
        }
    }

    func watch(_ onClosed: @escaping @MainActor @Sendable (String) -> Void) {
        connection.onStateUpdate { _, state in
            switch state {
            case .failed(let error): Task { @MainActor in onClosed("the connection failed: \(error)") }
            case .cancelled: Task { @MainActor in onClosed("the connection closed") }
            case .setup, .waiting, .preparing, .ready: break
            @unknown default: break
            }
        }
    }
}

// MARK: - HostedNetworkStream

/// One QUIC stream.
nonisolated struct HostedNetworkStream: HostedByteStream {
    /// The framework's stream.
    let stream: Network.QUIC.Stream<QUICStream>

    var streamID: UInt64 { stream.streamID }

    func send(_ data: Data, isLast: Bool) async throws {
        try await stream.send(data, endOfStream: isLast)
    }

    func receive(upTo limit: Int) async throws -> Data {
        try await stream.receive(atLeast: 1, atMost: limit).content
    }
}

// MARK: - HostedInterfaceName

/// An interface in words, for a log or a test screen.
nonisolated enum HostedInterfaceName {
    /// `name(kind)`: `awdl0(wifi)`, `en0(wifi)`, `en2(wired)`.
    static func describe(_ interface: NWInterface) -> String {
        let kind = switch interface.type {
        case .wifi: "wifi"
        case .cellular: "cellular"
        case .wiredEthernet: "wired"
        case .loopback: "loopback"
        case .other: "other"
        @unknown default: "unknown"
        }
        return "\(interface.name)(\(kind))"
    }
}
