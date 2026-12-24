// FakeHostedAir.swift
// ProximityKitTests
//
// A room without a radio: hosts list in it, guests browse and dial in it, and a cell can take a listing
// off it, end a listener, cut a connection or make it go quiet. A send that is waiting when its connection
// is cut never comes back, as Network.framework's does not.

import Foundation
@testable import ProximityKit
import Synchronization

/// The shared room.
@MainActor final class FakeHostedAir {

    /// One listing in the room.
    final class Listing: HostedRadioRun {
        /// The radio's own name for it.
        let endpointID = "fake-\(UUID().uuidString)"
        /// Its fields.
        let listing: HostedListing
        /// Whether a dial still reaches it.
        private(set) var isAlive = true
        /// Whether a browse still shows it.
        var isShown = true
        /// Where its connections go.
        let onConnection: @MainActor @Sendable (any HostedConnection) -> Void
        /// Where its state goes.
        let onChange: @MainActor @Sendable (HostedRadioChange) -> Void
        private weak var air: FakeHostedAir?

        init(
            _ listing: HostedListing, in air: FakeHostedAir,
            onConnection: @escaping @MainActor @Sendable (any HostedConnection) -> Void,
            onChange: @escaping @MainActor @Sendable (HostedRadioChange) -> Void
        ) {
            self.listing = listing
            self.air = air
            self.onConnection = onConnection
            self.onChange = onChange
        }

        func stop() {
            isAlive = false
            guard let air, !air.keepsStaleListings else { return }
            isShown = false
            air.publish()
        }
    }

    /// One browse in the room.
    final class Browse: HostedRadioRun {
        /// Whether it still runs.
        private(set) var isRunning = true
        /// Where what it sees goes.
        let onSightings: @MainActor @Sendable ([HostedSighting]) -> Void
        /// Where its state goes.
        let onChange: @MainActor @Sendable (HostedRadioChange) -> Void

        init(
            onSightings: @escaping @MainActor @Sendable ([HostedSighting]) -> Void,
            onChange: @escaping @MainActor @Sendable (HostedRadioChange) -> Void
        ) {
            self.onSightings = onSightings
            self.onChange = onChange
        }

        func stop() { isRunning = false }
    }

    /// Everything ever listed, in order.
    private(set) var listings: [Listing] = []
    /// Everything that ever browsed, in order.
    private(set) var browses: [Browse] = []
    /// Every connection ever made, in order.
    private(set) var cables: [FakeHostedCable] = []
    /// Whether a stopped listing stays in the browses until ``forgetStaleListings()``.
    var keepsStaleListings = false
    /// The listing each dial was for, in order.
    private(set) var dialed: [String] = []
    /// Whether every new connection starts with its sends held on both sides.
    var holdsNewCables = false
    /// Prepares each new connection, given how many were made before it, before the host hears of it.
    var onDial: ((FakeHostedCable, Int) -> Void)?
    /// Whether every new listener fails to start.
    var refusesListeners = false

    /// The listing on the air now, if any.
    var live: Listing? { listings.last { $0.isAlive } }
    /// How many browses run.
    var runningBrowses: Int { browses.filter(\.isRunning).count }

    /// Ends the live listener as the system does while an app is away.
    func killListener() {
        guard let live else { return }
        live.stop()
        live.onChange(.ended("DefunctConnection"))
    }

    /// Ends every running browse as the system does while an app is away.
    func killBrowses() {
        let running = browses.filter(\.isRunning)
        for browse in running {
            browse.stop()
            browse.onChange(.ended("DefunctConnection"))
        }
    }

    /// Takes every dead listing out of the browses.
    func forgetStaleListings() {
        for listing in listings where !listing.isAlive { listing.isShown = false }
        publish()
    }

    /// Lists `fields` as a stranger would, answering nobody unless `onConnection` does.
    @discardableResult
    func plant(
        _ listing: HostedListing,
        onConnection: @escaping @MainActor @Sendable (any HostedConnection) -> Void = { _ in }
    ) -> Listing {
        let planted = Listing(listing, in: self, onConnection: onConnection, onChange: { _ in })
        listings.append(planted)
        publish()
        return planted
    }

    /// Tells every browse what is listed.
    func publish() {
        let seen = listings.filter(\.isShown).map {
            HostedSighting(endpointID: $0.endpointID, listing: $0.listing, interfaces: ["fake0(wifi)"])
        }
        for browse in browses where browse.isRunning {
            Task { if browse.isRunning { browse.onSightings(seen) } }
        }
    }

    /// Lists for a radio.
    func add(_ listing: Listing) throws {
        guard !refusesListeners else { throw ProximityHostedError.radio("the listener is refused") }
        listings.append(listing)
        Task { if listing.isAlive { listing.onChange(.ready) } }
        publish()
    }

    /// Browses for a radio.
    func add(_ browse: Browse) {
        browses.append(browse)
        publish()
    }

    /// Connects a dial to the listing it is for. A dial to a dead one hangs, as a real one does.
    func dial(_ endpointID: String) -> any HostedConnection {
        let cable = FakeHostedCable()
        cables.append(cable)
        dialed.append(endpointID)
        if holdsNewCables { cable.held = [.guest, .host] }
        onDial?(cable, cables.count - 1)
        if let target = listings.first(where: { $0.endpointID == endpointID }), target.isAlive {
            target.onConnection(cable.hostEnd)
        } else {
            cable.isDead = true
        }
        return cable.guestEnd
    }
}

/// One device's radio in the room.
@MainActor final class FakeHostedRadio: HostedTransport {
    private let air: FakeHostedAir

    init(_ air: FakeHostedAir) { self.air = air }

    func listen(
        as listing: HostedListing,
        onConnection: @escaping @MainActor @Sendable (any HostedConnection) -> Void,
        onChange: @escaping @MainActor @Sendable (HostedRadioChange) -> Void
    ) throws -> any HostedRadioRun {
        let listing = FakeHostedAir.Listing(listing, in: air, onConnection: onConnection, onChange: onChange)
        try air.add(listing)
        return listing
    }

    func browse(
        onSightings: @escaping @MainActor @Sendable ([HostedSighting]) -> Void,
        onChange: @escaping @MainActor @Sendable (HostedRadioChange) -> Void
    ) -> any HostedRadioRun {
        let browse = FakeHostedAir.Browse(onSightings: onSightings, onChange: onChange)
        air.add(browse)
        return browse
    }

    func dial(_ sighting: HostedSighting) throws -> any HostedConnection {
        air.dial(sighting.endpointID)
    }
}

/// One connection: two ends, and the streams between them.
final class FakeHostedCable: Sendable {

    /// The two ends.
    enum Side: Hashable { case guest, host }

    /// What the cable knows.
    private struct State {
        /// Nobody is at the other end, and nothing comes back.
        var isDead = false
        /// The connection was cut: receives throw, and sends never return.
        var isCut = false
        /// One side let go of the connection: what was sent before still arrives, then receives throw.
        var isClosed = false
        /// The sides whose sends wait, for as long as they are in here, cancelled or not.
        var held: Set<Side> = []
        /// Bytes vanish in both directions.
        var isQuiet = false
        /// Whether the guest takes streams yet. One the host opens before that is lost, as it is on a real
        /// connection.
        var isGuestServing = false
        /// Streams each side opened and the other has not been handed yet.
        var opened: (forHost: [FakeHostedStream], forGuest: [FakeHostedStream]) = ([], [])
        /// The next stream number of each side.
        var next: (guest: UInt64, host: UInt64) = (0, 1)
        /// Told when the cable is cut.
        var watchers: [@MainActor @Sendable (String) -> Void] = []
    }

    private let state = Mutex(State())

    var isDead: Bool {
        get { state.withLock { $0.isDead } }
        set { state.withLock { $0.isDead = newValue } }
    }
    /// Whether the cable was cut.
    var isCut: Bool { state.withLock { $0.isCut } }
    /// The sides whose sends wait.
    var held: Set<Side> {
        get { state.withLock { $0.held } }
        set { state.withLock { $0.held = newValue } }
    }
    /// Whether a side let go.
    var isClosed: Bool { state.withLock { $0.isClosed } }
    /// Whether bytes vanish.
    var isQuiet: Bool {
        get { state.withLock { $0.isQuiet } }
        set { state.withLock { $0.isQuiet = newValue } }
    }

    var guestEnd: any HostedConnection { End(cable: self, isHost: false) }
    var hostEnd: any HostedConnection { End(cable: self, isHost: true) }

    /// Cuts the connection. With `isTold` both sides hear of it at once; else only silence tells them.
    @MainActor func cut(isTold: Bool = true) {
        let watchers = state.withLock { state in
            state.isCut = true
            return isTold ? state.watchers : []
        }
        for watcher in watchers { watcher("cut") }
    }

    /// One side of the cable.
    struct End: HostedConnection {
        let cable: FakeHostedCable
        let isHost: Bool

        var interfaces: [String] { ["fake0(wifi)"] }

        func openStream() async throws -> any HostedByteStream {
            while cable.isDead { try await Task.sleep(for: .milliseconds(5)) }
            return cable.state.withLock { state in
                let id = isHost ? state.next.host : state.next.guest
                if isHost { state.next.host += 4 } else { state.next.guest += 4 }
                let there = FakeHostedPipe(), back = FakeHostedPipe()
                let own = FakeHostedStream(streamID: id, side: isHost ? .host : .guest, cable: cable, outgoing: there, incoming: back)
                let other = FakeHostedStream(streamID: id, side: isHost ? .guest : .host, cable: cable, outgoing: back, incoming: there)
                if !isHost { state.opened.forHost.append(other) } else if state.isGuestServing { state.opened.forGuest.append(other) }
                return own
            }
        }

        func serveStreams(_ handler: @escaping @MainActor @Sendable (any HostedByteStream) async -> Void) async throws {
            if !isHost { cable.state.withLock { $0.isGuestServing = true } }
            // The task that serves the streams is what holds a connection, so its end closes it.
            defer { cable.state.withLock { $0.isClosed = true } }
            try await withThrowingTaskGroup(of: Void.self) { group in
                while !Task.isCancelled {
                    let arrived = cable.state.withLock { state in
                        let arrived = isHost ? state.opened.forHost : state.opened.forGuest
                        if isHost { state.opened.forHost = [] } else { state.opened.forGuest = [] }
                        return arrived
                    }
                    for stream in arrived { group.addTask { await handler(stream) } }
                    try await Task.sleep(for: .milliseconds(1))
                }
            }
        }

        func watch(_ onClosed: @escaping @MainActor @Sendable (String) -> Void) {
            cable.state.withLock { $0.watchers.append(onClosed) }
        }
    }
}

/// The bytes going one way on one stream.
final class FakeHostedPipe: Sendable {
    /// The most bytes that may wait unread before a send has to wait.
    static let window = 2 * 1_024 * 1_024 + 512 * 1_024
    private let state = Mutex<(bytes: Data, isOver: Bool)>((bytes: Data(), isOver: false))

    /// Takes `data` when there is room.
    func offer(_ data: Data, isLast: Bool) -> Bool {
        state.withLock { state in
            guard state.bytes.count < Self.window else { return false }
            state.bytes.append(data)
            state.isOver = isLast
            return true
        }
    }

    /// At most `limit` bytes; nil when none are here, empty at the end.
    func take(_ limit: Int) -> Data? {
        state.withLock { state in
            guard !state.bytes.isEmpty else { return state.isOver ? Data() : nil }
            let part = Data(state.bytes.prefix(limit))
            state.bytes = Data(state.bytes.dropFirst(limit))
            return part
        }
    }
}

/// One end of one stream.
struct FakeHostedStream: HostedByteStream {
    /// Sends that will never return, kept so nobody is told they leaked.
    private static let stuck = Mutex<[CheckedContinuation<Void, Never>]>([])
    let streamID: UInt64
    let side: FakeHostedCable.Side
    let cable: FakeHostedCable
    let outgoing: FakeHostedPipe
    let incoming: FakeHostedPipe

    /// How many sends are stuck for good.
    static var stuckSends: Int { stuck.withLock { $0.count } }

    func send(_ data: Data, isLast: Bool) async throws {
        // R2: ends when the test lets the side go on. A held send ignores a cancel, as a real one does.
        while cable.held.contains(side) {
            await withCheckedContinuation { waiting in
                DispatchQueue.global().asyncAfter(deadline: .now() + .milliseconds(2)) { waiting.resume() }
            }
        }
        // R2: ends when the task is cancelled, unless the cable is cut under it.
        while !Task.isCancelled || cable.isCut {
            if cable.isCut {
                await withCheckedContinuation { waiting in Self.stuck.withLock { $0.append(waiting) } }
            }
            if cable.isQuiet || outgoing.offer(data, isLast: isLast) { return }
            try await Task.sleep(for: .milliseconds(1))
        }
        throw CancellationError()
    }

    func receive(upTo limit: Int) async throws -> Data {
        // R2: ends when the task is cancelled.
        while !Task.isCancelled {
            guard !cable.isCut else { throw CocoaError(.fileReadUnknown) }
            if !cable.isQuiet, let part = incoming.take(limit) { return part }
            guard !cable.isClosed || cable.isQuiet else { throw CocoaError(.fileReadUnknown) }
            try await Task.sleep(for: .milliseconds(1))
        }
        throw CancellationError()
    }
}
