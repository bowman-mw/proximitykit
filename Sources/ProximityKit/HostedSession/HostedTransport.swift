// HostedTransport.swift
// ProximityKit/HostedSession
//
// What a hosted session asks of a radio, and how frames cross one of its streams. The sessions speak to
// these protocols alone, so every rule about dropping, returning and listening again runs in a test
// without a radio; `HostedNetworkTransport.swift` is the one that opens one.

import Foundation
import Synchronization

// MARK: - Streams and connections

/// One stream of a connection: bytes in order, both ways.
nonisolated protocol HostedByteStream: Sendable {
    /// The stream's number, the same on both sides.
    var streamID: UInt64 { get }
    /// Sends `data`; `isLast` ends this side of the stream. May never return once its connection drops.
    func send(_ data: Data, isLast: Bool) async throws
    /// At least one byte and at most `limit`. Throws at the end of the stream.
    func receive(upTo limit: Int) async throws -> Data
}

/// One connection between two devices.
nonisolated protocol HostedConnection: Sendable {
    /// The interfaces the connection may use now, as `name(kind)`.
    var interfaces: [String] { get }
    /// Opens a stream from this side.
    func openStream() async throws -> any HostedByteStream
    /// Hands `handler` every stream the other side opens, many at a time, until the task is cancelled.
    func serveStreams(_ handler: @escaping @MainActor @Sendable (any HostedByteStream) async -> Void) async throws
    /// Calls `onClosed` once, with a line for a log, when the connection fails or closes.
    func watch(_ onClosed: @escaping @MainActor @Sendable (String) -> Void)
}

// MARK: - HostedTransport

/// What a listener or a browse says about itself.
nonisolated enum HostedRadioChange: Equatable, Sendable {
    /// It is up.
    case ready
    /// It cannot work now and will keep trying; the text is for a log.
    case waiting(String)
    /// It is over and will not come back by itself; the text is for a log.
    case ended(String)
}

/// A listener or a browse that is running.
protocol HostedRadioRun: AnyObject {
    /// Stops it. A listener's listing goes with it; connections it accepted live on.
    func stop()
}

/// The radio a hosted session runs on.
protocol HostedTransport: AnyObject {
    /// Lists `listing` and hands over every connection that arrives.
    func listen(
        as listing: HostedListing,
        onConnection: @escaping @MainActor @Sendable (any HostedConnection) -> Void,
        onChange: @escaping @MainActor @Sendable (HostedRadioChange) -> Void
    ) throws -> any HostedRadioRun

    /// Browses, handing over everything listed now each time it changes.
    func browse(
        onSightings: @escaping @MainActor @Sendable ([HostedSighting]) -> Void,
        onChange: @escaping @MainActor @Sendable (HostedRadioChange) -> Void
    ) -> any HostedRadioRun

    /// Starts a connection to a listing the browse has seen.
    func dial(_ sighting: HostedSighting) throws -> any HostedConnection
}

// MARK: - HostedHeard

/// When the other side was last heard from: any byte, on any stream of the connection.
nonisolated final class HostedHeard: Sendable {
    private let last = Mutex(ContinuousClock.now)

    /// Bytes arrived, now unless a test says when.
    func note(at instant: ContinuousClock.Instant = .now) {
        last.withLock { $0 = instant }
    }

    /// How long nothing has arrived.
    var silence: Duration {
        ContinuousClock.now - last.withLock { $0 }
    }
}

// MARK: - HostedFraming

/// Frames on a stream: a four-byte length, checked against a ceiling before the frame is read.
nonisolated enum HostedFraming {

    /// The most bytes asked of a stream at a time, so a large frame counts as life while it arrives.
    static let readBytes = 64 * 1_024

    /// Sends one frame.
    static func send(_ frame: Data, on stream: any HostedByteStream, isLast: Bool = false) async throws {
        guard !frame.isEmpty else { throw MeshTransportError.invalidFrameLength }
        try await stream.send(NetworkMeshWire.header(for: frame.count) + frame, isLast: isLast)
    }

    /// Reads one frame of at most `ceiling` bytes.
    static func receive(from stream: any HostedByteStream, ceiling: Int, heard: HostedHeard? = nil) async throws -> Data {
        let header = try await receive(exactly: NetworkMeshWire.headerByteCount, from: stream, heard: heard)
        let length = try NetworkMeshWire.payloadLength(from: header, ceiling: ceiling)
        return try await receive(exactly: length, from: stream, heard: heard)
    }

    /// Exactly `count` bytes, noting life with every arrival.
    private static func receive(
        exactly count: Int, from stream: any HostedByteStream, heard: HostedHeard?
    ) async throws -> Data {
        var bytes = Data()
        // R2: every pass adds at least one byte, and `count` is under the caller's ceiling.
        while bytes.count < count {
            let part = try await stream.receive(upTo: min(count - bytes.count, readBytes))
            guard !part.isEmpty, part.count <= count - bytes.count else { throw MeshTransportError.invalidFrameLength }
            heard?.note()
            bytes.append(part)
        }
        return bytes
    }

    /// Reads one message of the join, before there is a key.
    static func receiveJoinMessage(from stream: any HostedByteStream) async throws -> HostedJoinMessage {
        try HostedJoinMessage(bytes: await receive(from: stream, ceiling: HostedJoinMessage.maximumBytes))
    }
}

// MARK: - HostedSealedStream

/// A stream with its two seals: what a file moves over. A value one task owns, so its counters move in
/// step with its frames.
nonisolated struct HostedSealedStream: Sendable {
    private let stream: any HostedByteStream
    private var sealing: HostedSeal
    private var opening: HostedSeal
    private let heard: HostedHeard

    /// A stream nothing was sealed on yet.
    init(_ stream: any HostedByteStream, seals: (seal: HostedSeal, open: HostedSeal), heard: HostedHeard) {
        self.stream = stream
        self.sealing = seals.seal
        self.opening = seals.open
        self.heard = heard
    }

    /// Seals and sends one frame.
    mutating func send(_ kind: HostedFrameKind, _ payload: Data = Data(), isLast: Bool = false) async throws {
        let frame = try sealing.seal(kind, payload)
        try await HostedFraming.send(frame, on: stream, isLast: isLast)
    }

    /// Reads and opens one frame whose contents are at most `ceiling` bytes.
    mutating func receive(ceiling: Int) async throws -> HostedFrame {
        guard ceiling >= 0 else { throw MeshTransportError.invalidFrameLength }
        let frame = try await HostedFraming.receive(
            from: stream, ceiling: ceiling + HostedSeal.overheadBytes, heard: heard
        )
        return try opening.open(frame)
    }
}
