// HostedLink.swift
// ProximityKit/HostedSession
//
// One joined connection, the same on both sides: the sealed control stream that carries messages, beats
// and the goodbye in order, the watch that notices when the other side has gone, and the door every
// later stream passes. It knows nothing of who may join or of what happens after it ends.

import Foundation

// MARK: - HostedLinkEnd

/// How a link ended.
nonisolated enum HostedLinkEnd: Equatable, Sendable {
    /// The other side said goodbye: the pair is over.
    case goodbye
    /// The connection went without a word; the text is for a log.
    case lost(String)
}

// MARK: - HostedLink

/// One joined connection.
final class HostedLink {

    /// The most frames that may wait to go: past it a message is refused, not queued.
    static let maximumWaitingFrames = 256
    /// How many more may wait when they are about files: an app's messages must not crowd out the word
    /// that a file is held or over.
    static let fileWordReserve = 64
    /// The most streams of the other side served at one time.
    static let maximumServedStreams = 16

    /// What the link runs over; nil once it is over, so a send that never returns keeps no connection.
    private(set) var connection: (any HostedConnection)?
    /// When the other side was last heard from.
    let heard = HostedHeard()
    /// Whether the link is still up.
    private(set) var isOpen = true
    /// Whether a sealed frame other than a goodbye has arrived since the link began, which proves the other
    /// side knows it is in and did not come only to leave.
    private(set) var hasHeardFrame = false
    /// Hands over an app message.
    var onMessage: ((Data) -> Void)?
    /// Hands over the other side's word that a file is over.
    var onFileStop: ((Data) -> Void)?
    /// Serves a stream the other side opened.
    var onStream: ((HostedSealedStream) async -> Void)?
    /// Says once how the link ended. Not called for an end this side asked for.
    var onEnd: ((HostedLinkEnd) -> Void)?

    private let control: any HostedByteStream
    private let keys: HostedConnectionKeys
    private let isHost: Bool
    private let controlCeiling: Int
    private let timing: HostedTiming
    private var sealing: HostedSeal
    private var opening: HostedSeal
    private var streams: HostedStreamBook
    private var servedStreams = 0
    private var waiting: [(kind: HostedFrameKind, payload: Data)] = []
    private var isLeaving = false
    private var pumpTask: Task<Void, Never>?
    private var beatTask: Task<Void, Never>?
    private var watchTask: Task<Void, Never>?
    /// The task the connection's streams are served in, which keeps it alive.
    private var servingTask: Task<Void, Never>?

    /// A link over a connection whose join is done.
    ///
    /// - Parameters:
    ///   - connection: The connection.
    ///   - control: The guest's first stream, which the join ran on.
    ///   - seals: The control stream's seals, already past the join's own sealed frames.
    ///   - streams: The streams whose keys were handed out so far.
    ///   - keys: The connection's keys.
    ///   - isHost: Which side this is.
    ///   - messageCeiling: The app's limit on a message.
    ///   - timing: ProximityKit's own waits.
    init(
        connection: any HostedConnection, control: any HostedByteStream,
        seals: (seal: HostedSeal, open: HostedSeal), streams: HostedStreamBook, keys: HostedConnectionKeys,
        isHost: Bool, messageCeiling: Int, timing: HostedTiming
    ) {
        self.connection = connection
        self.control = control
        self.sealing = seals.seal
        self.opening = seals.open
        self.streams = streams
        self.keys = keys
        self.isHost = isHost
        self.controlCeiling = max(messageCeiling, HostedFileStop.byteCount)
        self.timing = timing
    }

    deinit {
        pumpTask?.cancel()
        beatTask?.cancel()
        watchTask?.cancel()
        servingTask?.cancel()
    }

    // MARK: Life

    /// Starts the beat and the watch.
    ///
    /// - Parameter servingTask: The task that serves the connection's streams, cancelled when the link ends.
    func start(servingTask: Task<Void, Never>?) {
        guard isOpen, beatTask == nil else { return }
        self.servingTask = servingTask
        heard.note()
        beatTask = Task { [weak self, timing] in
            // R2: one beat a pass; ends with the link.
            for _ in 0..<Int.max {
                guard self?.beat() == true, await HostedTiming.pause(timing.beat) else { return }
            }
        }
        watchTask = Task { [weak self, timing] in
            // R2: one look a pass; ends with the link.
            for _ in 0..<Int.max {
                guard await HostedTiming.pause(timing.beat / 2), self?.checkSilence() == true else { return }
            }
        }
    }

    /// Reads the control stream until the link ends.
    func run() async {
        do {
            // R2: a stream's own frame limit.
            for _ in 0..<HostedSeal.frameLimit {
                guard isOpen, !Task.isCancelled else { return }
                let frame = try await HostedFraming.receive(
                    from: control, ceiling: controlCeiling + HostedSeal.overheadBytes, heard: heard
                )
                guard isOpen else { return }
                try take(opening.open(frame))
            }
        } catch {
            end(.lost("the control stream ended: \(error)"))
        }
    }

    /// Says goodbye behind whatever is already waiting, then lets the connection go. Nothing this link
    /// still hears is reported: by then the app may have another guest.
    func leave() async {
        guard isOpen, !isLeaving else { return }
        isLeaving = true
        silenceCallbacks()
        beatTask?.cancel()
        watchTask?.cancel()
        waiting.append((kind: .goodbye, payload: Data()))
        pump()
        let deadline = ContinuousClock.now + timing.goodbyeWait
        // R2: ends at the deadline. A send may never return, so this never waits on one.
        while pumpTask != nil, ContinuousClock.now < deadline {
            guard await HostedTiming.pause(.milliseconds(10)) else { break }
        }
        _ = await HostedTiming.pause(timing.flush)
        close()
    }

    /// Ends the link and says how.
    func end(_ how: HostedLinkEnd) {
        guard isOpen else { return }
        let onEnd = onEnd
        close()
        onEnd?(how)
    }

    /// Ends the link without a word to anyone.
    func close() {
        guard isOpen else { return }
        isOpen = false
        waiting = []
        connection = nil
        silenceCallbacks()
        pumpTask?.cancel()
        beatTask?.cancel()
        watchTask?.cancel()
        servingTask?.cancel()
    }

    /// Nothing more goes to the pair.
    private func silenceCallbacks() {
        onEnd = nil
        onMessage = nil
        onFileStop = nil
        onStream = nil
    }

    // MARK: Control frames

    /// Puts a control frame behind those already waiting.
    func enqueue(_ kind: HostedFrameKind, _ payload: Data = Data()) throws {
        guard isOpen, !isLeaving else { throw ProximityHostedError.notConnected }
        guard payload.count <= controlCeiling else {
            throw ProximityHostedError.messageSize
        }
        let room = Self.maximumWaitingFrames + (kind == .fileStop ? Self.fileWordReserve : 0)
        guard waiting.count < room else { throw ProximityHostedError.tooManyWaiting }
        waiting.append((kind: kind, payload: payload))
        pump()
    }

    /// One beat, unless frames are waiting to go: they say as much.
    ///
    /// - Returns: Whether the link still beats.
    private func beat() -> Bool {
        guard isOpen, !isLeaving else { return false }
        guard waiting.isEmpty else { return true }
        waiting.append((kind: .beat, payload: Data()))
        pump()
        return true
    }

    /// Ends the link when the other side has been quiet for too long.
    ///
    /// - Returns: Whether the link is still up.
    private func checkSilence() -> Bool {
        guard isOpen else { return false }
        guard heard.silence > timing.silence else { return true }
        end(.lost("nothing heard for \(timing.silence)"))
        return false
    }

    /// Sends what is waiting, one frame at a time, so the seal's counter and the stream agree.
    private func pump() {
        guard pumpTask == nil, isOpen else { return }
        pumpTask = Task { [weak self, control] in
            // R2: a stream's own frame limit.
            for _ in 0..<HostedSeal.frameLimit {
                // Weak across the send, which may never return once its connection drops.
                guard let frame = self?.nextFrame() else { return }
                do {
                    try await HostedFraming.send(frame, on: control)
                } catch {
                    self?.end(.lost("the control stream could not send: \(error)"))
                    return
                }
            }
        }
    }

    /// The next frame, sealed; nil, and the pump over, when nothing waits.
    private func nextFrame() -> Data? {
        guard isOpen, !waiting.isEmpty, !Task.isCancelled else {
            pumpTask = nil
            return nil
        }
        let next = waiting.removeFirst()
        do {
            return try sealing.seal(next.kind, next.payload)
        } catch {
            end(.lost("the control stream could not seal: \(error)"))
            return nil
        }
    }

    /// Acts on one control frame.
    private func take(_ frame: HostedFrame) throws {
        if frame.kind != .goodbye { hasHeardFrame = true }
        switch frame.kind {
        case .beat: break
        case .message:
            guard !frame.payload.isEmpty else { throw HostedJoinError.unexpectedMessage }
            onMessage?(frame.payload)
        case .fileStop: onFileStop?(frame.payload)
        case .goodbye: end(.goodbye)
        case .hello, .welcome, .back, .fileOffer, .fileGo, .fileRefused, .filePiece, .fileReceipt:
            throw HostedJoinError.unexpectedMessage
        }
    }

    // MARK: Other streams

    /// Opens a stream for a file.
    func openStream() async throws -> HostedSealedStream {
        guard isOpen, !isLeaving, let connection else { throw ProximityHostedError.notConnected }
        let stream = try await connection.openStream()
        guard isOpen else { throw ProximityHostedError.notConnected }
        return try sealed(stream)
    }

    /// Serves a stream the other side opened, for as long as its file takes.
    func serve(_ stream: any HostedByteStream) async {
        guard isOpen, !isLeaving, servedStreams < Self.maximumServedStreams, let onStream else { return }
        servedStreams += 1
        defer { servedStreams -= 1 }
        do {
            await onStream(try sealed(stream))
        } catch {
            end(.lost("a stream was opened twice: \(error)"))
        }
    }

    /// `stream` with the seals only it may use.
    private func sealed(_ stream: any HostedByteStream) throws -> HostedSealedStream {
        try streams.claim(stream.streamID)
        let seals = try keys.seals(streamID: stream.streamID, asHost: isHost)
        return HostedSealedStream(stream, seals: seals, heard: heard)
    }
}
