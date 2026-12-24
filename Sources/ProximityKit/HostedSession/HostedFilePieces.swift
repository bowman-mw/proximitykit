// HostedFilePieces.swift
// ProximityKit/HostedSession
//
// A large file from disk to stream and from stream to disk, a piece at a time, with one piece in memory.
// All of it runs off the main actor.

import CryptoKit
import Foundation
import Synchronization

// MARK: - HostedFileError

/// Why a transfer cannot go on. Anything else is a drop, and can be carried on.
nonisolated enum HostedFileError: Error, Equatable {
    /// The file to send is gone, shorter than it was, or cannot be read.
    case unreadable
    /// The receiving side cannot write.
    case notStored
    /// The other side broke the transfer's own rules.
    case unexpected
    /// The device has locked the file. It can be carried on once the device is unlocked.
    case locked
    /// The device refuses the file as if it were locked, but is not. Tried again a few times, because the
    /// device may have been unlocked a moment ago, then the end.
    case notPermitted
    /// A newer connection took the transfer over.
    case overtaken

    /// Whether the transfer is held for it.
    var isHeld: Bool { self == .locked || self == .notPermitted }
}

// MARK: - HostedFilePieces

/// Reading, hashing and sending a file in pieces.
nonisolated enum HostedFilePieces {

    /// The bytes of a piece, one sealed frame: every piece but a file's last is this long.
    static let pieceBytes = 1_024 * 1_024
    /// The bytes of a SHA-256.
    static let digestBytes = 32

    /// The size of the piece at `position` of a file of `byteCount` bytes.
    static func length(at position: Int, of byteCount: Int) -> Int {
        min(pieceBytes, max(0, byteCount - position))
    }

    /// The most whole pieces' worth of `length` bytes, or all of a file that is complete.
    static func wholeLength(of length: Int, byteCount: Int) -> Int {
        guard length < byteCount else { return byteCount }
        return max(0, length) / pieceBytes * pieceBytes
    }

    /// The size of the file at `url`; nil when it is not a plain file that can be read.
    static func size(of url: URL) -> Int? {
        do {
            let values = try url.resourceValues(forKeys: [.fileSizeKey, .isRegularFileKey])
            guard values.isRegularFile == true else { return nil }
            return values.fileSize
        } catch {
            return nil
        }
    }

    /// The SHA-256 of `file`, which must hold `byteCount` bytes.
    static func digest(of file: HostedFilePlace, byteCount: Int) async throws -> Data {
        let handle = try file.reader()
        var hash = SHA256()
        var position = 0
        // R2: every pass reads at least one byte of a file of `byteCount`.
        while position < byteCount {
            try Task.checkCancellation()
            position += try autoreleasepool {
                let bytes = try piece(at: position, of: byteCount, from: handle, file)
                hash.update(data: bytes)
                return bytes.count
            }
        }
        try handle.close()
        return Data(hash.finalize())
    }

    /// Sends `file` from `offset` to its end.
    ///
    /// - Parameter progress: Told the position after each piece.
    static func send(
        _ file: HostedFilePlace, from offset: Int, byteCount: Int, on stream: inout HostedSealedStream,
        progress: @Sendable (Int) async -> Void
    ) async throws {
        guard offset < byteCount else { return }
        let handle = try file.reader()
        try file.perform(.read, or: .unreadable) { try handle.seek(toOffset: UInt64(offset)) }
        var position = offset
        // R2: every pass sends one whole piece of a file of `byteCount`.
        while position < byteCount {
            let bytes = try piece(at: position, of: byteCount, from: handle, file)
            try await stream.send(.filePiece, bytes)
            // A send given up on must touch nothing the next connection's try is using.
            try Task.checkCancellation()
            position += bytes.count
            await progress(position)
        }
        try handle.close()
    }

    /// The whole piece at `position`, or the file is not the one that was offered.
    private static func piece(
        at position: Int, of byteCount: Int, from handle: FileHandle, _ file: HostedFilePlace
    ) throws -> Data {
        let length = length(at: position, of: byteCount)
        return try file.perform(.read, or: .unreadable) {
            guard let bytes = try handle.read(upToCount: length), bytes.count == length else {
                throw HostedFileError.unreadable
            }
            return bytes
        }
    }

    /// Receives pieces onto the end of `file` until it holds `byteCount` bytes.
    ///
    /// - Parameter progress: Told the position after each piece.
    static func receive(
        into file: HostedPartialFile, turn: HostedPartialFile.Turn, on stream: inout HostedSealedStream,
        progress: @Sendable (Int) async -> Void
    ) async throws {
        var position = turn.offset
        // R2: every pass takes exactly one whole piece.
        while position < file.byteCount {
            let length = length(at: position, of: file.byteCount)
            let frame = try await stream.receive(ceiling: length)
            guard frame.kind == .filePiece, frame.payload.count == length else { throw HostedFileError.unexpected }
            try file.append(frame.payload, turn: turn)
            position += length
            await progress(position)
        }
    }
}

// MARK: - HostedPartialFile

/// A file that is arriving: the bytes that are here, beside the destination under a name of its own.
///
/// Each connection that carries it on takes a turn, and only the latest turn may write, so a try left
/// over from a dropped connection can never put a byte into what the next one is writing.
nonisolated final class HostedPartialFile: Sendable {

    /// One connection's turn at the file.
    struct Turn: Equatable, Sendable {
        /// The turn's number.
        let number: Int
        /// Where it starts: the whole pieces that were already here.
        let offset: Int
    }

    /// The end of a partial file's name.
    static let suffix = ".part"

    /// Where the finished file goes.
    let destination: ProximityFileDestination
    /// Where the bytes are until then.
    private let partial: HostedFilePlace
    /// The whole file's size.
    let byteCount: Int
    /// The latest turn's number, the open file, and whether the whole file is at its destination.
    private let state = Mutex<(turn: Int, handle: FileHandle?, isMoved: Bool)>((turn: 0, handle: nil, isMoved: false))

    /// Makes the empty partial file, refusing a destination that is taken.
    init(for destination: ProximityFileDestination, byteCount: Int, on disk: HostedDisk = .system) throws {
        let folder = destination.url.deletingLastPathComponent()
        let url = folder.appendingPathComponent(destination.url.lastPathComponent + "." + UUID().uuidString + Self.suffix)
        guard destination.url.isFileURL, !FileManager.default.fileExists(atPath: destination.url.path) else {
            throw HostedFileError.notStored
        }
        // Without a protection of its own the file gets its folder's.
        let protection = destination.protection ?? disk.protection(folder)
        partial = HostedFilePlace(url, on: disk, isArriving: true, protection: protection)
        self.destination = destination
        self.byteCount = byteCount
        try partial.create(protection: destination.protection)
    }

    /// Takes the file over for a new connection, cut back to its last whole piece. One that is already at
    /// its destination needs nothing more.
    func takeTurn() throws -> Turn {
        try state.withLock { state in
            guard !state.isMoved else { return Turn(number: state.turn, offset: byteCount) }
            // From here on no older turn writes, whatever fails below.
            state.turn += 1
            let handle = try openWriter(in: &state.handle)
            let whole = try partial.perform(.write, or: .notStored) {
                let length = Int(clamping: try handle.seekToEnd())
                let whole = HostedFilePieces.wholeLength(of: length, byteCount: byteCount)
                try handle.truncate(atOffset: UInt64(whole))
                return whole
            }
            return Turn(number: state.turn, offset: whole)
        }
    }

    /// Opens the file to write it. One that is protected unless it is open cannot be opened while the
    /// device is locked, but the handle that is open still works, so that one is kept.
    ///
    /// - Parameter handle: The handle that is kept, set the moment there is a new one, so that whatever
    ///   fails next finds an open one there.
    private func openWriter(in handle: inout FileHandle?) throws -> FileHandle {
        let last = handle
        do {
            let new = try partial.perform(.open, or: .notStored) { try FileHandle(forWritingTo: partial.url) }
            handle = new
            do {
                try last?.close()
            } catch {
                ProximityAudit.log("hosted.file.handleNotClosed", context: ["error": "\(error)"])
            }
            return new
        } catch let error as HostedFileError where error.isHeld {
            guard let last else { throw error }
            return last
        }
    }

    /// Writes one piece at the end, for the latest turn only.
    func append(_ bytes: Data, turn: Turn) throws {
        try state.withLock { state in
            guard state.turn == turn.number, let handle = state.handle else { throw HostedFileError.overtaken }
            try partial.perform(.write, or: .notStored) { try handle.write(contentsOf: bytes) }
        }
    }

    /// Checks the whole file and moves it to its destination; a wrong one is deleted. A device that locks
    /// anywhere in here leaves the whole file for the next turn.
    ///
    /// - Returns: Whether the contents were right.
    func finish(sha256: Data, turn: Turn) async throws -> Bool {
        let isMoved = try state.withLock { state in
            guard state.turn == turn.number else { throw HostedFileError.overtaken }
            guard let handle = state.handle else { return state.isMoved }
            try partial.perform(.synchronize, or: .notStored) {
                try handle.synchronize()
                try handle.close()
            }
            state.handle = nil
            return state.isMoved
        }
        guard !isMoved else { return true }
        let found = try await digest()
        return try state.withLock { state in
            guard state.turn == turn.number else { throw HostedFileError.overtaken }
            guard found == sha256 else {
                try FileManager.default.removeItem(at: partial.url)
                return false
            }
            try partial.perform(.move, or: .notStored) {
                try FileManager.default.moveItem(at: partial.url, to: destination.url)
            }
            state.isMoved = true
            return true
        }
    }

    /// The SHA-256 of what is here.
    private func digest() async throws -> Data {
        do {
            return try await HostedFilePieces.digest(of: partial, byteCount: byteCount)
        } catch HostedFileError.unreadable {
            throw HostedFileError.notStored
        }
    }

    /// Ends every turn and deletes what is here, the moved file too: this is only called for a file that
    /// did not end as finished.
    ///
    /// - Returns: Whether nothing is left.
    @discardableResult
    func discard() -> Bool {
        state.withLock { state in
            state.turn += 1
            do {
                try state.handle?.close()
                state.handle = nil
                let left = state.isMoved ? destination.url : partial.url
                state.isMoved = false
                guard FileManager.default.fileExists(atPath: left.path) else { return true }
                try FileManager.default.removeItem(at: left)
                return true
            } catch {
                ProximityAudit.log("hosted.file.partialLeft", context: ["error": "\(error)"])
                return false
            }
        }
    }
}

// MARK: - HostedFileStop

/// The control frame about one file: that it is over and why, or that it is held and goes on.
nonisolated struct HostedFileStop: Equatable, Sendable {

    /// What there is to say.
    enum Reason: UInt8, Sendable {
        /// The app canceled it.
        case canceled = 1
        /// The sending side cannot read it.
        case unreadable = 2
        /// The receiving side cannot write it.
        case notStored = 3
        /// Not over: this side's device has locked the file.
        case paused = 4
        /// Not over: this side can go on with a file it paused.
        case ready = 5
    }

    /// The width of the frame's contents.
    static let byteCount = 17

    /// The transfer.
    let id: UUID
    /// What about it.
    let reason: Reason

    /// The frame's contents.
    var bytes: Data {
        var writer = CanonicalByteWriter()
        writer.appendUUID(id)
        writer.appendByte(reason.rawValue)
        return writer.bytes
    }

    /// A stop to say.
    init(id: UUID, reason: Reason) {
        self.id = id
        self.reason = reason
    }

    /// Reads a stop back; nil for anything else.
    init?(bytes: Data) {
        let all = [UInt8](bytes)
        guard all.count == Self.byteCount, let last = all.last, let reason = Reason(rawValue: last) else { return nil }
        self.id = UUID(uuid: (
            all[0], all[1], all[2], all[3], all[4], all[5], all[6], all[7],
            all[8], all[9], all[10], all[11], all[12], all[13], all[14], all[15]
        ))
        self.reason = reason
    }
}
