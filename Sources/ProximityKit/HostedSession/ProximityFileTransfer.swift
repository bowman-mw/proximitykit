// ProximityFileTransfer.swift
// ProximityKit/HostedSession
//
// A large file crossing a hosted session, as the app sees it: what is offered, what the receiving app
// answers, how far it has come and how it ended. ProximityKit never builds a path from anything the
// other device said: the receiving app names the destination, and an offer's name is only a token.

import Foundation

// MARK: - ProximityFileOffer

/// A file the other device wants to send. The receiving app is asked before a byte of it arrives.
public nonisolated struct ProximityFileOffer: Identifiable, Equatable, Codable, Sendable {

    /// The most characters a name may hold.
    public static let maximumNameLength = 64

    /// The transfer's id, the same on both devices.
    public let id: UUID
    /// What the sending app calls the file: a token for the receiving app to match, never a path.
    public let name: String
    /// The file's size in bytes.
    public let byteCount: Int
    /// The SHA-256 of the whole file, which the received file must have.
    public let sha256: Data

    /// Whether `name` may name a file: 1 to ``maximumNameLength`` ASCII letters, digits, `-`, `_` and
    /// `.`, the first a letter or a digit, with no two dots in a row.
    public static func isUsableName(_ name: String) -> Bool {
        guard (1...maximumNameLength).contains(name.utf8.count), let first = name.utf8.first,
              isLetterOrDigit(first), !name.contains("..") else { return false }
        let marks: Set<UInt8> = [UInt8(ascii: "-"), UInt8(ascii: "_"), UInt8(ascii: ".")]
        return name.utf8.allSatisfy { isLetterOrDigit($0) || marks.contains($0) }
    }

    /// Whether every field is one this package would have sent.
    var isWellFormed: Bool {
        guard Self.isUsableName(name), sha256.count == HostedFilePieces.digestBytes else { return false }
        return (1...ProximityHostedLimits.fileBytesCeiling).contains(byteCount)
    }

    /// Whether `byte` is an ASCII letter or digit.
    private static func isLetterOrDigit(_ byte: UInt8) -> Bool {
        (UInt8(ascii: "a")...UInt8(ascii: "z")).contains(byte) || (UInt8(ascii: "A")...UInt8(ascii: "Z")).contains(byte)
            || (UInt8(ascii: "0")...UInt8(ascii: "9")).contains(byte)
    }
}

// MARK: - ProximityFileAnswer

/// The receiving app's answer to an offer.
public nonisolated enum ProximityFileAnswer: Equatable, Sendable {
    /// Take it, into this place.
    case accept(ProximityFileDestination)
    /// Do not take it.
    case refuse
}

// MARK: - ProximityFileDestination

/// Where a received file goes, in the receiving app's own words.
public nonisolated struct ProximityFileDestination: Equatable, Sendable {
    /// The file to make. Its folder must exist and it must not: nothing is ever written over. Until the
    /// whole file is checked, its bytes sit beside it, under this name with a random id and `.part` at
    /// the end. An app that was ended in the middle of a transfer leaves one there, and removes it when it
    /// starts next: see ``isPartialFile(_:)``.
    public let url: URL
    /// The file protection both are made with; nil for the folder's own.
    public let protection: FileProtectionType?

    /// Names the file to make and how it is protected.
    ///
    /// - Parameters:
    ///   - url: The file to make.
    ///   - protection: Its file protection; nil for the folder's own.
    public init(url: URL, protection: FileProtectionType?) {
        self.url = url
        self.protection = protection
    }

    /// Whether `url` is named as the unfinished part of a received file. ProximityKit deletes its own ones
    /// when a transfer ends, but cannot after its app was ended, and does not look for them: it knows
    /// neither the app's folders nor whether another process is receiving into one. So an app deletes what
    /// this is true for in the folders it receives into, before it starts any session there.
    public static func isPartialFile(_ url: URL) -> Bool {
        let parts = url.lastPathComponent.split(separator: ".", omittingEmptySubsequences: false)
        guard url.isFileURL, parts.count >= 3, parts.last == "part" else { return false }
        return UUID(uuidString: String(parts[parts.count - 2])) != nil
    }
}

// MARK: - ProximityFileTransfer

/// One file crossing the session, drops and all.
public nonisolated struct ProximityFileTransfer: Identifiable, Equatable, Sendable {

    /// Which way the file goes, from this device's side.
    public nonisolated enum Direction: Equatable, Sendable {
        /// This device sends it.
        case sending
        /// This device receives it.
        case receiving
    }

    /// Where the transfer is.
    public nonisolated enum State: Equatable, Sendable {
        /// The sender is reading the file through once, for its SHA-256.
        case preparing
        /// The receiving app has been asked.
        case asking
        /// Bytes are moving.
        case moving
        /// It carries on later: ``ProximityFileTransfer/waitingFor`` says after what.
        case waiting
        /// Every byte is here and the whole file is being checked.
        case checking
        /// The whole file arrived and its SHA-256 matched.
        case finished
        /// It is over, and nothing of it is left on the receiving device.
        case failed(Failure)

        /// Whether nothing more will happen.
        public var isOver: Bool {
            switch self {
            case .finished, .failed: return true
            case .preparing, .asking, .moving, .waiting, .checking: return false
            }
        }
    }

    /// What a transfer that is ``State/waiting`` waits for.
    public nonisolated enum WaitReason: Equatable, Sendable {
        /// The other device: the connection dropped, or the file's stream broke and is about to be tried
        /// again.
        case connection
        /// This device keeps the file locked. It goes on once the device is unlocked and the app calls its
        /// session's `appBecameActive()`.
        case lockedHere
        /// The other device keeps its copy locked, and its app has to do the same there.
        case lockedThere
    }

    /// Why a transfer is over without a file.
    public nonisolated enum Failure: Equatable, Sendable {
        /// The receiving app said no, or takes no file this large.
        case refused
        /// This device canceled it.
        case canceledHere
        /// The other device canceled it.
        case canceledThere
        /// The file arrived with the wrong contents, and was deleted.
        case wrongContent
        /// The sending device could no longer read the file, or it had changed.
        case unreadable
        /// The receiving device could not write the file.
        case notStored
        /// This device does not permit the file with the protection it has or was to get, though the device
        /// is not locked: unlocking cannot help. The other device sees ``unreadable`` or ``notStored``.
        case notPermitted
        /// The session ended first.
        case sessionEnded
        /// Its stream kept breaking while the connection held.
        case broken
    }

    /// The transfer's id, the same on both devices.
    public let id: UUID
    /// The token the sending app gave the file.
    public let name: String
    /// The file's size in bytes.
    public let byteCount: Int
    /// Which way it goes.
    public let direction: Direction
    /// Where it is.
    public internal(set) var state: State
    /// What it waits for; nil unless ``state`` is ``State/waiting``.
    public internal(set) var waitingFor: WaitReason?
    /// The bytes that have moved: written to disk here, or handed to the connection.
    public internal(set) var bytesMoved = 0
    /// Where it carried on from after each drop, in bytes.
    public internal(set) var carriedOnFrom: [Int] = []
}
