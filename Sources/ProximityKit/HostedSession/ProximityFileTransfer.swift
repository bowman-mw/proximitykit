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
    /// the end; an app that was ended in the middle of a transfer may find one left, and may delete it.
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
        /// It carries on later: the connection dropped, and it waits for the other device; or one of the
        /// devices is locked and keeps the file locked too, and it waits for that device's app to call its
        /// session's `appBecameActive()`.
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
    /// The bytes that have moved: written to disk here, or handed to the connection.
    public internal(set) var bytesMoved = 0
    /// Where it carried on from after each drop, in bytes.
    public internal(set) var carriedOnFrom: [Int] = []
}
