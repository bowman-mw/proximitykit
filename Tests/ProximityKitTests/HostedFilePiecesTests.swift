// HostedFilePiecesTests.swift
// ProximityKitTests
//
// A large file's bookkeeping without a connection: where it may be carried on from, who may write to it,
// what a wrong one leaves behind, and what an offer may say.

import CryptoKit
import Foundation
@testable import ProximityKit
import Testing

/// A file carries on from whole pieces only, one writer at a time, and nothing a device says becomes a path: seven cells.
@Suite struct HostedFilePiecesTests {

    /// Runs `body` with a folder that is gone afterwards.
    static func inFolder(_ body: (URL) async throws -> Void) async throws {
        let folder = try await HostedTestSupport.folder()
        do {
            try await body(folder)
        } catch {
            try FileManager.default.removeItem(at: folder)
            throw error
        }
        try FileManager.default.removeItem(at: folder)
    }

    /// What is here counts up to the last whole piece, except a file that is all here.
    @Test func aFileCarriesOnFromItsLastWholePiece() {
        let piece = HostedFilePieces.pieceBytes
        #expect(piece == 1_048_576)
        let size = piece * 3 + 5
        let cases = [(0, 0), (piece - 1, 0), (piece, piece), (piece * 3 + 4, piece * 3), (size, size), (size + 9, size), (-1, 0)]
        for (length, whole) in cases {
            #expect(HostedFilePieces.wholeLength(of: length, byteCount: size) == whole, "\(length)")
        }
        #expect(HostedFilePieces.length(at: piece * 3, of: size) == 5 && HostedFilePieces.length(at: 0, of: size) == piece)
    }

    /// Only the latest turn may write, a turn starts at a whole piece, and the whole file ends up where the
    /// app said with nothing beside it.
    @Test func onlyTheLatestTurnWrites() async throws {
        try await Self.inFolder { folder in
            let piece = Data(repeating: 1, count: HostedFilePieces.pieceBytes), tail = Data(repeating: 2, count: 10)
            let destination = ProximityFileDestination(url: folder.appendingPathComponent("clip"), protection: nil)
            let file = try HostedPartialFile(for: destination, byteCount: piece.count + tail.count)
            let first = try file.takeTurn()
            #expect(first.offset == 0)
            try file.append(piece, turn: first)
            try file.append(tail.prefix(3), turn: first)
            let second = try file.takeTurn()
            #expect(second.offset == piece.count, "the broken piece is cut off")
            #expect(throws: HostedFileError.overtaken) { try file.append(tail, turn: first) }
            try file.append(tail, turn: second)
            let sha256 = Data(SHA256.hash(data: piece + tail))
            await #expect(throws: HostedFileError.overtaken) { try await file.finish(sha256: sha256, turn: first) }
            #expect(!FileManager.default.fileExists(atPath: destination.url.path), "nothing is there before it is checked")
            #expect(try await file.finish(sha256: sha256, turn: second))
            #expect(try Data(contentsOf: destination.url) == piece + tail)
            #expect(try await HostedTestSupport.contents(of: folder) == ["clip"])
        }
    }

    /// A file with the wrong contents is deleted; a discarded one too; a destination that is taken, in a
    /// folder that is not there, or no file at all is refused.
    @Test func aWrongFileLeavesNothingAndNothingIsWrittenOver() async throws {
        try await Self.inFolder { folder in
            let destination = ProximityFileDestination(url: folder.appendingPathComponent("clip"), protection: nil)
            let wrong = try HostedPartialFile(for: destination, byteCount: 3)
            let turn = try wrong.takeTurn()
            try wrong.append(Data([1, 2, 3]), turn: turn)
            #expect(try await !wrong.finish(sha256: Data(repeating: 0, count: 32), turn: turn))
            #expect(try await HostedTestSupport.contents(of: folder).isEmpty)
            let dropped = try HostedPartialFile(for: destination, byteCount: 3)
            #expect(try await HostedTestSupport.contents(of: folder).count == 1)
            let late = try dropped.takeTurn()
            #expect(dropped.discard())
            #expect(throws: HostedFileError.overtaken) { try dropped.append(Data([1]), turn: late) }
            #expect(try await HostedTestSupport.contents(of: folder).isEmpty)
            try Data("mine".utf8).write(to: destination.url)
            #expect(throws: HostedFileError.notStored) { try HostedPartialFile(for: destination, byteCount: 3) }
            #expect(try Data(contentsOf: destination.url) == Data("mine".utf8))
            let nowhere = folder.appendingPathComponent("none").appendingPathComponent("clip")
            #expect(throws: HostedFileError.notStored) {
                try HostedPartialFile(for: ProximityFileDestination(url: nowhere, protection: nil), byteCount: 3)
            }
        }
    }

    /// What a killed app finds beside its files: the package's own unfinished ones are told apart by name,
    /// and nothing else is.
    @Test func anUnfinishedFileIsKnownByItsName() async throws {
        try await Self.inFolder { folder in
            for name in ["clip", "clip.mov", ".hidden"] {
                let destination = ProximityFileDestination(url: folder.appendingPathComponent(name), protection: nil)
                _ = try HostedPartialFile(for: destination, byteCount: 3)
                #expect(!ProximityFileDestination.isPartialFile(destination.url))
            }
            let left = try await HostedTestSupport.contents(of: folder)
            #expect(left.count == 3 && left.allSatisfy { ProximityFileDestination.isPartialFile(folder.appendingPathComponent($0)) })
        }
        let id = UUID().uuidString
        for name in ["clip.part", "\(id).part", "clip.\(id)", "clip.\(id).mov", "clip.\(id).part.zip", "clip.1234.part", "part"] {
            #expect(!ProximityFileDestination.isPartialFile(URL(fileURLWithPath: "/tmp/" + name)), "\(name)")
        }
    }

    /// A file that is given up on after it was moved is deleted where it was moved to; one that is finished
    /// needs nothing more of a later turn.
    @Test func aMovedFileCanStillBeGivenUp() async throws {
        try await Self.inFolder { folder in
            let bytes = Data([1, 2, 3])
            let destination = ProximityFileDestination(url: folder.appendingPathComponent("clip"), protection: nil)
            let file = try HostedPartialFile(for: destination, byteCount: bytes.count)
            let turn = try file.takeTurn()
            try file.append(bytes, turn: turn)
            #expect(try await file.finish(sha256: Data(SHA256.hash(data: bytes)), turn: turn))
            #expect(try file.takeTurn().offset == bytes.count)
            #expect(try await HostedTestSupport.contents(of: folder) == ["clip"])
            #expect(file.discard())
            #expect(try await HostedTestSupport.contents(of: folder).isEmpty)
        }
    }

    /// An offer's name is a token with nothing in it a path is made of, its size is in bounds and its hash
    /// is a hash.
    @Test func anOfferSaysOnlyATokenASizeAndAHash() {
        for name in ["clip.mov", "a", "0-1_2.HEIC", String(repeating: "x", count: 64)] {
            #expect(ProximityFileOffer.isUsableName(name), "\(name)")
        }
        let bad = ["", ".", "..", "../x", "a/b", "/etc/x", ".hidden", "a..b", "a b", "a\\b", "a:b", "a\u{0}", "é", "-x", "~x",
                   String(repeating: "x", count: 65)]
        for name in bad {
            #expect(!ProximityFileOffer.isUsableName(name), "\(name)")
        }
        func offer(_ name: String = "a", _ size: Int = 1, _ hash: Int = 32) -> Bool {
            ProximityFileOffer(id: UUID(), name: name, byteCount: size, sha256: Data(count: hash)).isWellFormed
        }
        #expect(offer() && offer("a", ProximityHostedLimits.fileBytesCeiling))
        #expect(!offer("../a") && !offer("a", 0) && !offer("a", -1) && !offer("a", 1, 31))
        #expect(!offer("a", ProximityHostedLimits.fileBytesCeiling + 1))
    }

    /// A stop reads back as itself, and the app's limits never pass ProximityKit's own.
    @Test func stopsReadBackAndLimitsStayUnderTheirCeilings() {
        let stop = HostedFileStop(id: UUID(), reason: .notStored)
        #expect(stop.bytes.count == HostedFileStop.byteCount && HostedFileStop(bytes: stop.bytes) == stop)
        #expect(HostedFileStop(bytes: stop.bytes.dropLast()) == nil)
        #expect(HostedFileStop(bytes: stop.bytes.dropLast() + Data([9])) == nil)
        let greedy = ProximityHostedLimits(messageBytes: .max, fileBytes: .max)
        #expect(greedy.messageBytes == ProximityHostedLimits.messageBytesCeiling)
        #expect(greedy.fileBytes == ProximityHostedLimits.fileBytesCeiling)
        #expect(ProximityHostedLimits(messageBytes: -1, fileBytes: -1) == ProximityHostedLimits(messageBytes: 0, fileBytes: 0))
        let short = ProximityGuestPatience(dial: .zero, answer: .zero, extraDials: -1, return: .seconds(100_000))
        #expect(short.dial == .seconds(1) && short.return == ProximityGuestPatience.ceiling)
        #expect(short.answer == .seconds(2) && short.extraDials == 0)
        let long = ProximityGuestPatience(dial: .seconds(20), answer: .seconds(21), extraDials: .max, return: .zero)
        #expect(long.answer == .seconds(20) && long.extraDials == 3)
        let fitting = ProximityGuestPatience(dial: .seconds(20), answer: .seconds(4), extraDials: 2, return: .seconds(60))
        #expect(fitting.answer == .seconds(4) && fitting.extraDials == 2)
    }
}
