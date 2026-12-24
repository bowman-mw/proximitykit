// HostedLockedFileTests.swift
// ProximityKitTests
//
// Files on a device that locks. A test cannot lock a device, and the simulator protects no file, so
// `LockingDisk` fails with a locked file's error on files it says are protected. The files themselves ask
// for no protection. What a real locked device does is not shown here.

import CryptoKit
import Foundation
@testable import ProximityKit
import Synchronization
import Testing

/// A file system whose files are protected, on a device a test locks and unlocks.
final class LockingDisk: Sendable {
    /// What the disk does.
    struct State {
        /// The steps that fail now.
        var failing: Set<HostedDisk.Step> = []
        /// What they fail with.
        var error = LockingDisk.locked(CocoaError.fileWriteNoPermission.rawValue)
        /// How many steps have failed.
        var failures = 0
    }

    /// What the disk does.
    let state = Mutex(State())
    /// What its files are protected with.
    let protection: FileProtectionType?

    /// An unlocked one.
    init(_ protection: FileProtectionType? = .complete) { self.protection = protection }

    /// What Foundation throws at a file the kernel does not permit.
    static func locked(_ code: Int) -> NSError {
        NSError(domain: NSCocoaErrorDomain, code: code, userInfo: [
            NSUnderlyingErrorKey: NSError(domain: NSPOSIXErrorDomain, code: Int(EPERM))
        ])
    }

    /// Locks the device for `steps`, or makes the disk fail with `error`.
    func lock(_ steps: Set<HostedDisk.Step> = Set(HostedDisk.Step.allCases), error: NSError? = nil) {
        state.withLock { state in
            state.failing = steps
            if let error { state.error = error }
        }
    }

    /// Unlocks it.
    func unlock() { state.withLock { $0.failing = [] } }

    /// How many steps have failed.
    var failures: Int { state.withLock { $0.failures } }

    /// The disk as the transfers use it.
    var disk: HostedDisk {
        HostedDisk(before: { [self] step, _ in
            try state.withLock { state in
                guard state.failing.contains(step) else { return }
                state.failures += 1
                throw state.error
            }
        }, protection: { [protection] _ in protection })
    }
}

/// A device that locks a file holds its transfer and never ends it, whichever side it is; a disk that fails ends it: eight cells.
@Suite @MainActor struct HostedLockedFileTests {

    /// A sender and a receiver in one room, one of them on a disk that locks.
    @MainActor struct Scene {
        let room: HostedFakeRoom
        let folder: URL
        let source: URL
        let destination: URL
        let disk: LockingDisk
        let isReceiverLocking: Bool

        var sender: ProximityHostedPair { room.host.pair }
        var receiver: ProximityHostedPair { room.guest.pair }
        var tries: Int {
            isReceiverLocking ? receiver.incoming.values.first?.lockedTries ?? 0 : sender.outgoing.values.first?.lockedTries ?? 0
        }

        /// The locking device's app says it is active.
        func becomeActive() {
            if isReceiverLocking { room.guest.appBecameActive() } else { room.host.appBecameActive() }
        }

        /// Waits until the transfer is held, on both sides, with every try of its own used up.
        func held(isConnected: Bool = true) async throws {
            try await HostedTestSupport.until("it is held, receiver \(isReceiverLocking)") {
                tries > ProximityHostedPair.maximumLockedTries && sender.files.last?.state == .waiting
                    && (!isConnected || receiver.files.last?.state != .moving)
            }
        }

        /// Waits until the file is whole, and checks it and that its app was asked once.
        func whole(_ what: String) async throws {
            try await HostedTestSupport.until("\(what), receiver \(isReceiverLocking)") {
                sender.files.last?.state.isOver == true && receiver.files.last?.state.isOver == true
            }
            #expect(sender.files.last?.state == .finished && receiver.files.last?.state == .finished, "\(what)")
            #expect(try Data(contentsOf: destination) == Data(contentsOf: source))
            #expect(try HostedTestSupport.contents(of: folder).count == 2, "nothing else is left")
        }
    }

    /// Runs `body` once with a receiver that locks and once with a sender that does.
    static func eachWay(
        protection: FileProtectionType? = .complete, _ body: (Scene) async throws -> Void
    ) async throws {
        for isReceiverLocking in [true, false] {
            try await HostedPairTransferTests.joined { room, folder in
                let scene = Scene(
                    room: room, folder: folder,
                    source: try HostedTestSupport.makeFile(in: folder, byteCount: HostedFilePieces.pieceBytes * 8 + 100),
                    destination: folder.appendingPathComponent("incoming"), disk: LockingDisk(protection),
                    isReceiverLocking: isReceiverLocking
                )
                (isReceiverLocking ? scene.receiver : scene.sender).disk = scene.disk.disk
                scene.receiver.onFileOffer = { [destination = scene.destination] _ in
                    .accept(ProximityFileDestination(url: destination, protection: nil))
                }
                try await body(scene)
            }
        }
    }

    /// Locks `scene`'s device once two pieces have moved.
    static func lockMidway(_ scene: Scene, error: NSError? = nil) {
        var isDone = false
        scene.receiver.onFileChange = { [disk = scene.disk] transfer in
            guard !isDone, transfer.state == .moving, transfer.bytesMoved >= 2 * HostedFilePieces.pieceBytes else { return }
            isDone = true
            disk.lock(error: error)
        }
    }

    /// The device locks in the middle and the connection holds. Both sides wait, the tries stop, what is
    /// here stays, and it goes on from a whole piece when the app is active again.
    @Test func aLockHoldsTheTransferUntilTheAppIsActive() async throws {
        try await Self.eachWay { scene in
            Self.lockMidway(scene)
            try scene.sender.sendFile(at: scene.source, named: "clip")
            try await scene.held()
            let failures = scene.disk.failures
            try await Task.sleep(for: .milliseconds(200))
            #expect(scene.disk.failures == failures, "it is not tried for ever")
            #expect(scene.sender.files.last?.state == .waiting && scene.receiver.files.last?.state.isOver == false)
            #expect(try HostedTestSupport.contents(of: scene.folder).contains { $0.hasSuffix(HostedPartialFile.suffix) })
            #expect(scene.room.air.cables.count == 1 && scene.sender.isConnected)
            scene.disk.unlock()
            scene.becomeActive()
            try await scene.whole("after the app is active")
            let from = try #require(scene.receiver.files.last?.carriedOnFrom.last)
            #expect(from >= 2 * HostedFilePieces.pieceBytes && from % HostedFilePieces.pieceBytes == 0)
        }
    }

    /// A short lock is over before the tries are: it goes on without a word from the app.
    @Test func aShortLockIsCarriedOnByItself() async throws {
        try await Self.eachWay { scene in
            Self.lockMidway(scene)
            try scene.sender.sendFile(at: scene.source, named: "clip")
            try await HostedTestSupport.until("it was found locked") { scene.tries > 0 }
            scene.disk.unlock()
            // A slow machine may have used the tries up already.
            if scene.tries > ProximityHostedPair.maximumLockedTries { scene.becomeActive() }
            try await scene.whole("after a short lock")
        }
    }

    /// The device locks and then the connection goes too. The guest returns while it is still locked:
    /// held again. It returns once it is not: the file goes on without a word from the app.
    @Test func aLockOutlastsADrop() async throws {
        try await Self.eachWay { scene in
            Self.lockMidway(scene)
            try scene.sender.sendFile(at: scene.source, named: "clip")
            try await scene.held()
            for isLocked in [true, false] {
                if !isLocked { scene.disk.unlock() }
                let failures = scene.disk.failures
                scene.room.guest.returnsByItself = false
                scene.room.air.cables.last?.cut()
                try await HostedTestSupport.until("both know") { !scene.sender.isConnected && !scene.receiver.isConnected }
                scene.room.guest.returnsByItself = true
                try await scene.room.bothIn("the guest is back")
                guard isLocked else { continue }
                try await HostedTestSupport.until("it was tried") { scene.disk.failures > failures }
                try await scene.held()
            }
            try await scene.whole("after the return")
        }
    }

    /// The device locks when every byte is here: at the file's last write to disk, while it is read for
    /// its SHA-256, or at its move. The file is kept whole, and not a byte is sent again.
    @Test func aLockDuringTheCheckOrTheMoveKeepsTheWholeFile() async throws {
        for step in [HostedDisk.Step.synchronize, .read, .move] {
            try await HostedPairTransferTests.joined { room, folder in
                let disk = LockingDisk()
                let scene = Scene(
                    room: room, folder: folder, source: try HostedTestSupport.makeFile(in: folder, byteCount: HostedPairTransferTests.fileBytes),
                    destination: folder.appendingPathComponent("incoming"), disk: disk, isReceiverLocking: true
                )
                scene.receiver.disk = disk.disk
                scene.receiver.onFileOffer = { _ in
                    disk.lock([step])
                    return .accept(ProximityFileDestination(url: scene.destination, protection: nil))
                }
                try scene.sender.sendFile(at: scene.source, named: "clip")
                try await scene.held()
                #expect(!FileManager.default.fileExists(atPath: scene.destination.path))
                disk.unlock()
                scene.becomeActive()
                try await scene.whole("locked at \(step)")
                #expect(scene.receiver.files.last?.carriedOnFrom.allSatisfy { $0 == HostedPairTransferTests.fileBytes } == true)
            }
        }
    }

    /// The device is locked before the first byte: the sender cannot hash the file, the receiver cannot
    /// make one. The app that takes the file is asked once all the same.
    @Test func aLockBeforeTheFirstByteHoldsItToo() async throws {
        try await Self.eachWay { scene in
            var asked = 0
            scene.receiver.onFileOffer = { [destination = scene.destination] _ in
                asked += 1
                return .accept(ProximityFileDestination(url: destination, protection: nil))
            }
            scene.disk.lock()
            try scene.sender.sendFile(at: scene.source, named: "clip")
            try await scene.held()
            #expect(asked == (scene.isReceiverLocking ? 1 : 0))
            scene.disk.unlock()
            scene.becomeActive()
            try await scene.whole("locked from the start")
            #expect(asked == 1)
        }
    }

    /// A disk that is full, a folder that is gone, a file whose own permissions forbid it, and a file that
    /// is not permitted though nothing locks it: each ends the transfer on both sides.
    @Test func aRealFailureStillEndsTheTransfer() async throws {
        func cocoa(_ code: Int, _ cause: Int32) -> NSError {
            NSError(domain: NSCocoaErrorDomain, code: code, userInfo: [
                NSUnderlyingErrorKey: NSError(domain: NSPOSIXErrorDomain, code: Int(cause))
            ])
        }
        let cases: [(FileProtectionType?, NSError)] = [
            (.complete, cocoa(CocoaError.fileWriteOutOfSpace.rawValue, ENOSPC)),
            (.complete, cocoa(CocoaError.fileNoSuchFile.rawValue, ENOENT)),
            (.complete, cocoa(CocoaError.fileWriteNoPermission.rawValue, EACCES)),
            (.completeUntilFirstUserAuthentication, LockingDisk.locked(CocoaError.fileWriteNoPermission.rawValue)),
            (nil, LockingDisk.locked(CocoaError.fileReadNoPermission.rawValue))
        ]
        for (protection, error) in cases {
            try await Self.eachWay(protection: protection) { scene in
                Self.lockMidway(scene, error: error)
                try scene.sender.sendFile(at: scene.source, named: "clip")
                let end = ProximityFileTransfer.State.failed(scene.isReceiverLocking ? .notStored : .unreadable)
                try await HostedTestSupport.until("both report \(end) for \(error.code)") {
                    scene.sender.files.last?.state == end && scene.receiver.files.last?.state == end
                }
                #expect(try HostedTestSupport.contents(of: scene.folder) == [scene.source.lastPathComponent])
            }
        }
    }

    /// Which errors, and which protections, mean a locked device.
    @Test func onlyAFileThatLocksCanBeLocked() {
        let bare = NSError(domain: NSCocoaErrorDomain, code: CocoaError.fileReadNoPermission.rawValue)
        #expect(HostedDisk.isNotPermitted(bare) && HostedDisk.isNotPermitted(POSIXError(.EPERM)))
        #expect(HostedDisk.isNotPermitted(LockingDisk.locked(CocoaError.fileWriteNoPermission.rawValue)))
        #expect(!HostedDisk.isNotPermitted(POSIXError(.EACCES)) && !HostedDisk.isNotPermitted(POSIXError(.ENOSPC)))
        #expect(!HostedDisk.isNotPermitted(CocoaError(.fileWriteFileExists)) && !HostedDisk.isNotPermitted(CancellationError()))
        #expect(HostedDisk.locks(.complete) && HostedDisk.locks(.completeUnlessOpen))
        #expect(!HostedDisk.locks(.completeUntilFirstUserAuthentication))
        #expect(!HostedDisk.locks(FileProtectionType.none) && !HostedDisk.locks(nil))
    }

    /// A file that is protected unless it is open cannot be opened again while the device is locked: the
    /// next turn goes on through the handle that is open. A taken destination ends it, locked or not.
    @Test func anOpenFileGoesOnUnderALock() async throws {
        try await HostedFilePiecesTests.inFolder { folder in
            let piece = Data(repeating: 1, count: HostedFilePieces.pieceBytes), tail = Data([2, 3])
            let destination = ProximityFileDestination(url: folder.appendingPathComponent("clip"), protection: nil)
            let disk = LockingDisk(.completeUnlessOpen)
            let file = try HostedPartialFile(for: destination, byteCount: piece.count + tail.count, on: disk.disk)
            let first = try file.takeTurn()
            try file.append(piece, turn: first)
            disk.lock([.open])
            let second = try file.takeTurn()
            #expect(second.offset == piece.count)
            #expect(throws: HostedFileError.overtaken) { try file.append(tail, turn: first) }
            try file.append(tail, turn: second)
            let sha256 = Data(SHA256.hash(data: piece + tail))
            await #expect(throws: HostedFileError.locked) { try await file.finish(sha256: sha256, turn: second) }
            #expect(throws: HostedFileError.locked) { try file.takeTurn() }
            disk.unlock()
            let third = try file.takeTurn()
            #expect(third.offset == piece.count + tail.count)
            #expect(try await file.finish(sha256: sha256, turn: third))
            #expect(try Data(contentsOf: destination.url) == piece + tail)
            disk.lock()
            #expect(throws: HostedFileError.notStored) { try HostedPartialFile(for: destination, byteCount: 3, on: disk.disk) }
            // One that would get less protection than asked for, as under a lock, is not made at all.
            let less = LockingDisk(.completeUntilFirstUserAuthentication).disk
            let other = ProximityFileDestination(url: folder.appendingPathComponent("other"), protection: .complete)
            #expect(throws: HostedFileError.locked) { try HostedPartialFile(for: other, byteCount: 3, on: less) }
            #expect(try HostedTestSupport.contents(of: folder) == ["clip"])
            // Where files have no protection at all there is no less: it is made.
            #expect(throws: Never.self) { try HostedPartialFile(for: other, byteCount: 3, on: LockingDisk(nil).disk) }
        }
    }
}
