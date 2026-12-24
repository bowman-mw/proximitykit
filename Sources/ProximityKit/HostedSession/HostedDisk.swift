// HostedDisk.swift
// ProximityKit/HostedSession
//
// Reading and writing files that the device may lock. A file under complete protection cannot be read or
// written while the device is locked: each call fails as not permitted, and works again once the device is
// unlocked. That is a break to carry on after, never the end of a transfer, so it is told apart here from
// a disk that really fails: by the error itself, on a file whose protection locks.

import Foundation

// MARK: - HostedDisk

/// The file system as the transfers see it. A test puts a device that locks in its place, because it
/// cannot lock a real one.
nonisolated struct HostedDisk: Sendable {

    /// What is about to be done to a file.
    enum Step: CaseIterable, Sendable {
        case create, open, read, write, synchronize, move
    }

    /// Runs before each step at a file; what it throws is treated as the step's own error.
    var before: @Sendable (Step, URL) throws -> Void
    /// The protection a file or folder has; nil when there is none to know.
    var protection: @Sendable (URL) -> FileProtectionType?
    /// Whether a file that was made with less protection than it asked for is treated as locked. Making
    /// one while the device is locked can do that without a word, as was seen on a Mac. Not asked on a
    /// Mac or the simulator, where complete protection may never be had at all.
    var enforcesProtection: Bool

    /// The real one.
    static let system = HostedDisk(before: { _, _ in }, protection: { url in
        do {
            return try FileManager.default.attributesOfItem(atPath: url.path)[.protectionKey] as? FileProtectionType
        } catch {
            return nil
        }
    }, enforcesProtection: isDevice)

    #if os(macOS) || targetEnvironment(simulator)
    private static let isDevice = false
    #else
    private static let isDevice = true
    #endif

    /// Whether a file under `protection` can become unusable while the app runs. One that only waits for
    /// the first unlock after a restart cannot.
    static func locks(_ protection: FileProtectionType?) -> Bool {
        guard let protection else { return false }
        return protection == .complete || protection == .completeUnlessOpen
            || protection.rawValue == "NSFileProtectionCompleteWhenUserInactive"
    }

    /// Whether `error` says that a file was not permitted, as a locked one does. A file whose own
    /// permissions forbid it says so with another code underneath.
    static func isNotPermitted(_ error: any Error) -> Bool {
        let error = error as NSError
        if error.domain == NSPOSIXErrorDomain { return error.code == Int(EPERM) }
        guard error.domain == NSCocoaErrorDomain,
              [CocoaError.fileReadNoPermission.rawValue, CocoaError.fileWriteNoPermission.rawValue].contains(error.code) else {
            return false
        }
        guard let cause = error.userInfo[NSUnderlyingErrorKey] as? NSError, cause.domain == NSPOSIXErrorDomain else {
            return true
        }
        return cause.code == Int(EPERM)
    }
}

// MARK: - HostedFilePlace

/// One file on the disk, and whether the device may lock it.
nonisolated struct HostedFilePlace: Sendable {
    /// Where it is.
    let url: URL
    /// What it is on.
    let disk: HostedDisk
    /// Whether its protection was one that locks when it was first seen.
    private let mayLock: Bool

    /// The file at `url`, under `protection` when that is already known.
    init(_ url: URL, on disk: HostedDisk, protection: FileProtectionType? = nil) {
        self.url = url
        self.disk = disk
        mayLock = HostedDisk.locks(protection ?? disk.protection(url))
    }

    /// Does `work` at the file.
    ///
    /// - Throws: ``HostedFileError/locked`` when the device has locked the file, else `failure`.
    func perform<Result>(_ step: HostedDisk.Step, or failure: HostedFileError, _ work: () throws -> Result) throws -> Result {
        do {
            try disk.before(step, url)
            return try work()
        } catch let error as HostedFileError {
            throw error
        } catch {
            ProximityAudit.log("hosted.file.stepFailed", context: ["step": "\(step)", "error": "\(error)"])
            guard HostedDisk.isNotPermitted(error), mayLock || HostedDisk.locks(disk.protection(url)) else { throw failure }
            throw HostedFileError.locked
        }
    }

    /// Opens the file to read it.
    func reader() throws -> FileHandle {
        try perform(.open, or: .unreadable) { try FileHandle(forReadingFrom: url) }
    }

    /// Makes the file, empty, under `protection`; nil leaves it the folder's own.
    func create(protection: FileProtectionType?) throws {
        try perform(.create, or: .notStored) {
            let files = FileManager.default
            guard files.createFile(atPath: url.path, contents: nil, attributes: protection.map { [.protectionKey: $0] }) else {
                // Says why it cannot be made. When it can be, only its protection was in the way.
                try Data().write(to: url, options: .withoutOverwriting)
                try files.removeItem(at: url)
                throw POSIXError(.EPERM)
            }
            // Not one byte may be kept under less protection than the app asked for.
            guard disk.enforcesProtection, HostedDisk.locks(protection), !HostedDisk.locks(disk.protection(url)) else { return }
            try files.removeItem(at: url)
            throw POSIXError(.EPERM)
        }
    }
}
