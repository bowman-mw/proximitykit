// HostedDisk.swift
// ProximityKit/HostedSession
//
// Reading and writing files that the device may lock. A file under complete protection cannot be read or
// written while the device is locked: each call fails as not permitted, and works again once the device is
// unlocked. That is a break to carry on after, never the end of a transfer, so it is told apart here from
// a disk that really fails: by the error itself, on a file whose protection locks, while the device is
// locked. The last is asked of the disk too, because a Mac may never grant complete protection at all.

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
    /// Whether the device is locked now, asked in the folder of a file it refused.
    var isLocked: @Sendable (URL) -> Bool

    /// The real one.
    static let system = HostedDisk(before: { _, _ in }, protection: { url in
        do {
            return try FileManager.default.attributesOfItem(atPath: url.path)[.protectionKey] as? FileProtectionType
        } catch {
            return nil
        }
    }, isLocked: { isDeviceLocked(beside: $0) })

    /// Asks the disk: a file that is protected unless it is open can be made at any time, but opened again
    /// only while the device is unlocked. Where files do not get that protection, nothing locks them. The
    /// empty file is there for a moment, under a name `ProximityFileDestination.isPartialFile` knows.
    private static func isDeviceLocked(beside file: URL) -> Bool {
        let files = FileManager.default
        let url = file.deletingLastPathComponent()
            .appendingPathComponent("lock." + UUID().uuidString + HostedPartialFile.suffix)
        // Nothing to ask with, so the transfer waits rather than ends.
        guard files.createFile(
            atPath: url.path, contents: nil, attributes: [.protectionKey: FileProtectionType.completeUnlessOpen]
        ) else { return true }
        defer { remove(url) }
        guard system.protection(url) == .completeUnlessOpen else { return false }
        do {
            try FileHandle(forReadingFrom: url).close()
            return false
        } catch {
            return isNotPermitted(error)
        }
    }

    private static func remove(_ url: URL) {
        do {
            try FileManager.default.removeItem(at: url)
        } catch {
            ProximityAudit.log("hosted.file.probeLeft", context: ["error": "\(error)"])
        }
    }

    /// The protection that locks sooner than the device does; no Mac has its constant.
    static let whenInactive = "NSFileProtectionCompleteWhenUserInactive"

    /// Whether a file under `protection` can become unusable while the app runs. One that only waits for
    /// the first unlock after a restart cannot.
    static func locks(_ protection: FileProtectionType?) -> Bool {
        guard let protection else { return false }
        return protection == .complete || protection == .completeUnlessOpen || protection.rawValue == whenInactive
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
    /// Whether it is arriving, or is one this device sends. For the log.
    let isArriving: Bool
    /// Its protection, as it was asked for or first seen.
    private let protection: FileProtectionType?

    /// The file at `url`, under `protection` when that is already known.
    init(_ url: URL, on disk: HostedDisk, isArriving: Bool, protection: FileProtectionType? = nil) {
        self.url = url
        self.disk = disk
        self.isArriving = isArriving
        self.protection = protection ?? disk.protection(url)
    }

    /// Does `work` at the file.
    ///
    /// - Throws: ``HostedFileError/locked`` when the device has locked the file,
    ///   ``HostedFileError/notPermitted`` when it is refused in the same way with the device unlocked, else
    ///   `failure`.
    func perform<Result>(_ step: HostedDisk.Step, or failure: HostedFileError, _ work: () throws -> Result) throws -> Result {
        do {
            try disk.before(step, url)
            return try work()
        } catch let error as HostedFileError {
            throw error
        } catch {
            let kind = HostedDisk.locks(protection) ? protection : disk.protection(url)
            let isHeld = HostedDisk.isNotPermitted(error) && HostedDisk.locks(kind)
            // One that locks sooner than the device cannot be told apart, so it waits.
            let isLocked = isHeld && (kind?.rawValue == HostedDisk.whenInactive || disk.isLocked(url))
            log(error, at: step, isHeld: isHeld, isLocked: isLocked)
            guard isHeld else { throw failure }
            throw isLocked ? HostedFileError.locked : HostedFileError.notPermitted
        }
    }

    /// Logs exactly what the disk said, so a real device can show what a locked file looks like.
    private func log(_ error: any Error, at step: HostedDisk.Step, isHeld: Bool, isLocked: Bool) {
        let error = error as NSError
        let cause = error.userInfo[NSUnderlyingErrorKey] as? NSError
        ProximityAudit.log("hosted.file.stepFailed", context: [
            "side": isArriving ? "receiving" : "sending", "step": "\(step)",
            "domain": error.domain, "code": String(error.code),
            "causeDomain": cause?.domain ?? "none", "causeCode": cause.map { String($0.code) } ?? "none",
            "held": String(isHeld), "deviceLocked": String(isLocked)
        ])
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
            // Not one byte may be kept under less protection than the app asked for, and a file made while
            // the device is locked can get less without a word. Where files have none, there is none to ask.
            // Seen on a Mac with its screen locked; if an unlocked one does it too, the transfer ends.
            guard HostedDisk.locks(protection), let got = disk.protection(url), !HostedDisk.locks(got) else { return }
            try files.removeItem(at: url)
            throw POSIXError(.EPERM)
        }
    }
}
