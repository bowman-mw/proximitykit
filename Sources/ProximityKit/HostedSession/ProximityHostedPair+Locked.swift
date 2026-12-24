// ProximityHostedPair+Locked.swift
// ProximityKit/HostedSession
//
// A file the device locks in the middle of its transfer. The side whose file it is holds the transfer and
// says so; the other side holds it too. It goes on from the last whole piece: after a short pause, a few
// times, then when the app says it is active again, or when the guest returns after a drop. One that is
// refused in the same way though the device is not locked ends after those few times.

import Foundation

extension ProximityHostedPair {

    /// How often in a row a held file is tried again by itself. Each piece that moves, each return and
    /// each time the app becomes active starts the count again.
    static let maximumLockedTries = 3

    /// The app is in front, so the device is unlocked: every file held here goes on.
    func carryLockedFilesOn() {
        // R2: bounded by `maximumFilesAtOnce` and the files kept.
        for id in outgoing.keys {
            outgoing[id]?.lockedTries = 0
            outgoing[id]?.refusedTries = 0
            goOnSending(id)
        }
        for id in incoming.keys {
            incoming[id]?.lockedTries = 0
            incoming[id]?.refusedTries = 0
            goOnReceiving(id)
        }
    }

    // MARK: This side's file is locked

    /// Holds a file this device sends, because it cannot read it now.
    func holdSending(_ id: UUID, _ error: HostedFileError) {
        guard let file = outgoing[id] else { return }
        file.lockedTries += 1
        file.refusedTries = error == .notPermitted ? file.refusedTries + 1 : 0
        guard file.refusedTries <= Self.maximumLockedTries else {
            say(HostedFileStop(id: id, reason: .unreadable))
            return endFile(id, .failed(.notPermitted))
        }
        file.isHeldHere = true
        if file.offer != nil { file.attempt += 1 }
        wait(id, for: .lockedHere)
        tell(HostedFileStop(id: id, reason: .paused))
        let tries = file.lockedTries
        guard tries <= Self.maximumLockedTries || error == .notPermitted else { return }
        Task { [weak self, timing] in
            guard await HostedTiming.pause(timing.retryPause), self?.outgoing[id]?.lockedTries == tries else { return }
            self?.goOnSending(id)
        }
    }

    /// Holds a file this device receives, because it cannot write it now. What is here of it stays.
    func holdReceiving(_ id: UUID, _ error: HostedFileError) {
        guard var file = incoming[id], files.first(where: { $0.id == id })?.state.isOver == false else { return }
        file.isHeld = true
        file.attempt += 1
        file.lockedTries += 1
        file.refusedTries = error == .notPermitted ? file.refusedTries + 1 : 0
        incoming[id] = file
        guard file.refusedTries <= Self.maximumLockedTries else {
            say(HostedFileStop(id: id, reason: .notStored))
            return endFile(id, .failed(.notPermitted))
        }
        wait(id, for: .lockedHere)
        tell(HostedFileStop(id: id, reason: .paused))
        let tries = file.lockedTries
        guard tries <= Self.maximumLockedTries || error == .notPermitted else { return }
        Task { [weak self, timing] in
            guard await HostedTiming.pause(timing.retryPause), self?.incoming[id]?.lockedTries == tries else { return }
            self?.goOnReceiving(id)
        }
    }

    /// Tries a file held here again.
    private func goOnSending(_ id: UUID) {
        guard let file = outgoing[id], file.isHeldHere else { return }
        file.isHeldHere = false
        guard file.offer != nil else { return startPreparing(id) }
        guard let link else { return wait(id, for: .connection) }
        guard !file.isHeldThere else { return wait(id, for: .lockedThere) }
        startSending(id, over: link)
    }

    /// Asks the sender to offer a file held here again. The sender waits for that word, so the file is
    /// held until it is on its way: with no room for it now, it is tried again for as long as the
    /// connection lasts. A new connection starts every file anew.
    private func goOnReceiving(_ id: UUID) {
        guard incoming[id]?.isHeld == true, let link else { return }
        guard !tell(HostedFileStop(id: id, reason: .ready)) else {
            incoming[id]?.isHeld = false
            return
        }
        Task { [weak self, weak link, timing] in
            guard await HostedTiming.pause(timing.retryPause), let self, let link, self.link === link else { return }
            goOnReceiving(id)
        }
    }

    // MARK: The other side's file is locked

    /// The other device holds a file: nothing of it moves until it says so.
    func fileIsHeldThere(_ id: UUID) {
        if let file = outgoing[id] {
            file.isHeldThere = true
            file.attempt += 1
            file.brokenTries = 0
            file.task?.cancel()
        }
        wait(id, for: outgoing[id]?.isHeldHere == true ? .lockedHere : .lockedThere)
    }

    /// The other device can go on with a file it held.
    func fileIsReadyThere(_ id: UUID) {
        guard let file = outgoing[id], file.isHeldThere else { return }
        file.isHeldThere = false
        guard let link, !file.isHeldHere else { return }
        startSending(id, over: link)
    }

    /// Says something that only matters over this connection: a new one starts every file anew.
    ///
    /// - Returns: Whether it is on its way.
    @discardableResult
    private func tell(_ word: HostedFileStop) -> Bool {
        do {
            guard let link else { return false }
            try link.enqueue(.fileStop, word.bytes)
            return true
        } catch {
            ProximityAudit.log("hosted.file.wordNotSent", context: ["error": "\(error)"])
            return false
        }
    }
}
