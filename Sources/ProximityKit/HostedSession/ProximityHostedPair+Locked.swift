// ProximityHostedPair+Locked.swift
// ProximityKit/HostedSession
//
// A file the device locks in the middle of its transfer. The side whose file it is holds the transfer and
// says so; the other side holds it too. It goes on from the last whole piece: after a short pause, a few
// times, then when the app says it is active again, or when the guest returns after a drop.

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
            goOnSending(id)
        }
        for id in incoming.keys {
            incoming[id]?.lockedTries = 0
            goOnReceiving(id)
        }
    }

    // MARK: This side's file is locked

    /// Holds a file this device sends, because it cannot read it now.
    func holdSending(_ id: UUID) {
        guard let file = outgoing[id] else { return }
        file.isHeldHere = true
        file.lockedTries += 1
        if file.offer != nil { file.attempt += 1 }
        change(id) { $0.state = .waiting }
        tell(HostedFileStop(id: id, reason: .paused))
        let tries = file.lockedTries
        guard tries <= Self.maximumLockedTries else { return }
        Task { [weak self, timing] in
            guard await HostedTiming.pause(timing.retryPause), self?.outgoing[id]?.lockedTries == tries else { return }
            self?.goOnSending(id)
        }
    }

    /// Holds a file this device receives, because it cannot write it now. What is here of it stays.
    func holdReceiving(_ id: UUID) {
        guard incoming[id] != nil, files.first(where: { $0.id == id })?.state.isOver == false else { return }
        incoming[id]?.isHeld = true
        incoming[id]?.lockedTries += 1
        incoming[id]?.attempt += 1
        change(id) { $0.state = .waiting }
        tell(HostedFileStop(id: id, reason: .paused))
        let tries = incoming[id]?.lockedTries ?? 0
        guard tries <= Self.maximumLockedTries else { return }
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
        guard let link, !file.isHeldThere else { return }
        startSending(id, over: link)
    }

    /// Asks the sender to offer a file held here again.
    private func goOnReceiving(_ id: UUID) {
        guard incoming[id]?.isHeld == true else { return }
        incoming[id]?.isHeld = false
        tell(HostedFileStop(id: id, reason: .ready))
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
        change(id) { $0.state = .waiting }
    }

    /// The other device can go on with a file it held.
    func fileIsReadyThere(_ id: UUID) {
        guard let file = outgoing[id], file.isHeldThere else { return }
        file.isHeldThere = false
        guard let link, !file.isHeldHere else { return }
        startSending(id, over: link)
    }

    /// Says something that only matters over this connection: a new one starts every file anew.
    private func tell(_ word: HostedFileStop) {
        do {
            try link?.enqueue(.fileStop, word.bytes)
        } catch {
            ProximityAudit.log("hosted.file.wordNotSent", context: ["error": "\(error)"])
        }
    }
}
