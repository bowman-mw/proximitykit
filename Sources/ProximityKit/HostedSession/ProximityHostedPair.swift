// ProximityHostedPair.swift
// ProximityKit/HostedSession
//
// What two joined devices share, the same object on both sides: the number to compare, the value to
// sign, messages and files. It outlives a dropped connection, and ends with the pair.

import Foundation
import Observation

/// Two joined devices: messages and files between them, and what proves they are the same two.
///
/// A ``ProximityHostedSession`` and a ``ProximityGuestSession`` each hold one, for their whole life. It
/// is empty until a guest is in, stays through a drop, and is empty again when the pair ends. Everything
/// it sends is sealed under keys only the two devices hold, fresh for every connection.
@Observable
public final class ProximityHostedPair {

    /// Whether the other device is connected now.
    public private(set) var isConnected = false
    /// The other device's name, cleaned; nil with no pair. Anyone can give any name.
    public private(set) var peerName: String?
    /// Six digits for the two people to compare: equal on both screens only when no third device sits
    /// between them. Nil with no pair; the same for as long as the pair lasts.
    public private(set) var checkNumber: String?
    /// 32 bytes only these two devices can compute, the same on both for as long as the pair lasts. An
    /// app that pairs the devices for good signs it with each device's own identity key, which ties
    /// those identities to this very connection. Nil with no pair.
    public private(set) var binding: Data?
    /// What the live connection runs over; nil while there is none.
    public private(set) var route: ProximityHostedRoute?
    /// The files of this pair, oldest first: every one under way, and the last ones that are over.
    public internal(set) var files: [ProximityFileTransfer] = []

    /// Called with each message, in the order it was sent.
    @ObservationIgnored public var onMessage: ((Data) -> Void)?
    /// Asked before a byte of a file arrives. Take as long as a person needs; with none set, every
    /// offer is refused. An offer is asked about once, however often its connection drops meanwhile.
    @ObservationIgnored public var onFileOffer: ((ProximityFileOffer) async -> ProximityFileAnswer)?
    /// Called each time one of ``files`` changes.
    @ObservationIgnored public var onFileChange: ((ProximityFileTransfer) -> Void)?

    /// The sizes the app accepts.
    @ObservationIgnored let limits: ProximityHostedLimits
    /// ProximityKit's own waits.
    @ObservationIgnored let timing: HostedTiming
    /// The file system the files are on.
    @ObservationIgnored var disk = HostedDisk.system
    /// The pair's secret; nil with no pair. Memory only.
    @ObservationIgnored private(set) var secret: HostedSecret?
    /// The live link; nil while there is none.
    @ObservationIgnored private(set) var link: HostedLink?
    /// The files this device sends, by id.
    @ObservationIgnored var outgoing: [UUID: HostedOutgoingFile] = [:]
    /// The files this device receives, by id, and the last ones that are over.
    @ObservationIgnored var incoming: [UUID: HostedIncomingFile] = [:]
    /// The last stops said, to say again when the other device is back.
    @ObservationIgnored var stops: [HostedFileStop] = []
    /// Files stopped before their offer was read, so that offer is never put to the app.
    @ObservationIgnored var stoppedUnseen: [UUID] = []

    /// A pair of nobody yet.
    init(limits: ProximityHostedLimits, timing: HostedTiming) {
        self.limits = limits
        self.timing = timing
    }

    isolated deinit {
        link?.close()
        endFiles()
    }

    // MARK: Messages

    /// Sends a small message. Messages arrive in order and whole, or not at all when the connection
    /// drops first: this returns once the message waits to go, so an app that must know asks its other
    /// side to answer. Both apps need the same ``ProximityHostedLimits/messageBytes``: a message over
    /// the receiver's limit is a broken rule, and ends the connection.
    ///
    /// - Parameter message: 1 to ``ProximityHostedLimits/messageBytes`` bytes.
    /// - Throws: ``ProximityHostedError/notConnected``, ``ProximityHostedError/messageSize`` or
    ///   ``ProximityHostedError/tooManyWaiting``.
    public func send(_ message: Data) throws {
        guard let link, isConnected else { throw ProximityHostedError.notConnected }
        guard !message.isEmpty, message.count <= limits.messageBytes else { throw ProximityHostedError.messageSize }
        try link.enqueue(.message, message)
    }

    // MARK: Life, for the sessions

    /// Two devices joined.
    ///
    /// - Returns: False when there is a pair already. Then nothing changed, and the caller must not attach.
    func begin(secret: HostedSecret, peerName: String) -> Bool {
        guard self.secret == nil else { return false }
        self.secret = secret
        self.peerName = peerName
        checkNumber = secret.checkNumber
        binding = secret.binding
        return true
    }

    /// A connection of this pair is up.
    func attach(_ link: HostedLink, route: ProximityHostedRoute) {
        guard secret != nil, link.isOpen else { return }
        self.link?.close()
        self.link = link
        self.route = route
        isConnected = true
        // Each asks whether the link is still the pair's: an older one must never speak for a new guest.
        link.onMessage = { [weak self, weak link] message in
            guard let self, let link, self.link === link else { return }
            received(message)
        }
        link.onFileStop = { [weak self, weak link] stop in
            guard let self, let link, self.link === link else { return }
            fileStopArrived(stop)
        }
        link.onStream = { [weak self, weak link] stream in
            guard let self, let link, self.link === link else { return }
            await serveFile(on: stream, over: link)
        }
        carryFilesOn(over: link)
    }

    /// The connection is gone; the pair stays.
    func detach() {
        guard isConnected || link != nil else { return }
        link?.close()
        link = nil
        route = nil
        isConnected = false
        suspendFiles()
    }

    /// The pair is over for good: its secret is forgotten, its files end, and nobody can return to it.
    ///
    /// - Parameter goodbye: Whether to tell the other device.
    func finish(goodbye: Bool) {
        let leaving = link
        link = nil
        route = nil
        isConnected = false
        secret = nil
        peerName = nil
        checkNumber = nil
        binding = nil
        endFiles()
        guard let leaving, goodbye else {
            leaving?.close()
            return
        }
        // The task holds the link until its goodbye is out.
        Task { await leaving.leave() }
    }

    private func received(_ message: Data) {
        guard isConnected, message.count <= limits.messageBytes else { return }
        onMessage?(message)
    }
}
