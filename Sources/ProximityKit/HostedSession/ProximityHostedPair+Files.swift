// ProximityHostedPair+Files.swift
// ProximityKit/HostedSession
//
// The two halves of a file crossing a pair, and how each carries on after a drop.
//
// The sending side opens a stream and offers the file on it; the receiving side answers with where to
// start, takes the pieces, checks the whole file and says how it went. After a drop the sender offers the
// same file again on a stream of the new connection, and the receiver, which knows the offer, answers
// with the end of its last whole piece without asking its app again.
//
// A send that is waiting when its connection drops never returns and never throws, cancelled or not. So
// nothing here waits for one: each try holds a number, a drop moves the number on, and a try whose number
// is old changes nothing when it does come back.
//
// A file the device has locked is held, not ended: see ProximityHostedPair+Locked.swift.

import Foundation

// MARK: - HostedOutgoingFile

/// A file this device sends. Letting go of it gives up its try.
final class HostedOutgoingFile {
    /// Where it is.
    let place: HostedFilePlace
    /// What is offered; nil until its SHA-256 is known.
    var offer: ProximityFileOffer?
    /// The number of the latest try. Only that one may change anything.
    var attempt = 0
    /// How often in a row a try broke while its connection held and nothing moved.
    var brokenTries = 0
    /// Whether this device has locked it.
    var isHeldHere = false
    /// Whether the other device has locked its copy.
    var isHeldThere = false
    /// How often in a row it was found locked here with nothing moving.
    var lockedTries = 0
    /// How often in a row it was refused though this device is not locked.
    var refusedTries = 0
    /// The try, or the hashing before the first.
    var task: Task<Void, Never>?

    /// The file at `place`, not hashed yet.
    init(at place: HostedFilePlace) { self.place = place }

    deinit { task?.cancel() }
}

// MARK: - HostedIncomingFile

/// A file this device receives.
struct HostedIncomingFile {
    /// What was offered.
    let offer: ProximityFileOffer
    /// The app's answer, asked for once.
    let answer: Task<ProximityFileAnswer, Never>
    /// The number of the latest try.
    var attempt = 0
    /// What is here so far; nil until the app said yes.
    var file: HostedPartialFile?
    /// Whether this device has locked it.
    var isHeld = false
    /// How often in a row it was found locked with nothing moving.
    var lockedTries = 0
    /// How often in a row it was refused though this device is not locked.
    var refusedTries = 0
}

// MARK: - Sending

public extension ProximityHostedPair {

    /// The most files under way at once, each way.
    static var maximumFilesAtOnce: Int { 4 }

    /// Offers a file to the other device and sends it once that device's app says yes. It carries on by
    /// itself after a drop, for as long as the pair lasts. The file must stay as it is until it is over.
    /// While the device keeps a protected file locked, on either side, the transfer is
    /// ``ProximityFileTransfer/State/waiting``; the session's `appBecameActive()` takes it on.
    ///
    /// - Parameters:
    ///   - url: The file, which this app can read.
    ///   - name: A token for the receiving app: see ``ProximityFileOffer/isUsableName(_:)``.
    /// - Returns: The transfer's id, to find it in ``files``.
    /// - Throws: ``ProximityHostedError`` when nobody is connected, the file or the name is unusable, or
    ///   ``maximumFilesAtOnce`` files are already on their way.
    @discardableResult
    func sendFile(at url: URL, named name: String) throws -> UUID {
        guard isConnected else { throw ProximityHostedError.notConnected }
        guard ProximityFileOffer.isUsableName(name) else { throw ProximityHostedError.unusableFileName }
        guard let byteCount = HostedFilePieces.size(of: url),
              (1...ProximityHostedLimits.fileBytesCeiling).contains(byteCount) else {
            throw ProximityHostedError.unusableFile
        }
        guard outgoing.count < Self.maximumFilesAtOnce else { throw ProximityHostedError.tooManyWaiting }
        let id = UUID()
        outgoing[id] = HostedOutgoingFile(at: HostedFilePlace(url, on: disk, isArriving: false))
        add(ProximityFileTransfer(id: id, name: name, byteCount: byteCount, direction: .sending, state: .preparing))
        startPreparing(id)
        return id
    }

    /// Ends a transfer, either way, on both devices. What the receiving device had of it is deleted.
    func cancelFile(_ id: UUID) {
        guard let transfer = files.first(where: { $0.id == id }), !transfer.state.isOver else { return }
        say(HostedFileStop(id: id, reason: .canceled))
        endFile(id, .failed(.canceledHere))
    }
}

extension ProximityHostedPair {

    /// How often in a row a file's stream may break, with its connection up and nothing moving.
    static let maximumBrokenTries = 3
    /// The most transfers that are over ``files`` keeps.
    static let maximumEndedFiles = 32
    /// The most bytes of an offer.
    static let offerCeiling = 1_024

    /// Starts hashing a file.
    func startPreparing(_ id: UUID) {
        guard let file = outgoing[id], let transfer = files.first(where: { $0.id == id }) else { return }
        change(id) { $0.state = .preparing }
        file.task = Task { [weak self, place = file.place] in
            await self?.prepare(id, at: place, name: transfer.name, byteCount: transfer.byteCount)
        }
    }

    /// Hashes the file, then offers it.
    private func prepare(_ id: UUID, at place: HostedFilePlace, name: String, byteCount: Int) async {
        do {
            let sha256 = try await HostedFilePieces.digest(of: place, byteCount: byteCount)
            guard outgoing[id] != nil else { return }
            outgoing[id]?.offer = ProximityFileOffer(id: id, name: name, byteCount: byteCount, sha256: sha256)
            guard let link else { return wait(id, for: .connection) }
            startSending(id, over: link)
        } catch let error as HostedFileError where error.isHeld {
            holdSending(id, error)
        } catch {
            guard outgoing[id] != nil else { return }
            endFile(id, .failed(.unreadable))
        }
    }

    /// Starts the next try at a file over `link`.
    func startSending(_ id: UUID, over link: HostedLink) {
        guard let file = outgoing[id], let offer = file.offer else { return }
        file.task?.cancel()
        file.attempt += 1
        let attempt = file.attempt
        file.task = Task { [weak self, place = file.place] in
            await self?.trySending(offer, from: place, attempt: attempt, over: link)
        }
        change(id) { $0.state = .asking }
    }

    /// One try, and what its end means.
    private func trySending(
        _ offer: ProximityFileOffer, from place: HostedFilePlace, attempt: Int, over link: HostedLink
    ) async {
        do {
            let state = try await sendRest(of: offer, from: place, attempt: attempt, over: link)
            guard outgoing[offer.id]?.attempt == attempt else { return }
            endFile(offer.id, state)
        } catch let error as HostedFileError where error.isHeld {
            guard outgoing[offer.id]?.attempt == attempt else { return }
            holdSending(offer.id, error)
        } catch HostedFileError.unreadable {
            guard outgoing[offer.id]?.attempt == attempt else { return }
            say(HostedFileStop(id: offer.id, reason: .unreadable))
            endFile(offer.id, .failed(.unreadable))
        } catch {
            await sendingBroke(offer.id, attempt: attempt, over: link, error: error)
        }
    }

    /// Offers the file, sends what the other device does not have, and reads its verdict.
    private func sendRest(
        of offer: ProximityFileOffer, from place: HostedFilePlace, attempt: Int, over link: HostedLink
    ) async throws -> ProximityFileTransfer.State {
        // One that was locked is looked at before the other device is asked for its answer again.
        if let tries = outgoing[offer.id]?.lockedTries, tries > 0 { try place.reader().close() }
        var stream = try await link.openStream()
        try await stream.send(.fileOffer, try JSONEncoder().encode(offer))
        let answer = try await stream.receive(ceiling: MemoryLayout<UInt64>.size)
        if answer.kind == .fileReceipt { return try Self.verdict(answer) }
        if answer.kind == .fileRefused { return Self.refusal(answer) }
        guard answer.kind == .fileGo, let offset = Self.offset(answer.payload, in: offer) else {
            throw HostedFileError.unexpected
        }
        guard outgoing[offer.id]?.attempt == attempt else { throw HostedFileError.overtaken }
        change(offer.id) { transfer in
            if attempt > 1 { transfer.carriedOnFrom.append(offset) }
            transfer.state = .moving
            transfer.bytesMoved = offset
        }
        try await HostedFilePieces.send(place, from: offset, byteCount: offer.byteCount, on: &stream) { [weak self] in
            await self?.sent($0, of: offer.id, attempt: attempt)
        }
        guard outgoing[offer.id]?.attempt == attempt else { throw HostedFileError.overtaken }
        change(offer.id) { $0.state = .checking }
        return try Self.verdict(try await stream.receive(ceiling: 1))
    }

    /// Notes how far a file has gone.
    private func sent(_ position: Int, of id: UUID, attempt: Int) {
        guard outgoing[id]?.attempt == attempt else { return }
        outgoing[id]?.brokenTries = 0
        outgoing[id]?.lockedTries = 0
        outgoing[id]?.refusedTries = 0
        change(id) { $0.bytesMoved = position }
    }

    /// A try broke. With its connection gone the file waits for the next one; a stream that breaks while
    /// the connection holds is tried again a few times, because it can break a moment before the
    /// connection, or the word that the file is over, gets here.
    private func sendingBroke(_ id: UUID, attempt: Int, over link: HostedLink, error: any Error) async {
        guard outgoing[id]?.attempt == attempt else { return }
        ProximityAudit.log("hosted.file.sendBroke", context: ["error": "\(error)"])
        wait(id, for: .connection)
        guard await HostedTiming.pause(timing.retryPause), outgoing[id]?.attempt == attempt,
              self.link === link, link.isOpen else { return }
        let tries = (outgoing[id]?.brokenTries ?? 0) + 1
        outgoing[id]?.brokenTries = tries
        guard tries <= Self.maximumBrokenTries else {
            say(HostedFileStop(id: id, reason: .canceled))
            return endFile(id, .failed(.broken))
        }
        startSending(id, over: link)
    }

    /// Where the other device wants a file to start: a whole piece's edge, or its very end.
    private static func offset(_ payload: Data, in offer: ProximityFileOffer) -> Int? {
        guard payload.count == MemoryLayout<UInt64>.size else { return nil }
        // R2: eight bytes.
        let value = payload.reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
        guard value <= UInt64(offer.byteCount) else { return nil }
        let offset = Int(value)
        return HostedFilePieces.wholeLength(of: offset, byteCount: offer.byteCount) == offset ? offset : nil
    }

    /// Why a file was refused: for good a while ago, or by the app now.
    private static func refusal(_ frame: HostedFrame) -> ProximityFileTransfer.State {
        guard let byte = frame.payload.first, let reason = HostedFileStop.Reason(rawValue: byte) else {
            return .failed(.refused)
        }
        switch reason {
        case .canceled: return .failed(.canceledThere)
        case .notStored: return .failed(.notStored)
        case .unreadable, .paused, .ready: return .failed(.refused)
        }
    }

    /// What a receipt says.
    private static func verdict(_ receipt: HostedFrame) throws -> ProximityFileTransfer.State {
        guard receipt.kind == .fileReceipt, let answer = receipt.payload.first, receipt.payload.count == 1 else {
            throw HostedFileError.unexpected
        }
        return answer == 1 ? .finished : .failed(.wrongContent)
    }
}

// MARK: - Receiving

extension ProximityHostedPair {

    /// Serves one stream the other device opened: a file it offers, for the first time or again.
    func serveFile(on stream: HostedSealedStream, over link: HostedLink) async {
        var stream = stream
        var id: UUID?
        do {
            let frame = try await stream.receive(ceiling: Self.offerCeiling)
            // An offer that was under way when its guest was let go is not the next guest's.
            guard self.link === link else { throw HostedFileError.overtaken }
            guard frame.kind == .fileOffer else { throw HostedFileError.unexpected }
            let offer = try JSONDecoder().decode(ProximityFileOffer.self, from: frame.payload)
            id = offer.id
            try await take(offer, on: &stream, over: link)
        } catch let error as HostedFileError where error.isHeld {
            guard let id, self.link === link else { return }
            holdReceiving(id, error)
        } catch HostedFileError.notStored {
            guard let id, incoming[id] != nil, self.link === link else { return }
            say(HostedFileStop(id: id, reason: .notStored))
            endFile(id, .failed(.notStored))
        } catch {
            // The sender comes back with the same offer, over this connection or the next.
            ProximityAudit.log("hosted.file.receiveBroke", context: ["error": "\(error)"])
            guard let id, self.link === link, incoming[id]?.file != nil else { return }
            wait(id, for: .connection)
        }
    }

    /// Answers an offer, and takes the file when the app said yes.
    private func take(_ offer: ProximityFileOffer, on stream: inout HostedSealedStream, over link: HostedLink) async throws {
        guard let answer = answer(to: offer) else {
            return try await stream.send(.fileRefused, isLast: true)
        }
        incoming[offer.id]?.attempt += 1
        let attempt = incoming[offer.id]?.attempt ?? 0
        let answered = await answer.value
        guard self.link === link, incoming[offer.id]?.attempt == attempt else { throw HostedFileError.overtaken }
        if let over = files.first(where: { $0.id == offer.id })?.state, over.isOver {
            return try await sayOver(over, on: &stream)
        }
        guard case .accept(let destination) = answered else {
            endFile(offer.id, .failed(.refused))
            return try await stream.send(.fileRefused, isLast: true)
        }
        let file = try incoming[offer.id]?.file ?? HostedPartialFile(for: destination, byteCount: offer.byteCount, on: disk)
        incoming[offer.id]?.file = file
        incoming[offer.id]?.isHeld = false
        try await receiveRest(of: offer, into: file, attempt: attempt, on: &stream)
    }

    /// Takes what is missing, checks the whole file and says how it went.
    private func receiveRest(
        of offer: ProximityFileOffer, into file: HostedPartialFile, attempt: Int, on stream: inout HostedSealedStream
    ) async throws {
        let turn = try file.takeTurn()
        change(offer.id) { transfer in
            if attempt > 1 { transfer.carriedOnFrom.append(turn.offset) }
            transfer.state = .moving
            transfer.bytesMoved = turn.offset
        }
        var go = CanonicalByteWriter()
        go.appendUInt64(UInt64(turn.offset))
        try await stream.send(.fileGo, go.bytes)
        try await HostedFilePieces.receive(into: file, turn: turn, on: &stream) { [weak self] in
            await self?.arrived($0, of: offer.id, attempt: attempt)
        }
        guard incoming[offer.id]?.attempt == attempt else { throw HostedFileError.overtaken }
        change(offer.id) { $0.state = .checking }
        let isRight = try await file.finish(sha256: offer.sha256, turn: turn)
        // A cancel that came while the file was being moved has won, and has deleted it.
        guard let now = files.first(where: { $0.id == offer.id })?.state, now == .finished || !now.isOver else {
            throw HostedFileError.overtaken
        }
        let state: ProximityFileTransfer.State = isRight ? .finished : .failed(.wrongContent)
        endFile(offer.id, state)
        try await sayOver(state, on: &stream)
    }

    /// Tells the sender how a file ended.
    private func sayOver(_ state: ProximityFileTransfer.State, on stream: inout HostedSealedStream) async throws {
        switch state {
        case .finished: try await stream.send(.fileReceipt, Data([1]), isLast: true)
        case .failed(.wrongContent): try await stream.send(.fileReceipt, Data([0]), isLast: true)
        case .failed(.canceledHere):
            try await stream.send(.fileRefused, Data([HostedFileStop.Reason.canceled.rawValue]), isLast: true)
        case .failed(.notStored):
            try await stream.send(.fileRefused, Data([HostedFileStop.Reason.notStored.rawValue]), isLast: true)
        case .failed, .preparing, .asking, .moving, .waiting, .checking:
            try await stream.send(.fileRefused, isLast: true)
        }
    }

    /// The app's answer to `offer`, asked for the first time it is seen; nil for an offer that is not
    /// put to the app at all.
    private func answer(to offer: ProximityFileOffer) -> Task<ProximityFileAnswer, Never>? {
        guard offer.isWellFormed, !stoppedUnseen.contains(offer.id) else { return nil }
        if let known = incoming[offer.id] {
            return known.offer == offer ? known.answer : nil
        }
        // R2: bounded by the files kept.
        let underWay = files.filter { $0.direction == .receiving && !$0.state.isOver }.count
        guard underWay < Self.maximumFilesAtOnce, offer.byteCount <= limits.fileBytes, outgoing[offer.id] == nil,
              !files.contains(where: { $0.id == offer.id }), let onFileOffer else { return nil }
        let answer = Task { await onFileOffer(offer) }
        incoming[offer.id] = HostedIncomingFile(offer: offer, answer: answer)
        add(ProximityFileTransfer(
            id: offer.id, name: offer.name, byteCount: offer.byteCount, direction: .receiving, state: .asking
        ))
        return answer
    }

    /// Notes how much of a file is here.
    private func arrived(_ position: Int, of id: UUID, attempt: Int) {
        guard incoming[id]?.attempt == attempt else { return }
        incoming[id]?.lockedTries = 0
        incoming[id]?.refusedTries = 0
        change(id) { transfer in
            transfer.state = .moving
            transfer.bytesMoved = position
        }
    }
}

// MARK: - Both ways

extension ProximityHostedPair {

    /// A connection is up: says every stop again, because the last ones may have been lost with the
    /// connection before, and carries every file on, held ones too.
    func carryFilesOn(over link: HostedLink) {
        // R2: bounded by `maximumEndedFiles`, by `maximumFilesAtOnce` and by the files kept.
        for stop in stops { enqueue(stop) }
        for file in outgoing.values where file.offer != nil {
            file.isHeldThere = false
            file.isHeldHere = false
        }
        carryLockedFilesOn()
        for id in outgoing.keys { startSending(id, over: link) }
    }

    /// The connection is gone: every try is given up on, from outside.
    func suspendFiles() {
        // R2: bounded by `maximumFilesAtOnce` and the files kept.
        for id in outgoing.keys where outgoing[id]?.offer != nil {
            outgoing[id]?.attempt += 1
            outgoing[id]?.task?.cancel()
            wait(id, for: outgoing[id]?.isHeldHere == true ? .lockedHere : .connection)
        }
        for id in incoming.keys {
            incoming[id]?.attempt += 1
            let transfer = files.first { $0.id == id }
            guard transfer?.state == .moving || transfer?.state == .checking || transfer?.waitingFor == .lockedThere else { continue }
            wait(id, for: .connection)
        }
    }

    /// The pair is over: every file with it.
    func endFiles() {
        // R2: bounded by the files kept.
        for transfer in files where !transfer.state.isOver {
            endFile(transfer.id, .failed(.sessionEnded))
        }
        incoming = [:]
        stops = []
        stoppedUnseen = []
    }

    /// The other device says a file is over.
    func fileStopArrived(_ payload: Data) {
        guard let stop = HostedFileStop(bytes: payload) else { return }
        guard let transfer = files.first(where: { $0.id == stop.id }) else {
            guard stop.reason != .paused, stop.reason != .ready else { return }
            // The stop can overtake the offer, which crosses on a stream of its own.
            stoppedUnseen = stoppedUnseen.suffix(Self.maximumEndedFiles - 1) + [stop.id]
            return
        }
        guard !transfer.state.isOver else { return }
        switch stop.reason {
        case .canceled: endFile(stop.id, .failed(.canceledThere))
        case .unreadable: endFile(stop.id, .failed(.unreadable))
        case .notStored: endFile(stop.id, .failed(.notStored))
        case .paused: fileIsHeldThere(stop.id)
        case .ready: fileIsReadyThere(stop.id)
        }
    }

    /// Tells the other device a file is over, now and each time it is back: hearing it twice changes
    /// nothing, and a stop said into a connection that was already gone would be lost.
    func say(_ stop: HostedFileStop) {
        stops = stops.suffix(Self.maximumEndedFiles - 1) + [stop]
        enqueue(stop)
    }

    private func enqueue(_ stop: HostedFileStop) {
        do {
            try link?.enqueue(.fileStop, stop.bytes)
        } catch {
            ProximityAudit.log("hosted.file.stopNotSent", context: ["error": "\(error)"])
        }
    }

    /// Ends a file here: its tries, and, unless it arrived whole, what is on disk of it. How a file ended
    /// is final, so the first end wins.
    func endFile(_ id: UUID, _ state: ProximityFileTransfer.State) {
        guard files.first(where: { $0.id == id })?.state.isOver == false else { return }
        outgoing[id]?.task?.cancel()
        outgoing[id] = nil
        incoming[id]?.answer.cancel()
        if state != .finished { incoming[id]?.file?.discard() }
        incoming[id]?.file = nil
        change(id) { $0.state = state }
        // R2: bounded by the files kept: drops the oldest one that is over past the cap.
        guard files.filter(\.state.isOver).count > Self.maximumEndedFiles,
              let oldest = files.firstIndex(where: \.state.isOver) else { return }
        incoming[files[oldest].id] = nil
        files.remove(at: oldest)
    }

    /// Lists a new transfer.
    private func add(_ transfer: ProximityFileTransfer) {
        guard !files.contains(where: { $0.id == transfer.id }) else { return }
        files.append(transfer)
        onFileChange?(transfer)
    }

    /// Lets a transfer that is not over wait.
    func wait(_ id: UUID, for reason: ProximityFileTransfer.WaitReason) {
        change(id) { transfer in
            transfer.state = .waiting
            transfer.waitingFor = reason
        }
    }

    /// Changes a listed transfer that is not over, and says so.
    func change(_ id: UUID, _ edit: (inout ProximityFileTransfer) -> Void) {
        guard let index = files.firstIndex(where: { $0.id == id }), !files[index].state.isOver else { return }
        var transfer = files[index]
        edit(&transfer)
        if transfer.state != .waiting { transfer.waitingFor = nil }
        guard transfer != files[index] else { return }
        files[index] = transfer
        onFileChange?(transfer)
    }
}
