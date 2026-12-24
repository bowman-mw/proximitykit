// HostedSeal.swift
// ProximityKit/HostedSession
//
// The sealing of everything after the join. One key per direction, fresh per connection; a nonce made
// of the stream and a counter, so no two frames under one key share one; and the stream, the counter
// and the kind of frame authenticated with the contents, so a frame cannot be moved to another stream,
// repeated, dropped, reordered or passed off as another kind.

import CryptoKit
import Foundation

// MARK: - HostedFrameKind

/// What a sealed frame is. Readable on the wire inside TLS, and authenticated.
nonisolated enum HostedFrameKind: UInt8, Sendable {
    /// The guest's first frame: its name. Proves it holds the join's secret.
    case hello = 1
    /// The host's answer to a hello or a return: in.
    case welcome = 2
    /// The guest's first frame after a drop. Proves it holds the pair's secret.
    case back = 3
    /// Still here.
    case beat = 4
    /// The app's bytes.
    case message = 5
    /// Leaving for good.
    case goodbye = 6
    /// A file is over: canceled, or one side cannot go on.
    case fileStop = 7
    /// The first frame of a file's stream: what is offered.
    case fileOffer = 16
    /// The receiver's yes, and where to start.
    case fileGo = 17
    /// The receiver's no.
    case fileRefused = 18
    /// One piece of a file.
    case filePiece = 19
    /// The receiver's verdict on the whole file.
    case fileReceipt = 20
}

// MARK: - HostedFrame

/// One opened frame.
nonisolated struct HostedFrame: Equatable, Sendable {
    /// What it is.
    let kind: HostedFrameKind
    /// Its contents.
    let payload: Data
}

// MARK: - HostedSealError

/// Why a frame could not be sealed or opened. Either way its connection is over.
nonisolated enum HostedSealError: Error, Equatable {
    /// The stream or the counter ran past what a nonce can hold.
    case spent
    /// Too short, of no known kind, or not what the other side sealed next on this stream.
    case notAuthentic
    /// This stream's keys were already handed out.
    case streamReused
}

// MARK: - HostedConnectionKeys

/// The two keys of one connection.
nonisolated struct HostedConnectionKeys: Sendable {
    /// Seals what the guest sends.
    let guestToHost: SymmetricKey
    /// Seals what the host sends.
    let hostToGuest: SymmetricKey
    /// The namespace's label at the front of every frame's authenticated data.
    let label: ProximityCryptographicPurpose

    /// The sealing and opening state of one stream, for one side. A connection asks once per stream:
    /// ``HostedStreamBook`` holds it to that, because a second one would repeat the nonces.
    func seals(streamID: UInt64, asHost: Bool) throws -> (seal: HostedSeal, open: HostedSeal) {
        guard streamID <= UInt64(UInt32.max) else { throw HostedSealError.spent }
        let guest = HostedSeal(key: guestToHost, label: label, streamID: UInt32(streamID))
        let host = HostedSeal(key: hostToGuest, label: label, streamID: UInt32(streamID))
        return asHost ? (seal: host, open: guest) : (seal: guest, open: host)
    }
}

// MARK: - HostedStreamBook

/// The streams of one connection whose keys were handed out, each once.
nonisolated struct HostedStreamBook: Sendable {
    /// The most streams one connection may carry. Every try at a file takes one.
    static let maximumStreams = 4_096

    private var claimed: Set<UInt64> = []

    /// Notes `streamID`.
    ///
    /// - Throws: ``HostedSealError/streamReused`` the second time, ``HostedSealError/spent`` past the cap.
    mutating func claim(_ streamID: UInt64) throws {
        guard claimed.count < Self.maximumStreams else { throw HostedSealError.spent }
        guard claimed.insert(streamID).inserted else { throw HostedSealError.streamReused }
    }
}

// MARK: - HostedSeal

/// One direction of one stream: seals its frames in order, or opens them in that same order.
nonisolated struct HostedSeal: Sendable {

    /// The most frames one stream may carry in one direction.
    static let frameLimit: UInt64 = 1 << 40
    /// The bytes sealing adds: the kind, and ChaCha20-Poly1305's tag.
    static let overheadBytes = 1 + 16

    private let key: SymmetricKey
    private let label: ProximityCryptographicPurpose
    private let streamID: UInt32
    private var counter: UInt64 = 0

    /// The state of a stream nothing was sent on yet.
    init(key: SymmetricKey, label: ProximityCryptographicPurpose, streamID: UInt32) {
        self.key = key
        self.label = label
        self.streamID = streamID
    }

    /// Seals the stream's next frame.
    mutating func seal(_ kind: HostedFrameKind, _ payload: Data) throws -> Data {
        guard counter < Self.frameLimit else { throw HostedSealError.spent }
        // The nonce is a stream and a counter that no other frame under this key has.
        let box = try ChaChaPoly.seal(
            payload, using: key, nonce: ChaChaPoly.Nonce(data: nonce()), authenticating: authenticated(kind)
        )
        counter += 1
        return Data([kind.rawValue]) + box.ciphertext + box.tag
    }

    /// Opens the stream's next frame. Nothing but the exact frame sealed next by the other side opens.
    mutating func open(_ frame: Data) throws -> HostedFrame {
        guard counter < Self.frameLimit else { throw HostedSealError.spent }
        guard frame.count >= Self.overheadBytes, let first = frame.first,
              let kind = HostedFrameKind(rawValue: first) else { throw HostedSealError.notAuthentic }
        let sealed = Data(frame.dropFirst())
        do {
            let box = try ChaChaPoly.SealedBox(
                nonce: ChaChaPoly.Nonce(data: nonce()), ciphertext: sealed.dropLast(16), tag: sealed.suffix(16)
            )
            let payload = try ChaChaPoly.open(box, using: key, authenticating: authenticated(kind))
            counter += 1
            return HostedFrame(kind: kind, payload: payload)
        } catch {
            throw HostedSealError.notAuthentic
        }
    }

    /// 12 bytes: the stream, then the counter.
    private func nonce() -> Data {
        var writer = CanonicalByteWriter()
        writer.appendUInt64(counter)
        let stream = Data([24, 16, 8, 0].map { UInt8(truncatingIfNeeded: streamID >> UInt32($0)) })
        return stream + writer.bytes
    }

    /// The label, then the stream, the counter and the kind, each of fixed width.
    private func authenticated(_ kind: HostedFrameKind) -> Data {
        var writer = CanonicalByteWriter()
        writer.appendUInt64(UInt64(streamID))
        writer.appendUInt64(counter)
        writer.appendByte(kind.rawValue)
        return label.data + writer.bytes
    }
}
