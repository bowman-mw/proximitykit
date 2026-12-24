// HostedJoin.swift
// ProximityKit/HostedSession
//
// How two devices that have never met agree on a secret, and how they prove it again after a drop.
//
// The join, over the guest's first stream:
//   1. guest: a hash that commits to its throwaway key and a random value;
//   2. host: its own throwaway key and random value;
//   3. guest: the key and the random value it committed to.
// Then each side derives the secret from the key agreement and a hash of everything above and of the
// listing that was dialed, and says so in its first sealed frame.
//
// Why the commitment: the two people compare a six-digit number. If the guest showed its key first, a
// device in the middle could try keys by the million until both of its connections gave one number. With
// the commitment, whoever answers the guest has fixed its own key before it learns the guest's, and the
// guest cannot change its key afterwards, so a device in the middle gets one guess in a million a join.
// It can break a join off and try again, so both sides count the joins that were answered and not
// finished, and stop at `HostedJoinLimit.maximumUnfinished`.
//
// TLS on this radio accepts any certificate, so nothing here leans on it.

import CryptoKit
import Foundation

// MARK: - HostedJoinError

/// Why a join or a return was refused.
nonisolated enum HostedJoinError: Error, Equatable {
    /// The revealed key and random value are not the ones that were committed to.
    case brokenCommitment
    /// A message that does not belong at this step.
    case unexpectedMessage
    /// The other side speaks another version.
    case otherVersion
    /// The other side said no.
    case refused
}

// MARK: - HostedJoinMessage

/// The messages that go before there is a key to seal with. Each is one type byte and fixed-width fields.
nonisolated enum HostedJoinMessage: Equatable, Sendable {

    /// The join's version, inside every opening message.
    static let version: UInt8 = 1
    /// The width of every key, random value and hash.
    static let fieldBytes = 32
    /// The longest message, checked before a byte of one is read.
    static let maximumBytes = 2 + 2 * fieldBytes

    /// Guest: the hash of the key and random value it will reveal.
    case commit(Data)
    /// Host: its throwaway public key and random value.
    case answer(key: Data, random: Data)
    /// Guest: the key and random value it committed to.
    case reveal(key: Data, random: Data)
    /// Host: no.
    case refused
    /// Guest, after a drop: a fresh random value.
    case returning(random: Data)
    /// Host, to a returning guest: its own fresh random value.
    case returnAnswer(random: Data)

    /// The message's bytes.
    var bytes: Data {
        switch self {
        case .commit(let hash): return Data([1, Self.version]) + hash
        case .answer(let key, let random): return Data([2]) + key + random
        case .reveal(let key, let random): return Data([3]) + key + random
        case .refused: return Data([4])
        case .returning(let random): return Data([5, Self.version]) + random
        case .returnAnswer(let random): return Data([6]) + random
        }
    }

    /// Reads a message back, refusing any width but its own.
    init(bytes: Data) throws(HostedJoinError) {
        let all = [UInt8](bytes)
        guard let type = all.first else { throw .unexpectedMessage }
        let body = Data(all.dropFirst())
        let first = Data(body.prefix(Self.fieldBytes))
        let second = Data(body.dropFirst(Self.fieldBytes))
        switch (type, body.count) {
        case (1, 1 + Self.fieldBytes), (5, 1 + Self.fieldBytes):
            guard body.first == Self.version else { throw .otherVersion }
            let field = Data(body.dropFirst())
            self = type == 1 ? .commit(field) : .returning(random: field)
        case (2, 2 * Self.fieldBytes): self = .answer(key: first, random: second)
        case (3, 2 * Self.fieldBytes): self = .reveal(key: first, random: second)
        case (4, 0): self = .refused
        case (6, Self.fieldBytes): self = .returnAnswer(random: first)
        default: throw .unexpectedMessage
        }
    }

    /// A fresh random field, from the system's generator.
    static func randomField() -> Data {
        // R2: `fieldBytes` draws.
        Data((0..<fieldBytes).map { _ in UInt8.random(in: UInt8.min...UInt8.max) })
    }
}

// MARK: - HostedJoinTranscript

/// Everything both sides said, hashed. One changed byte anywhere changes the secret and the number.
nonisolated struct HostedJoinTranscript: Sendable {
    /// The namespace's hosted-session labels.
    let labels: ProximityNamespace.HostedSession
    /// The listing that was dialed.
    let listing: HostedListing
    /// The guest's commitment.
    let commitment: Data
    /// The host's public key.
    let hostKey: Data
    /// The host's random value.
    let hostRandom: Data
    /// The guest's public key.
    let guestKey: Data
    /// The guest's random value.
    let guestRandom: Data

    /// The hash of the whole transcript, under the transcript label.
    var hash: Data {
        var writer = CanonicalByteWriter()
        writer.appendByte(HostedJoinMessage.version)
        writer.appendString(listing.sessionID)
        switch listing.audience {
        case .anyone(let name, let number):
            writer.appendString(name)
            writer.appendString(number)
        case .returning(let mark):
            writer.appendString(mark)
        }
        // R2: five fields.
        for field in [commitment, hostKey, hostRandom, guestKey, guestRandom] {
            writer.appendLengthPrefixed(field)
        }
        return Data(SHA256.hash(data: labels.joinTranscriptV1.prefixBytes + writer.bytes))
    }

    /// The hash a guest commits to its key and random value with, tied to the listing it dials.
    static func commitment(
        to key: Data, random: Data, sessionID: String, labels: ProximityNamespace.HostedSession
    ) -> Data {
        var writer = CanonicalByteWriter()
        writer.appendString(sessionID)
        writer.appendLengthPrefixed(key)
        writer.appendLengthPrefixed(random)
        return Data(SHA256.hash(data: labels.joinCommitmentV1.prefixBytes + writer.bytes))
    }
}

// MARK: - HostedJoined

/// What a finished join gives each side.
nonisolated struct HostedJoined: Sendable {
    /// The pair's secret.
    let secret: HostedSecret
    /// The first connection's keys.
    let keys: HostedConnectionKeys
}

// MARK: - HostedGuestJoin

/// The guest's half of the join.
nonisolated struct HostedGuestJoin: Sendable {
    private let labels: ProximityNamespace.HostedSession
    private let listing: HostedListing
    private let key: Curve25519.KeyAgreement.PrivateKey
    private let random: Data

    /// A join to `listing` on a key made for this one dial.
    init(
        to listing: HostedListing, labels: ProximityNamespace.HostedSession,
        key: Curve25519.KeyAgreement.PrivateKey = .init(), random: Data = HostedJoinMessage.randomField()
    ) {
        self.labels = labels
        self.listing = listing
        self.key = key
        self.random = random
    }

    /// The hash of what ``reveal`` will say.
    var commitment: Data {
        HostedJoinTranscript.commitment(
            to: key.publicKey.rawRepresentation, random: random, sessionID: listing.sessionID, labels: labels
        )
    }

    /// The key and the random value, for the host once it has answered.
    var reveal: HostedJoinMessage {
        .reveal(key: key.publicKey.rawRepresentation, random: random)
    }

    /// The secret, once the host has answered.
    func finish(_ answer: HostedJoinMessage) throws -> HostedJoined {
        if case .refused = answer { throw HostedJoinError.refused }
        guard case .answer(let hostKey, let hostRandom) = answer else { throw HostedJoinError.unexpectedMessage }
        let transcript = HostedJoinTranscript(
            labels: labels, listing: listing, commitment: commitment, hostKey: hostKey,
            hostRandom: hostRandom, guestKey: key.publicKey.rawRepresentation, guestRandom: random
        )
        return try HostedSecret.agree(own: key, other: hostKey, transcript: transcript)
    }
}

// MARK: - HostedHostJoin

/// The host's half of the join, one for each connection that asks.
nonisolated struct HostedHostJoin: Sendable {
    private let labels: ProximityNamespace.HostedSession
    private let listing: HostedListing
    private let commitment: Data
    private let key: Curve25519.KeyAgreement.PrivateKey
    private let random: Data

    /// A join through `listing` by the guest that sent `commitment`, on a key made for this connection.
    init(
        through listing: HostedListing, commitment: Data, labels: ProximityNamespace.HostedSession,
        key: Curve25519.KeyAgreement.PrivateKey = .init(), random: Data = HostedJoinMessage.randomField()
    ) {
        self.labels = labels
        self.listing = listing
        self.commitment = commitment
        self.key = key
        self.random = random
    }

    /// The host's key and random value.
    var answer: HostedJoinMessage {
        .answer(key: key.publicKey.rawRepresentation, random: random)
    }

    /// The secret, once the guest has revealed what it committed to. A reveal that does not match is
    /// refused before the key in it is used for anything.
    func finish(_ reveal: HostedJoinMessage) throws -> HostedJoined {
        guard case .reveal(let guestKey, let guestRandom) = reveal else { throw HostedJoinError.unexpectedMessage }
        let expected = HostedJoinTranscript.commitment(
            to: guestKey, random: guestRandom, sessionID: listing.sessionID, labels: labels
        )
        guard expected == commitment else { throw HostedJoinError.brokenCommitment }
        let transcript = HostedJoinTranscript(
            labels: labels, listing: listing, commitment: commitment,
            hostKey: key.publicKey.rawRepresentation, hostRandom: random,
            guestKey: guestKey, guestRandom: guestRandom
        )
        return try HostedSecret.agree(own: key, other: guestKey, transcript: transcript)
    }
}

// MARK: - HostedJoinLimit

/// How many guesses at a matching number a device in the middle gets.
nonisolated enum HostedJoinLimit {
    /// The most joins one side answers, or gets answered, without one being finished. With ten tries at a
    /// million numbers, a device in the middle of one dial succeeds about once in 100,000 times.
    static let maximumUnfinished = 10
}

// MARK: - HostedSecret

/// The secret two joined devices share, for as long as they are a pair. Memory only: nothing stores it.
nonisolated struct HostedSecret: Sendable {

    /// What a value derived from the secret is for. Each is its own HKDF info, so none tells another.
    enum Use: String {
        case secret, checkNumber, binding, returnMark, connection
        case guestToHost, hostToGuest
    }

    /// The characters of a return mark: 16 bytes in hex.
    static let markLength = 32
    /// How many numbers there are to compare: six digits.
    private static let checkNumbers: UInt64 = 1_000_000

    private let labels: ProximityNamespace.HostedSession
    private let key: SymmetricKey

    /// The secret and the first connection's keys, from a key agreement and the whole transcript.
    static func agree(
        own: Curve25519.KeyAgreement.PrivateKey, other: Data, transcript: HostedJoinTranscript
    ) throws -> HostedJoined {
        let otherKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: other)
        let shared = try own.sharedSecretFromKeyAgreement(with: otherKey)
        let hash = transcript.hash
        // The salt is the namespace's own purpose, whole.
        let key = shared.hkdfDerivedSymmetricKey(
            using: SHA256.self, salt: transcript.labels.sessionKeysV1.data,
            sharedInfo: info(.secret, context: hash), outputByteCount: 32
        )
        let secret = HostedSecret(labels: transcript.labels, key: key)
        return HostedJoined(secret: secret, keys: secret.connectionKeys(context: hash))
    }

    /// Six digits for the two people to compare. Equal on both screens only when nobody sits between.
    var checkNumber: String {
        // R2: eight bytes.
        let value = bytes(for: .checkNumber).prefix(8).reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
        let digits = String(value % Self.checkNumbers)
        return String(repeating: "0", count: max(0, 6 - digits.count)) + digits
    }

    /// 32 bytes only these two devices can compute, for the app to sign when it pairs them for good.
    var binding: Data { bytes(for: .binding) }

    /// Whether `other` is this very secret.
    func isSame(as other: HostedSecret?) -> Bool {
        guard let other else { return false }
        return key == other.key
    }

    /// The mark a waiting host lists under `sessionID`, which tells nobody else anything.
    func returnMark(sessionID: String) -> String {
        let mark = bytes(for: .returnMark, context: Data(sessionID.utf8)).prefix(Self.markLength / 2)
        // R2: 16 bytes.
        return mark.map { String($0 >> 4, radix: 16) + String($0 & 0xF, radix: 16) }.joined()
    }

    /// Whether `listing` is the one this secret's host put up for its guest.
    func recognizes(_ listing: HostedListing) -> Bool {
        guard case .returning(let mark) = listing.audience else { return false }
        return mark == returnMark(sessionID: listing.sessionID)
    }

    /// The keys of a connection that returns after a drop: fresh, because both random values are.
    func returnKeys(sessionID: String, guestRandom: Data, hostRandom: Data) -> HostedConnectionKeys {
        var writer = CanonicalByteWriter()
        writer.appendString(sessionID)
        writer.appendLengthPrefixed(guestRandom)
        writer.appendLengthPrefixed(hostRandom)
        return connectionKeys(context: writer.bytes)
    }

    /// One key each way for one connection.
    private func connectionKeys(context: Data) -> HostedConnectionKeys {
        let connection = HostedSecret(labels: labels, key: derived(.connection, context: context))
        return HostedConnectionKeys(
            guestToHost: connection.derived(.guestToHost), hostToGuest: connection.derived(.hostToGuest),
            label: labels.sealedFrameV1
        )
    }

    /// 32 bytes derived for `use`, to show or to hand out: an authentication code under a key of its
    /// own purpose, so no key that seals anything ever leaves CryptoKit.
    private func bytes(for use: Use, context: Data = Data()) -> Data {
        let purpose = Self.info(use, context: context)
        return Data(HMAC<SHA256>.authenticationCode(for: purpose, using: derived(use, context: context)))
    }

    /// A key derived for `use`, under the namespace's session purpose.
    private func derived(_ use: Use, context: Data = Data()) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: key, salt: labels.sessionKeysV1.data,
            info: Self.info(use, context: context), outputByteCount: 32
        )
    }

    /// The HKDF info of `use` in `context`, both length-framed.
    private static func info(_ use: Use, context: Data) -> Data {
        var writer = CanonicalByteWriter()
        writer.appendString(use.rawValue)
        writer.appendLengthPrefixed(context)
        return writer.bytes
    }
}
