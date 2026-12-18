import Foundation

// MARK: - ProximityPairAdvertisement

/// What the pair session's radio (the recipe-share radio) publishes in its Bonjour TXT record, and
/// what it believes reading one back — as pure functions over `[String: String]`, so the whole
/// vocabulary settles at tier 1.
///
/// The counterpart of ``MeshLinkAdvertisement`` and ``PresenceAdvertisement`` for the third radio,
/// and a separate type for the same reason they are separate from each other: the three publish
/// disjoint vocabularies. This one carries `v`, `sid`, `mode`, the optional friend tags (`t`, `t1`),
/// the optional `name`, the `si` flag (0.3.0) and the optional `f` list (0.3.1), and there is deliberately
/// no room in it for anything else.
///
/// ## Who sees the name (SEC-L29, 0.2.0)
///
/// The `name` is published only when the host opts in to showing it to everyone
/// (``ProximityPairSession/setNameDisclosure(toEveryone:friendTags:)``, off by default). Otherwise the
/// record carries the host's rotating pairwise friend tags instead: opaque per-pair, per-epoch values
/// that only the two members of a pair can derive, so a kept friend's phone matches one and names the
/// row from its own records, and a stranger sees a record with no name at all. The tags are chunked
/// exactly as ``PresenceAdvertisement`` chunks its own (at most two 240-byte values), and the host
/// derives them under a purpose of its own so they never equal the tags its presence radio publishes.
///
/// ## The split of ownership, which is the point of this type
///
/// The **owner** (``ProximityPairSession``) contributes `v`, its profile's `mode` and the
/// byte-bounded `name` — the fields a picker row is rendered from. The **radio**
/// (``NetworkPairSession``) contributes `sid`, because under QUIC the session id is minted
/// with the instance name and the TLS identity and is replaced with them at every `start()` and
/// every resume. Neither half can publish alone, and ``publishedFields(from:sessionID:)`` is the
/// one place they are joined.
///
/// ## Why the entries cannot overflow
///
/// DNS-SD (RFC 6763 §6.1) gives each TXT entry a single length byte, so one `key=value` string may
/// not exceed ``maxEntryByteCount``. Every value here is bounded well under that before it
/// arrives: `sid` is a 36-character UUID, `name` is capped at
/// ``MeshLinkAdvertisement/maxFieldValueLength`` bytes by ``ProximityPairAdvertisedName``, `v` is a
/// frozen token, and `mode` is the pair profile's frozen token, which ``ProximityPairSession`` holds
/// to that same byte bound. The fields are published through
/// ``MeshLinkAdvertisement/publishedFields(from:)``, which drops an empty or over-long value
/// rather than truncating it, so the bound holds by construction — and
/// ``entriesFitTheTXTLimit(_:)`` is the assertion that says so out loud. Presence needed chunking
/// here (24 tags were 311 bytes); this record's worst case is ~150.
///
/// Every key and value is a frozen wire token in English, never localized.
nonisolated enum ProximityPairAdvertisement {

    /// The advertisement version key. A reader that does not see ``version`` under it believes
    /// nothing else in the record.
    static let versionKey = "v"

    /// The only version this build publishes or believes.
    static let version = "1"

    /// The key carrying the radio's per-start session id — the token an inbound dialer claims in
    /// its ``ProximityPairDialHello`` and the one this device excludes its own echo by.
    static let sessionIDKey = "sid"

    /// The key carrying the sender's chosen display name, absent when it cannot be published.
    static let nameKey = "name"

    /// Friend tags this record may carry: the same cap the presence radio puts on its own roster, so a
    /// record never needs more than ``PresenceAdvertisement/maxChunks`` chunks.
    static let maxFriendTags = 24

    /// The key naming which kind of pair session this registration belongs to: its value is the pair
    /// profile's `advertisementMode` (Fernlet's recipe profile: `recipe`).
    static let modeKey = "mode"

    /// The key saying this build reads a sealed introduction on the pair radio (0.3.0): present, with
    /// ``sealedIntroductionValue``, or absent. A release before 0.3.0 neither publishes nor reads it, and
    /// is introduced to as a device the host does not recognize. A plain claim, never evidence: the holder
    /// of a copied record that carries it is sent frames only the friend opens, and one that drops it is a
    /// device nobody recognizes, which learns a lasting key only if the person here picks it.
    static let sealedIntroductionKey = "si"

    /// The one value ``sealedIntroductionKey`` is published and believed under.
    static let sealedIntroductionValue = "1"

    /// The key listing what the profile says it takes besides its first payload (0.3.1): the profile's
    /// ``ProximityPairProfile/advertisedFeatures``, sorted and joined by ``featureSeparator``. Absent when
    /// there are none, so the record is the one 0.3.0 wrote; a release before 0.3.1 carries the key through
    /// and reads nothing from it.
    static let featuresKey = "f"

    /// What joins the tokens under ``featuresKey``.
    static let featureSeparator: Character = ","

    /// The most tokens ``featuresKey`` carries, and the most bytes one may have: four of sixteen and their
    /// separators are 67 bytes at worst, so ``arePublishable(features:)`` also holds the joined value to
    /// ``MeshLinkAdvertisement/maxFieldValueLength``.
    static let maxFeatures = 4

    /// The most bytes one feature token may have.
    static let maxFeatureLength = 16

    /// Whether `token` is one feature token: 1 to ``maxFeatureLength`` lowercase ASCII letters or digits.
    static func isFeatureToken(_ token: String) -> Bool {
        let bytes = token.utf8
        guard !bytes.isEmpty, bytes.count <= maxFeatureLength else { return false }
        return bytes.allSatisfy { ($0 >= 0x61 && $0 <= 0x7A) || ($0 >= 0x30 && $0 <= 0x39) }
    }

    /// Whether a profile may list `features`: at most ``maxFeatures``, each a feature token, and together
    /// within one advertisement value.
    static func arePublishable(features: Set<String>) -> Bool {
        features.count <= maxFeatures && features.allSatisfy(isFeatureToken)
            && featuresValue(features).utf8.count <= MeshLinkAdvertisement.maxFieldValueLength
    }

    /// `features` as the value under ``featuresKey``: sorted, joined.
    static func featuresValue(_ features: Set<String>) -> String {
        features.sorted().joined(separator: String(featureSeparator))
    }

    /// What a browsed record says its device takes, or nothing when it is not an advertisement of this
    /// version under `mode`. A value with anything in it that is not a feature token is believed in no
    /// part, and at most ``maxFeatures`` tokens are read however many a peer crams in.
    static func features(from fields: [String: String]?, mode: String) -> Set<String> {
        guard isAdvertisement(fields, mode: mode), let value = fields?[featuresKey] else { return [] }
        let tokens = value.split(separator: featureSeparator, maxSplits: maxFeatures, omittingEmptySubsequences: false)
        guard tokens.count <= maxFeatures else { return [] }
        let features = Set(tokens.map(String.init))
        return features.allSatisfy(isFeatureToken) ? features : []
    }

    /// Bytes one whole `key=value` TXT entry may occupy — DNS-SD's single length byte.
    static let maxEntryByteCount = 255

    /// The TXT fields to publish: the owner's half joined to the radio's session id, bounded by
    /// ``MeshLinkAdvertisement/publishedFields(from:)``.
    ///
    /// The `sid` is written last and unconditionally: it is the radio's, not the owner's, and an
    /// owner that one day advertised its own would be silently overruled here rather than putting
    /// a stale token on the air.
    ///
    /// The friend-tag chunks are the one exception to the 64-byte value bound: they are joined after it,
    /// as ``PresenceAdvertisement/publishedFields(tags:)`` built them (each value at most
    /// ``PresenceAdvertisement/maxChunkValueBytes``), so they still fit one TXT entry each.
    static func publishedFields(from ownerFields: [String: String], sessionID: String) -> [String: String] {
        var fields = ownerFields
        fields[sessionIDKey] = sessionID
        return bounded(fields)
    }

    /// A browsed record read back into the `discoveryInfo` shape a ``PeerHandle`` carries: the same
    /// rule as ``publishedFields(from:sessionID:)`` (one body, ``bounded(_:)``), so a peer cannot put
    /// into a handle what this build would never publish, and the friend-tag chunks survive the read.
    static func advertisement(from txtFields: [String: String]) -> [String: String] {
        bounded(txtFields)
    }

    /// The shared rule both directions obey: the friend-tag chunks set aside (each kept only when it
    /// fits ``PresenceAdvertisement/maxChunkValueBytes``), everything else through
    /// ``MeshLinkAdvertisement/publishedFields(from:)``, then the chunks joined back.
    private static func bounded(_ input: [String: String]) -> [String: String] {
        var fields = input
        var chunks: [String: String] = [:]
        for index in 0..<PresenceAdvertisement.maxChunks {
            let key = PresenceAdvertisement.tagsKey(chunk: index)
            guard let value = fields.removeValue(forKey: key) else { continue }
            if !value.isEmpty, value.utf8.count <= PresenceAdvertisement.maxChunkValueBytes { chunks[key] = value }
        }
        return MeshLinkAdvertisement.publishedFields(from: fields).merging(chunks) { kept, _ in kept }
    }

    /// The owner's half of the record: `v`, `mode`, the friend-tag chunks for `friendTags` (sorted,
    /// capped at ``maxFriendTags``), `name` only when it is non-empty, the `si` flag only when the
    /// session can read a sealed introduction, and `f` only when the profile lists features. The one builder, so the session and every cell spell the
    /// record the same way.
    static func ownerFields(
        mode: String, name: String, friendTags: Set<String>, readsSealedIntroductions: Bool = false,
        features: Set<String> = []
    ) -> [String: String] {
        var fields = [versionKey: version, modeKey: mode]
        let tags = Array(friendTags.sorted().prefix(maxFriendTags))
        for (key, value) in PresenceAdvertisement.publishedFields(tags: tags) where key != versionKey {
            fields[key] = value
        }
        if !name.isEmpty { fields[nameKey] = name }
        if readsSealedIntroductions { fields[sealedIntroductionKey] = sealedIntroductionValue }
        if !features.isEmpty, arePublishable(features: features) { fields[featuresKey] = featuresValue(features) }
        return fields
    }

    /// Whether a browsed record says its device reads a sealed introduction: an advertisement of this
    /// version under `mode` carrying ``sealedIntroductionKey``.
    static func readsSealedIntroductions(_ fields: [String: String]?, mode: String) -> Bool {
        isAdvertisement(fields, mode: mode) && fields?[sealedIntroductionKey] == sealedIntroductionValue
    }

    /// The friend tags a browsed record carries, or none when it is not an advertisement of this
    /// version under `mode`. Bounded by ``PresenceAdvertisement/maxInboundTags`` however many a peer
    /// crams in.
    static func friendTags(from fields: [String: String]?, mode: String) -> Set<String> {
        guard isAdvertisement(fields, mode: mode) else { return [] }
        return PresenceAdvertisement.tags(from: fields)
    }

    /// Whether a browsed record is an advertisement of this version under `mode`, the pair profile's
    /// `advertisementMode`.
    static func isAdvertisement(_ fields: [String: String]?, mode: String) -> Bool {
        fields?[versionKey] == version && fields?[modeKey] == mode
    }

    /// The session id a browsed record carries, or nil when the record is not an advertisement of
    /// this version under `mode` or carries no usable id.
    static func sessionID(from fields: [String: String]?, mode: String) -> String? {
        guard isAdvertisement(fields, mode: mode), let sessionID = fields?[sessionIDKey],
              !sessionID.isEmpty else { return nil }
        return sessionID
    }

    /// Whether every entry in `fields` fits one DNS-SD TXT entry, `key`, `=` and value together.
    ///
    /// Total over the record and bounded by ``MeshLinkAdvertisement/maxFields``, so a cell can
    /// assert the published record is legal rather than asserting that each value happens to be
    /// short.
    static func entriesFitTheTXTLimit(_ fields: [String: String]) -> Bool {
        for (key, value) in fields.sorted(by: { $0.key < $1.key })
        where key.utf8.count + 1 + value.utf8.count > maxEntryByteCount {
            return false
        }
        return true
    }
}

// MARK: - ProximityPairDialHello

/// The one frame a pair-session dialer writes before anything else on its control stream: the
/// session id it is advertising.
///
/// **Why it exists.** Under MultipeerConnectivity the inbound side got peer resolution for free —
/// an invitation arrives bearing the peer the browser already discovered, so the owner's
/// invitation gate could answer "do I already hold a pairing with *this device*?". QUIC has no
/// invitation: a peer dials, and an inbound connection carries a connection id that belongs to no
/// browse result. Without a resolution the hard 2-device cap's inbound layer has nothing to rule
/// on and the radio would admit by arrival order instead.
///
/// **Why a `sid`, and why that is not a new disclosure.** The dialer sends the very token it is
/// already broadcasting to the whole room in its own TXT record, to a peer that is almost
/// certainly already browsing it. Nothing is knowable from this frame that was not knowable from
/// the air a second earlier, and the responder believes it exactly as far as it believes the
/// advertisement: it looks the token up among the peers it has actually browsed and refuses the
/// connection outright if it names none, or names this device itself. The identity decision is
/// untouched — it is `ProximityCoordinator`'s signed identity introduction, after the channel exists.
///
/// **What it is not.** Not an identity claim, not signed, and never trusted for anything but
/// routing the connection to a browsed peer.
nonisolated struct ProximityPairDialHello: Codable, Equatable, Sendable {

    /// Hard ceiling on the encoded frame, enforced before a byte of it is read. Two short frozen
    /// keys and one 36-character UUID encode to 54 bytes; 96 is generous for that and still
    /// refuses anything shaped like a payload.
    static let maxEncodedBytes = 96

    /// The frozen version token — ``ProximityPairAdvertisement/version``, the same vocabulary the TXT
    /// record uses, so there is one version to move if the recipe wire ever changes.
    let version: String

    /// The session id the dialer claims to be advertising: the `sid` from its own TXT record.
    let sessionID: String

    /// Frozen wire spellings, identical to the TXT record's keys.
    enum CodingKeys: String, CodingKey {
        case version = "v"
        case sessionID = "sid"
    }

    /// A hello claiming `sessionID`, at the current wire version.
    init(sessionID: String) {
        self.version = ProximityPairAdvertisement.version
        self.sessionID = sessionID
    }

    /// The encoded frame for a hello claiming `sessionID`.
    ///
    /// - Throws: whatever `JSONEncoder` throws, plus
    ///   ``MeshTransportError/oversizedFrame(byteCount:)`` for an id long enough to push the frame
    ///   past ``maxEncodedBytes`` — refused here rather than written and refused by the peer.
    /// The key order is pinned with `.sortedKeys` so the frame is **canonical**: the same hello
    /// encodes to the same bytes on every build and every device, which is what makes a golden
    /// vector for it a golden vector rather than a snapshot of one encoder's field ordering.
    static func encoded(sessionID: String) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let data = try encoder.encode(ProximityPairDialHello(sessionID: sessionID))
        guard data.count <= maxEncodedBytes else {
            throw MeshTransportError.oversizedFrame(byteCount: data.count)
        }
        return data
    }

    /// The hello in `data`, or nil for anything oversized, malformed, wrongly versioned, or
    /// carrying an empty or over-long session id.
    ///
    /// Total, never throwing: every failure here is untrusted wire input and has exactly one
    /// answer — refuse the connection — so a caller that had to distinguish them would only be
    /// tempted to treat some of them as recoverable. The id's own length bound is
    /// ``MeshLinkAdvertisement/maxFieldValueLength``, the same bound that decides whether a `sid`
    /// could have been advertised at all: an id too long to publish can never name a browsed peer,
    /// so believing one would only widen what reaches the resolver.
    static func decoded(_ data: Data) -> ProximityPairDialHello? {
        guard data.count <= maxEncodedBytes,
              let hello = try? JSONDecoder().decode(ProximityPairDialHello.self, from: data),
              hello.version == ProximityPairAdvertisement.version,
              !hello.sessionID.isEmpty,
              hello.sessionID.utf8.count <= MeshLinkAdvertisement.maxFieldValueLength else { return nil }
        return hello
    }
}
