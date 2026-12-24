// HostedListing.swift
// ProximityKit/HostedSession
//
// What a host puts on the air and what a guest makes of it: the TXT fields of an open listing and of
// one that waits for a dropped guest, the row an app lists, and which listing takes the place of one
// that went away while it was dialed. Pure: nothing here opens a radio.

import Foundation

// MARK: - HostedListing

/// The fields a hosted session lists. An open one carries a name and a number; one that waits for its
/// dropped guest carries only a mark that guest can recognize. Never a key, never a fingerprint.
nonisolated struct HostedListing: Equatable, Sendable {

    /// Who a listing is for.
    enum Audience: Equatable, Sendable {
        /// Anyone who sees the name and the number.
        case anyone(name: String, number: String)
        /// The one dropped guest that can compute this mark.
        case returning(mark: String)
    }

    /// The version of the listing and of the join behind it.
    static let version = "1"
    /// The most bytes one listed name may hold: a TXT string is at most 255 with its key.
    static let maximumNameBytes = 200

    /// The listing's random id, new every time a host lists.
    let sessionID: String
    /// Who the listing is for.
    let audience: Audience

    /// The TXT fields to publish.
    var fields: [String: String] {
        var fields = ["v": Self.version, "sid": sessionID]
        switch audience {
        case .anyone(let name, let number):
            fields["name"] = name
            fields["num"] = number
        case .returning(let mark):
            fields["back"] = mark
        }
        return fields
    }

    /// A listing under `sessionID`, a fresh random id unless the audience's mark was made for one.
    init(sessionID: String = UUID().uuidString, for audience: Audience) {
        self.sessionID = sessionID
        self.audience = audience
    }

    /// Reads a listing back from its TXT fields; nil for anything that is not one. The name is kept as
    /// listed, because the join hashes it; a display cleans it first.
    init?(fields: [String: String]) {
        guard fields["v"] == Self.version, let sessionID = fields["sid"],
              UUID(uuidString: sessionID) != nil else { return nil }
        self.sessionID = sessionID
        if let mark = fields["back"] {
            guard mark.utf8.count == HostedSecret.markLength else { return nil }
            self.audience = .returning(mark: mark)
            return
        }
        guard let name = fields["name"], (1...Self.maximumNameBytes).contains(name.utf8.count),
              let number = fields["num"], ProximityHostedNumber.isNumber(number) else { return nil }
        self.audience = .anyone(name: name, number: number)
    }

    /// `name` cleaned for the air: the family's own peer-name rule, then no more than
    /// ``maximumNameBytes``. Nil when nothing is left.
    static func listedName(_ name: String, in namespace: ProximityNamespace) -> String? {
        let maxLength = namespace.installation.peerNames.maxLength
        var listed = ProximityDisplayName.sanitized(name, maxLength: maxLength)
        // R2: at most `maxLength` characters to drop.
        for _ in 0..<maxLength where listed.utf8.count > maximumNameBytes {
            listed.removeLast()
        }
        guard !listed.isEmpty, listed.utf8.count <= maximumNameBytes else { return nil }
        return listed
    }
}

// MARK: - HostedSighting

/// One listing a browse can see: the listing, where it was seen, and the radio's own name for it.
nonisolated struct HostedSighting: Equatable, Sendable {
    /// The most listings one browse keeps.
    static let maximum = 32

    /// What of `found` is a listing, up to ``maximum``. Anything else is dropped before the count, so it
    /// cannot crowd a real listing out.
    static func readable<Entry>(
        _ found: [Entry], fields: (Entry) -> [String: String]
    ) -> [(entry: Entry, listing: HostedListing)] {
        var kept: [(entry: Entry, listing: HostedListing)] = []
        // R2: bounded by what the browse found; keeps `maximum`.
        for entry in found where kept.count < maximum {
            guard let listing = HostedListing(fields: fields(entry)) else { continue }
            kept.append((entry: entry, listing: listing))
        }
        return kept
    }

    /// The radio's name for the endpoint, which a dial hands back to it.
    let endpointID: String
    /// The listing.
    let listing: HostedListing
    /// The interfaces it was seen on, as `name(kind)`.
    let interfaces: [String]

    /// What tells one sighting from another. Both halves, because anyone can list a copy of someone
    /// else's fields under a name of their own.
    var key: String { endpointID + " " + listing.sessionID }
}

// MARK: - ProximityHostedListing

/// An open hosted session a guest's browse can see right now, ready to show as a row.
public nonisolated struct ProximityHostedListing: Identifiable, Equatable, Sendable {

    /// The listing's own id. A host that lists again has a new one.
    public let id: String
    /// The host's name, cleaned. Anyone can list any name.
    public let name: String
    /// The host's number, to tell two hosts of one name apart.
    public let number: String
    /// The interfaces the listing was seen on, as `name(kind)`.
    public let interfaces: [String]

    /// The row for `sighting`; nil for a listing that waits for a dropped guest.
    init?(_ sighting: HostedSighting, in namespace: ProximityNamespace) {
        guard case .anyone(let name, let number) = sighting.listing.audience else { return nil }
        self.id = sighting.key
        self.name = ProximityDisplayName.peerDisplayName(name, in: namespace)
        self.number = number
        self.interfaces = sighting.interfaces
    }
}

// MARK: - HostedPursuit

/// Which listing a dial should be on, given what the browse sees now.
///
/// A host that stops and lists again has a new id, a new name on the network and a new key, so a dial to
/// the old listing reaches nobody: it hangs until its timeout. This is the rule that keeps a dial on the
/// host the person picked: at once onto the listing that took the old one's place, else a stop. While the
/// picked listing is still there the dial stays on it: anyone can list a copy.
nonisolated struct HostedPursuit: Sendable {

    /// What a dial does next.
    enum Step: Equatable, Sendable {
        /// The listing is still there.
        case stay
        /// This one took its place.
        case follow(HostedSighting)
        /// It went away and nothing has taken its place yet.
        case wait
    }

    /// The most replacements one dial follows, so a neighbor cannot lead it on for ever.
    static let maximumFollows = 4

    /// The listing being dialed.
    let dialed: HostedSighting
    /// The keys of what was already listed when the dial began.
    let knownKeys: Set<String>

    /// The next step.
    ///
    /// - Parameters:
    ///   - sightings: What the browse sees now, most recent last.
    ///   - isSameHost: Whether a listing may take the dialed one's place.
    /// - Returns: ``Step/stay`` while the dialed listing is there. Once it is gone, ``Step/follow(_:)`` for
    ///   the only fitting one that appeared after the dial began, or else for the only one that fits at
    ///   all; two that fit is a question for the person.
    func step(seeing sightings: [HostedSighting], isSameHost: (HostedListing) -> Bool) -> Step {
        guard !sightings.contains(where: { $0.key == dialed.key }) else { return .stay }
        // R2: bounded by the radio's cap on listings.
        let candidates = sightings.filter { $0.key != dialed.key && isSameHost($0.listing) }
        let newcomers = candidates.filter { !knownKeys.contains($0.key) }
        if newcomers.count == 1, let newcomer = newcomers.first { return .follow(newcomer) }
        guard candidates.count == 1, let candidate = candidates.first else { return .wait }
        return .follow(candidate)
    }
}
