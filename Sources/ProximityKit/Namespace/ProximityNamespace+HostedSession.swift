// ProximityNamespace+HostedSession.swift
// ProximityKit/Namespace
//
// The family's optional hosted-session group: the one radio a hosted session lists and is dialed on,
// and the four labels its join, its keys and its sealed frames are derived under. A host with no hosted
// sessions leaves the group out, and nothing about its family changes: no row, no field, no wire byte.

import Foundation

nonisolated extension ProximityNamespace {

    /// What a hosted session needs of a family: one radio and four labels.
    ///
    /// The soundness rules judge both like every other radio and label of the family, so a hosted
    /// session can share neither a service type, an ALPN nor a label with the family's other radios.
    /// ``ProximityHostedSession`` and ``ProximityGuestSession`` refuse to start on a family whose
    /// ``Family/hostedSession`` is nil.
    public nonisolated struct HostedSession: Hashable, Sendable {
        /// The service type the host lists under and the ALPN both ends negotiate. The app must also
        /// list the service type under `NSBonjourServices`.
        public let radio: Radio
        /// The hash a guest commits to its throwaway key and random value with, before it sees the host's.
        public let joinCommitmentV1: ProximityCryptographicPurpose
        /// The hash over everything both ends said in the join.
        public let joinTranscriptV1: ProximityCryptographicPurpose
        /// The HKDF salt of the pair's secret and of every value derived from it.
        public let sessionKeysV1: ProximityCryptographicPurpose
        /// The label at the front of every sealed frame's authenticated data.
        public let sealedFrameV1: ProximityCryptographicPurpose

        /// Mints the four labels from the host's literals, each with the role its field fixes.
        ///
        /// - Parameters:
        ///   - radio: The hosted session's service type and ALPN.
        ///   - joinCommitmentV1: The join commitment's hash label.
        ///   - joinTranscriptV1: The join transcript's hash label.
        ///   - sessionKeysV1: The HKDF salt label.
        ///   - sealedFrameV1: The sealed frames' authenticated-data label.
        public init(
            radio: Radio, joinCommitmentV1: StaticString, joinTranscriptV1: StaticString,
            sessionKeysV1: StaticString, sealedFrameV1: StaticString
        ) {
            let framed = ProximityCryptographicPurpose.Role.hashDomain(.lengthPrefixed)
            self.radio = radio
            self.joinCommitmentV1 = ProximityCryptographicPurpose(joinCommitmentV1, role: framed)
            self.joinTranscriptV1 = ProximityCryptographicPurpose(joinTranscriptV1, role: framed)
            self.sessionKeysV1 = ProximityCryptographicPurpose(sessionKeysV1, role: .keyDerivationSalt)
            self.sealedFrameV1 = ProximityCryptographicPurpose(sealedFrameV1, role: .aeadAssociatedData)
        }
    }
}

// MARK: - Rows and fields

nonisolated extension ProximityNamespace.HostedSession {

    /// The group's path from the namespace root.
    static let path = "family.hostedSession"

    /// The four labels with their paths from the namespace root, in declaration order.
    var labelRows: [ProximityNamespace.LabelRow] {
        ProximityNamespace.LabelRow.rows([
            ("joinCommitmentV1", joinCommitmentV1),
            ("joinTranscriptV1", joinTranscriptV1),
            ("sessionKeysV1", sessionKeysV1),
            ("sealedFrameV1", sealedFrameV1)
        ], under: Self.path)
    }

    /// The service type with its path from the namespace root.
    var serviceTypeField: (field: String, value: String) {
        (field: Self.path + ".radio.serviceType", value: radio.serviceType)
    }

    /// The ALPN with its path from the namespace root.
    var alpnField: (field: String, value: String) {
        (field: Self.path + ".radio.alpn", value: radio.alpn)
    }
}

nonisolated extension ProximityNamespace.Family {

    /// Every label of the family: the purposes' rows, then the hosted session's when it has one.
    var labelRows: [ProximityNamespace.LabelRow] {
        purposes.labelRows(under: ProximityNamespace.purposesPath) + (hostedSession?.labelRows ?? [])
    }

    /// Every service type of the family: the three radios', then the hosted session's when it has one.
    var serviceTypeFields: [(field: String, value: String)] {
        guard let hostedSession else { return radios.serviceTypeFields }
        return radios.serviceTypeFields + [hostedSession.serviceTypeField]
    }

    /// Every ALPN of the family: the three radios', then the hosted session's when it has one.
    var alpnFields: [(field: String, value: String)] {
        guard let hostedSession else { return radios.alpnFields }
        return radios.alpnFields + [hostedSession.alpnField]
    }
}
