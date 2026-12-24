// HostedSessionPublicAPITests.swift
// ProximityKitTests
//
// A hosted session as an app uses it: a plain `import ProximityKit` and nothing else. Here is what it answers
// without a connection; `HostedSessionConnectionTests` opens real ones.

import Foundation
import ProximityKit
import Testing

/// What a hosted session refuses to start on, through the public API alone: one cell, no radio.
@Suite @MainActor struct HostedSessionPublicAPITests {

    /// The limits both apps set.
    static let limits = ProximityHostedLimits(messageBytes: 4_096, fileBytes: 128 * 1_024 * 1_024)

    /// A namespace with no hosted session, or an unsound one, starts nothing.
    @Test func aSessionRefusesANamespaceThatDeclaresNoneOrIsUnsound() {
        let host = ProximityHostedSession(namespace: .packageTest, limits: Self.limits)
        #expect(throws: ProximityHostedError.notDeclared) { try host.start(displayName: "Host", number: .given("1")) }
        #expect(host.phase == .idle)
        let patience = ProximityGuestPatience(dial: .seconds(1), answer: .seconds(2), extraDials: 0, return: .seconds(1))
        let guest = ProximityGuestSession(namespace: .packageTest, limits: Self.limits, patience: patience)
        #expect(throws: ProximityHostedError.notDeclared) { try guest.startBrowsing() }

        let clash = ProximityNamespace.HostedSession(
            radio: ProximityNamespace.packageTest.family.radios.pair, joinCommitmentV1: "pktest.hosted.a.v1",
            joinTranscriptV1: "pktest.hosted.b.v1", sessionKeysV1: "pktest.hosted.c.v1", sealedFrameV1: "pktest.hosted.d.v1"
        )
        let unsound = ProximityNamespace.packageTest.declaring(clash)
        let refused = ProximityHostedSession(namespace: unsound, limits: Self.limits)
        #expect(throws: ProximityNamespaceError.self) { try refused.start(displayName: "Host", number: .given("1")) }
        let refusedGuest = ProximityGuestSession(namespace: unsound, limits: Self.limits, patience: patience)
        #expect(throws: ProximityNamespaceError.self) { try refusedGuest.startBrowsing() }
    }
}
