// PairRadioStepAuditTests.swift
// ProximityKitTests
//
// 0.3.1: the pair radio says each step of coming up. With Wi-Fi switched off on one phone its listener
// and its browser sat in `.waiting`, which stood nothing down and reached only the debug log, and
// `pair.quic.advertised` was written when the listener was built, so a host's page counted a radio as on
// the air that no phone could find. The steps are `pair.quic.listenerReady`, `.registered` (Bonjour
// confirmed the registration), `.listenerWaiting`, `.browserStarted`, `.browserReady`, `.browserWaiting`
// and `.dialStarted`, each with the radio's kind (`radio`, its profile's audit area) and, for a wait, the
// system's error text.
//
// The radio runs with its framework objects suppressed, so nothing starts Bonjour, and the bundle imports
// no `Network`, so the two framework states are driven through the functions their handlers call and the
// handlers' own lines are held in source.

import Foundation
@testable import ProximityKit
import Testing

/// The pair radio's step lines, and presence's: three cells.
@Suite @MainActor struct PairRadioStepAuditTests {

    /// A radio under an audit area of this suite's own, started with its framework objects suppressed.
    private func makeRadio(area: String) throws -> NetworkPairSession {
        let profile = ProximityPairProfile(
            auditArea: area, radio: ProximityNamespace.packageTest.family.radios.pair, advertisementMode: "pair", policy: .packagePair)
        let radio = NetworkPairSession(namespace: .packageTest, profile: profile)
        try radio.runWithoutRadiosForTesting()
        return radio
    }

    /// **Coming up writes one line a step, in order, each naming the radio's kind and nothing else.**
    /// The browser starts only once the listener is ready AND its registration is confirmed.
    @Test func comingUpWritesOneLineAStepNamingOnlyTheRadiosKind() throws {
        let area = "pktest.steps.up"
        let capture = PackageAuditCapture(context: ["radio": area])
        let radio = try makeRadio(area: area)
        #expect(capture.lines.map(\.event) == ["pair.quic.advertised"], "the listener's line: \(capture.lines)")
        radio.noteListenerReadyForTesting()
        #expect(capture.lines(named: "pair.quic.browserStarted").isEmpty, "the browser started before the registration")
        radio.noteRegistrationConfirmedForTesting()
        radio.noteBrowserReadyForTesting()
        #expect(capture.lines.map(\.event) == [
            "pair.quic.advertised", "pair.quic.listenerReady", "pair.quic.registered", "pair.quic.browserStarted",
            "pair.quic.browserReady"
        ], "the steps: \(capture.lines.map(\.event))")
        for line in capture.lines.dropFirst() {
            #expect(line.context == ["radio": area], "\(line.event) carries more than the radio's kind: \(line.context)")
        }
        radio.stop()
    }

    /// **A listener or a browser that waits says so, with the system's text, and stands nothing down.**
    @Test func aWaitSaysSoWithTheSystemsTextAndStandsNothingDown() throws {
        let area = "pktest.steps.wait"
        let capture = PackageAuditCapture(context: ["radio": area])
        let radio = try makeRadio(area: area)
        radio.noteListenerWaitingForTesting("Network is down")
        radio.noteBrowserWaitingForTesting("-65570: PolicyDenied")
        #expect(capture.lines(named: "pair.quic.listenerWaiting").map(\.context)
                    == [["radio": area, "error": "Network is down"]])
        #expect(capture.lines(named: "pair.quic.browserWaiting").map(\.context)
                    == [["radio": area, "error": "-65570: PolicyDenied"]])
        #expect(radio.isRunning, "a wait stood the radio down")
        radio.stop()
    }

    /// **The handlers write those lines, a dial writes its own after its refusals, and presence says the
    /// same steps.** Held in source: a framework state, a live endpoint and presence's listener are
    /// objects no cell may build.
    @Test func theHandlersTheDialAndPresenceWriteTheirLines() throws {
        let pair = MeshRoutedSourceScan.codeOnly(
            try PackageRoot.source("Sources/ProximityKit/Transport/NetworkPairSession.swift"))
        let listener = try #require(MeshRoutedSourceScan.bracedBody(after: "func listenerStateChanged(", in: pair))
        #expect(listener.contains("listenerBecameReady()")
                    && listener.contains(#"auditStep("listenerWaiting", error: error.localizedDescription)"#))
        let registration = try #require(
            MeshRoutedSourceScan.bracedBody(after: "func listenerRegistrationChanged(", in: pair))
        #expect(registration.contains("registrationWasConfirmed()"))
        let browser = try #require(MeshRoutedSourceScan.bracedBody(after: "func browserStateChanged(", in: pair))
        #expect(browser.contains(#"auditStep("browserWaiting", error: error.localizedDescription)"#)
                    && browser.contains(#"auditStep("browserReady")"#))
        #expect(pair.components(separatedBy: #"auditStep("dialStarted")"#).count - 1 == 1, "a dial writes no single line")
        let started = try #require(pair.range(of: #"auditStep("dialStarted")"#))
        let lastRefusal = try #require(pair.range(of: #"auditDialRefused(key, reason: "tunnelHeld")"#))
        let connection = try #require(pair.range(of: "let connection = NetworkConnection("))
        #expect(lastRefusal.upperBound < started.lowerBound && started.upperBound < connection.lowerBound,
                "the dial's line is not between its last refusal and its connection")
        let step = try #require(MeshRoutedSourceScan.bracedBody(after: "func auditStep(", in: pair))
        #expect(!step.contains("peerLabel") && !step.contains("instanceName") && !step.contains("sessionID"),
                "a step line names a peer or this device")

        let presence = MeshRoutedSourceScan.codeOnly(
            try PackageRoot.source("Sources/ProximityKit/Transport/NetworkPresenceSession.swift"))
        for event in ["listenerReady", "listenerWaiting", "registered", "browserStarted", "browserReady", "browserWaiting"] {
            #expect(presence.components(separatedBy: "\"presence.quic.\(event)\"").count - 1 == 1,
                    "presence writes no single `presence.quic.\(event)` line")
        }
    }
}
