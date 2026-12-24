// HostedTestSupport.swift
// ProximityKitTests
//
// What the hosted-session suites share, through ProximityKit's public API alone: a namespace whose family
// declares a hosted session, a wait with an end, a scratch folder and a file that cannot be squeezed.

import CryptoKit
import Foundation
import ProximityKit

extension ProximityNamespace {

    /// The package tests' hosted-session group.
    static let hostedTestGroup = HostedSession(
        radio: Radio(serviceType: "_pktest-hosted._udp", alpn: "pktest-hosted-v1"),
        joinCommitmentV1: "pktest.hosted.join-commitment.v1", joinTranscriptV1: "pktest.hosted.join-transcript.v1",
        sessionKeysV1: "pktest.hosted.session-keys.v1", sealedFrameV1: "pktest.hosted.sealed-frame.v1"
    )

    /// The package tests' namespace, its family with a hosted session.
    static let hostedTest = packageTest.declaring(hostedTestGroup)

    /// This namespace with `hosted` as its family's hosted session.
    func declaring(_ hosted: HostedSession?) -> ProximityNamespace {
        ProximityNamespace(
            family: Family(
                purposes: family.purposes, radios: family.radios, verifyQR: family.verifyQR,
                vocabulary: family.vocabulary, hostedSession: hosted
            ),
            installation: installation
        )
    }
}

/// The hosted-session suites' helpers.
@MainActor enum HostedTestSupport {

    /// A wait that ran out.
    struct TimedOut: Error, CustomStringConvertible {
        /// What was waited for.
        let description: String
    }

    /// Polls `condition` until it holds. The time is long because the package's other suites may hold the
    /// main actor for many seconds of it; a test whose condition comes true never waits it out.
    ///
    /// - Throws: ``TimedOut`` naming `what` after `seconds`.
    static func until(_ what: String, seconds: Double = 120, _ condition: () -> Bool) async throws {
        let deadline = ContinuousClock.now + .seconds(seconds)
        // R2: ends at the deadline.
        while !condition() {
            guard ContinuousClock.now < deadline else { throw TimedOut(description: "timed out waiting: \(what)") }
            try await Task.sleep(for: .milliseconds(5))
        }
    }

    /// A new folder of this test's own.
    static func folder() throws -> URL {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("pktest-hosted-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    /// Writes a file of `byteCount` bytes that no two pieces of repeat.
    static func makeFile(in folder: URL, byteCount: Int) throws -> URL {
        let url = folder.appendingPathComponent("outgoing-\(byteCount)")
        let key = SymmetricKey(size: .bits256)
        let bytes = try ChaChaPoly.seal(Data(count: byteCount), using: key).ciphertext
        try bytes.write(to: url)
        return url
    }

    /// The names of what is left in `folder`.
    static func contents(of folder: URL) throws -> [String] {
        try FileManager.default.contentsOfDirectory(atPath: folder.path).sorted()
    }
}
