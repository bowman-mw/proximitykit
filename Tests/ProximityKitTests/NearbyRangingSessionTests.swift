import ProximityKit
import Testing
import Foundation
import Combine

@Suite(.serialized) @MainActor
struct NearbyRangingSessionTests {

    // MARK: - ProximityCommitDetector tap gate

    @Test func tapConfirmedDetectorTrueWhenSustainedClose() {
        let detector = makeTapGateDetector()
        let start = Date()
        var result = false
        // 15 samples at 10 Hz → spans 0.0 to 1.4 s; confirmed at ≥ 1.0 s mark
        for i in 0..<15 {
            result = detector.ingest(distanceMeters: 0.04, at: start.addingTimeInterval(Double(i) * 0.1))
        }
        #expect(result == true)
    }

    @Test func tapConfirmedDetectorTrueWithJitteredTimestamps() {
        let detector = makeTapGateDetector()
        let start = Date()
        let offsets = [0.0, 0.097, 0.21, 0.318, 0.439, 0.541, 0.667, 0.782, 0.914, 1.037]
        var result = false

        for offset in offsets {
            result = detector.ingest(distanceMeters: 0.04, at: start.addingTimeInterval(offset))
        }

        #expect(result == true)
    }

    @Test func tapConfirmedDetectorFalseWhenBrief() {
        let detector = makeTapGateDetector()
        let start = Date()
        // 5 samples → spans only 0.4 s; window never fills a full second
        var result = false
        for i in 0..<5 {
            result = detector.ingest(distanceMeters: 0.04, at: start.addingTimeInterval(Double(i) * 0.1))
        }
        #expect(result == false)
    }

    @Test func tapConfirmedDetectorFalseWhenFar() {
        let detector = makeTapGateDetector()
        let start = Date()
        // 1.5 s of samples but all above the 5 cm threshold
        var result = false
        for i in 0..<15 {
            result = detector.ingest(distanceMeters: 0.2, at: start.addingTimeInterval(Double(i) * 0.1))
        }
        #expect(result == false)
    }

    @Test func tapConfirmedDetectorRestartsDwellAfterFarSample() {
        let detector = makeTapGateDetector()
        let start = Date()
        let offsetsAndDistances = [
            (0.0, 0.04),
            (0.42, 0.04),
            (0.71, 0.2),
            (0.83, 0.04),
            (1.22, 0.04),
            (1.58, 0.04)
        ]
        var result = false

        for (offset, distance) in offsetsAndDistances {
            result = detector.ingest(distanceMeters: distance, at: start.addingTimeInterval(offset))
        }

        #expect(result == false)
        #expect(detector.ingest(distanceMeters: 0.04, at: start.addingTimeInterval(1.86)) == true)
    }

    @Test func tapConfirmedDetectorRequiresMinimumSamples() {
        let detector = makeTapGateDetector()
        let start = Date()
        // Only 2 samples within the 1-second window — below the 3-sample minimum
        _ = detector.ingest(distanceMeters: 0.04, at: start)
        let result = detector.ingest(distanceMeters: 0.04, at: start.addingTimeInterval(0.5))
        #expect(result == false)
    }

    @Test func tapConfirmedDetectorResetClearsWindow() {
        let detector = makeTapGateDetector()
        let start = Date()
        var confirmed = false
        for i in 0..<15 {
            confirmed = detector.ingest(distanceMeters: 0.04, at: start.addingTimeInterval(Double(i) * 0.1))
        }
        #expect(confirmed == true)

        detector.reset()

        // Single sample after reset — window is empty, count < minimum → false
        let result = detector.ingest(distanceMeters: 0.04, at: start.addingTimeInterval(2.0))
        #expect(result == false)
    }

    /// A host's hold is bounded: a distance past a metre is cut to it, and a value that is not finite, not above
    /// zero or longer than the longest hold is refused, so a detector over it never fires and says so once.
    @Test func aHoldIsCutToAMetreAndABadOneNeverConnects() {
        let far = ProximityTapHold(distanceMeters: 5, seconds: 1)
        #expect(far.isUsable && far.distanceMeters == 1 && !far.contains(1) && far.contains(0.99))
        #expect(ProximityTapHold(distanceMeters: 0.25, seconds: ProximityTapHold.maximumSeconds).isUsable)
        let bad: [(meters: Double, seconds: Double)] = [
            (0, 1), (-0.25, 1), (.nan, 1), (.infinity, 1),
            (0.25, 0), (0.25, -1), (0.25, .nan), (0.25, .infinity), (0.25, ProximityTapHold.maximumSeconds.nextUp)
        ]
        for value in bad {
            let hold = ProximityTapHold(distanceMeters: value.meters, seconds: value.seconds)
            #expect(!hold.isUsable && hold.distanceMeters == 0 && hold.seconds == 0, "\(value) was taken")
            let capture = PackageAuditCapture(markedOnly: true)
            let detector = capture.marking { ProximityCommitDetector(hold: hold) }
            #expect(capture.lines.map(\.event) == ["proximity.tapHold.refused"], "\(value) was refused silently")
            _ = capture.stop()
            let start = Date()
            // Ten seconds touching, and a reading below zero: closer than any distance, still no yes.
            for step in 0..<20 {
                let meters = step.isMultiple(of: 2) ? 0 : -1.0
                #expect(!detector.ingest(distanceMeters: meters, at: start.addingTimeInterval(Double(step) / 2)))
            }
        }
    }

    private func makeTapGateDetector() -> ProximityCommitDetector {
        ProximityCommitDetector(hold: ProximityTapHold(distanceMeters: 0.05, seconds: 1))
    }

    @Test func tokenArchiveRoundTrip() throws {
        // NIDiscoveryToken cannot be instantiated in unit tests (requires real UWB hardware).
        // Verify the NSKeyedArchiver round-trip mechanism using NSString as a stand-in (also
        // NSSecureCoding), mirroring what NIRangingSession does with discovery tokens. It was
        // `MCPeerID` until the deletion round (2026-09-22) took MultipeerConnectivity out of the
        // tree; the subject is the archiver, so the swap is faithful.
        let original = NSString(string: "TestDevice")
        let archived = try NSKeyedArchiver.archivedData(withRootObject: original, requiringSecureCoding: true)
        #expect(!archived.isEmpty)
        let restored = try NSKeyedUnarchiver.unarchivedObject(ofClass: NSString.self, from: archived)
        #expect(restored == original)
    }

    @Test func fallbackToRSSIWhenHardwareUnsupported() {
        let provider = MockRangingProvider(isHardwareSupported: false)
        var states: [RangingState] = []
        let cancellable = provider.state.sink { states.append($0) }
        defer { cancellable.cancel() }

        #expect(states.last == .fallback(rssiOnly: true))
    }
}
