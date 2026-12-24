// ClockDifferenceTests.swift
// ProximityKitTests
//
// Two devices whose clocks differ, and a mesh manager on a test's clock (after 0.4.0). An envelope's expiry is
// written by its sender's clock and judged by its receiver's.
//
// What the cells hold:
//
//   - two devices four minutes apart verify each other, trade heartbeats and their answers, and are still
//     connected past the three intervals that end a silent connection, whichever of them runs ahead;
//   - a heartbeat past its expiry, as a device on 0.4.0 or older sends one to a clock that runs ahead, is
//     dropped: it ends nothing and is not answered, and a payload behind it still arrives;
//   - it is no sign of life either, so a peer heard only that way is still given up;
//   - any other envelope past its expiry still ends the connection;
//   - a mesh manager's slot judges an envelope by the manager's own clock, and its one signing door and both
//     places it builds a coordinator use that clock.
//
// The coordinators run over an in-memory transport whose frames the cells carry across themselves.

import Foundation
@testable import ProximityKit
import Testing

/// Envelope expiry between two clocks, and on a test's clock.
@Suite @MainActor struct ClockDifferenceTests {

    /// The bundle's in-memory keychain, read as each cell's suite instance is built.
    let keychain = PackageTestEnvironment.keychain

    /// **Two devices four minutes apart stay connected, in both directions.**
    @Test func devicesFourMinutesApartStayConnected() async throws {
        let slow = try Device()
        let fast = try Device(aheadBy: 4 * 60)
        try await connect(slow, fast)
        for device in [slow, fast] {
            #expect(device.sent(slow.beat).count >= 2, "no heartbeat and answer left a device: \(device.sent(slow.beat).count)")
        }
        // Five idle intervals: a device that hears nothing for three gives the other up.
        for _ in 1...5 {
            slow.time += 30
            fast.time += 30
            await slow.coordinator.heartbeatTick()
            await fast.coordinator.heartbeatTick()
            try await trade(slow, fast)
        }
        #expect(slow.isConnected, "the device behind lost the connection: \(slow.coordinator.state)")
        #expect(fast.isConnected, "the device ahead lost the connection: \(fast.coordinator.state)")
        try slow.host.tearDown()
        try fast.host.tearDown()
    }

    /// **An older release's late heartbeat is dropped and ends nothing.**
    @Test func aLateHeartbeatIsDroppedAndEndsNothing() async throws {
        let (here, there) = (try Device(), try Device())
        try await connect(here, there)
        let answered = here.sent(here.beat).count
        // Signed for 30 seconds by a clock 45 seconds behind, as 0.4.0 signs its answers.
        try here.hear(there.signed(here.beat, Data("{}".utf8), at: here.time - 45, lasting: 30))
        try here.hear(there.signed("pktest.wave.v1", Data("soup".utf8), at: here.time, lasting: 300))
        try await until { !here.inbox.payloads.isEmpty }
        #expect(here.inbox.payloads == [Data("soup".utf8)], "the payload behind the late heartbeat was lost")
        #expect(here.isConnected, "a late heartbeat ended the connection: \(here.coordinator.state)")
        #expect(here.sent(here.beat).count == answered, "a late heartbeat was answered")

        // Heard only that way, the other device is given up after three intervals.
        here.time += 91
        try here.hear(there.signed(here.beat, Data("{}".utf8), at: here.time - 45, lasting: 30))
        try await settle()
        await here.coordinator.heartbeatTick()
        // A friend connection that goes silent is dropped and looked for again.
        #expect(here.coordinator.state == .discovering, "a late heartbeat counted as a sign of life")
        await here.coordinator.cancel()
        try here.host.tearDown()
        try there.host.tearDown()
    }

    /// **Any other envelope past its expiry still ends the connection.**
    @Test func anyOtherLateEnvelopeEndsTheConnection() async throws {
        let (here, there) = (try Device(), try Device())
        try await connect(here, there)
        try here.hear(there.signed("pktest.wave.v1", Data("soup".utf8), at: here.time - 301, lasting: 300))
        try await until { !here.isConnected }
        guard case .failed = here.coordinator.state else {
            Issue.record("a late payload was let through: \(here.coordinator.state)")
            return
        }
        #expect(here.inbox.payloads.isEmpty, "a late payload was delivered")
        try here.host.tearDown()
        try there.host.tearDown()
    }

    /// **A mesh manager's slot judges an envelope by the manager's clock.** The same introduction, signed an
    /// hour ago for five minutes, is taken under a clock that stood still then and refused under the device's.
    @Test func aMeshSlotJudgesAnEnvelopeByItsManagersClock() async throws {
        let signedAt = Date().addingTimeInterval(-3600)
        for standsStill in [true, false] {
            let host = PackageTestHost()
            let manager = standsStill
                ? MeshNetworkManager(store: host, transport: FakeMeshTransportSession(), envelopeClock: { signedAt })
                : MeshNetworkManager(store: host, transport: FakeMeshTransportSession())
            let transport = MockMultipeerTransport()
            let there = try Device()
            let coordinator = manager.makeRetainedSlotCoordinatorForTesting(
                peer: there.handle, transport: transport, ranging: NoopRangingProvider())
            await coordinator.begin(role: .browser, mode: .friend)
            transport.simulateConnected(peer: there.handle)
            try await until { !transport.sentData.isEmpty }
            let introduction = try there.signed(there.introduction, Data("{}".utf8), at: signedAt, lasting: 300)
            transport.simulateInboundData(try JSONEncoder().encode(introduction), from: there.handle)
            try await until { Self.isRuled(coordinator.state) }
            if case .awaitingManualCommit = coordinator.state {
                #expect(standsStill, "an envelope an hour old was taken by the device's clock")
            } else {
                #expect(!standsStill, "the manager's clock was not read: \(coordinator.state)")
            }
            try host.tearDown()
            try there.host.tearDown()
        }
    }

    /// **The manager's signing door and both places it builds a coordinator use its clock.** Held in source:
    /// the door is private and reached only over a live slot.
    @Test func theManagerSignsAndBuildsWithItsClock() throws {
        let code = MeshRoutedSourceScan.codeOnly(
            try PackageRoot.source("Sources/ProximityKit/Mesh/MeshNetworkManager.swift"))
        let door = try #require(MeshRoutedSourceScan.bracedBody(after: "private func sendEnvelopeCore(", in: code),
                                "the mesh's one signing door is gone")
        #expect(door.contains("let signedAt = envelopeClock()"), "a mesh envelope is stamped by another clock")
        let built = code.components(separatedBy: "= ProximityCoordinator(").count - 1
        #expect(built == 2, "the manager builds coordinators in \(built) places")
        #expect(code.components(separatedBy: "now: envelopeClock").count - 1 == built,
                "a coordinator the manager builds judges expiry by another clock")
    }

    // MARK: - Helpers

    /// Connects two devices: each introduction crosses, both people say yes, and the first heartbeats cross.
    private func connect(_ one: Device, _ two: Device) async throws {
        for device in [one, two] {
            await device.coordinator.begin(role: .browser, mode: .friend)
            device.transport.simulateConnected(peer: device === one ? two.handle : one.handle)
        }
        try await until {
            carry(one, two)
            return one.awaitsYes && two.awaitsYes
        }
        await one.coordinator.commitManualProximity()
        await two.coordinator.commitManualProximity()
        try #require(one.isConnected && two.isConnected,
                     "never connected: \(one.coordinator.state), \(two.coordinator.state)")
        try await trade(one, two)
    }

    /// Carries frames both ways until neither device has sent anything more for a while.
    private func trade(_ one: Device, _ two: Device) async throws {
        var quiet = 0
        // R2: bounded by 400 polls.
        for _ in 0..<400 where quiet < 10 {
            quiet = carry(one, two) ? 0 : quiet + 1
            try await Task.sleep(for: .milliseconds(5))
        }
    }

    /// Hands each device the frames the other has sent since the last call; true when there were any.
    @discardableResult
    private func carry(_ one: Device, _ two: Device) -> Bool {
        let (fromOne, fromTwo) = (one.takeUncarried(), two.takeUncarried())
        for data in fromOne { two.transport.simulateInboundData(data, from: one.handle) }
        for data in fromTwo { one.transport.simulateInboundData(data, from: two.handle) }
        return !(fromOne.isEmpty && fromTwo.isEmpty)
    }

    /// Lets frames already handed over be read, where nothing a cell can see would change.
    private func settle() async throws {
        // R2: bounded by 20 turns.
        for _ in 0..<20 { try await Task.sleep(for: .milliseconds(5)) }
    }

    private func until(_ done: () -> Bool) async throws {
        // R2: bounded by 400 polls.
        for _ in 0..<400 where !done() { try await Task.sleep(for: .milliseconds(5)) }
    }

    private static func isRuled(_ state: ProximityCoordinator.State) -> Bool {
        switch state {
        case .awaitingManualCommit, .failed, .ended: return true
        default: return false
        }
    }

    // MARK: - Support

    /// One device: an identity, a coordinator on a clock of its own, and what it sent and received.
    @MainActor
    private final class Device {

        let host = PackageTestHost()
        let identity: IdentityService
        let transport = MockMultipeerTransport()
        let inbox = Inbox()
        let coordinator: ProximityCoordinator
        /// The handle the other device knows this one by.
        let handle: PeerHandle
        private let clock: Clock
        private var carried = 0

        /// What this device's clock says. It moves only when a cell moves it.
        var time: Date {
            get { clock.time }
            set { clock.time = newValue }
        }

        var introduction: String { identity.namespace.family.vocabulary.session.identityIntroduction.payloadType }
        var beat: String { identity.namespace.family.vocabulary.session.heartbeat.payloadType }

        var isConnected: Bool {
            if case .connected = coordinator.state { return true }
            return false
        }

        var awaitsYes: Bool {
            if case .awaitingManualCommit = coordinator.state { return true }
            return false
        }

        init(aheadBy ahead: TimeInterval = 0) throws {
            let clock = Clock(time: Date().addingTimeInterval(ahead))
            self.clock = clock
            identity = host.makeProximityIdentity()
            try identity.ensureProvisioned()
            handle = PeerHandle(id: UUID(), displayHint: "Device", discoveryInfo: nil, advertisedFingerprint: nil)
            coordinator = ProximityCoordinator(
                identity: identity, transport: transport, ranging: NoopRangingProvider(), tapRule: .packageTest, payloadHandler: inbox,
                replayCache: ReplayCache(), displayName: "Device", timeoutSeconds: 0, now: { clock.time })
        }

        /// The frames sent since the last call.
        func takeUncarried() -> [Data] {
            let frames = transport.sentData.dropFirst(carried).map(\.0)
            carried += frames.count
            return Array(frames)
        }

        /// The envelopes of one payload type this device has sent.
        func sent(_ token: String) -> [ProximityIdentityEnvelope] {
            transport.sentData
                .compactMap { try? JSONDecoder().decode(ProximityIdentityEnvelope.self, from: $0.0) }
                .filter { $0.payloadTypeToken == token }
        }

        /// An envelope of this device's, written by a clock the cell names.
        func signed(_ token: String, _ payload: Data, at time: Date, lasting: TimeInterval) throws
        -> ProximityIdentityEnvelope {
            try ProximityIdentityEnvelope.signed(
                identityService: identity, senderDisplayName: "", payloadTypeToken: token,
                payloadSummary: PayloadSummary(title: "Test"), payload: payload,
                createdAt: time, expiresAt: time.addingTimeInterval(lasting))
        }

        /// Hands this device an envelope as if it came over its connection.
        func hear(_ envelope: ProximityIdentityEnvelope) throws {
            guard let peer = transport.connectedPeers.first else { return }
            transport.simulateInboundData(try JSONEncoder().encode(envelope), from: peer)
        }
    }

    /// A clock a cell moves by hand.
    @MainActor
    private final class Clock {
        var time: Date
        init(time: Date) { self.time = time }
    }

    /// What a device's coordinator delivered.
    @MainActor
    private final class Inbox: ProximityPayloadHandling {
        private(set) var payloads: [Data] = []

        func proximityCoordinator(
            _ coordinator: ProximityCoordinator, didReceive envelope: ProximityIdentityEnvelope,
            plaintext: Data, from peer: ProximityCoordinator.PeerIdentity?
        ) {
            payloads.append(plaintext)
        }
    }
}
