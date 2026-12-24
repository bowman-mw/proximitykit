// TapRendezvousTests.swift
// ProximityKitTests
//
// The tap rendezvous's two privacy requirements (Fernlet's World Friends spec §1.5): P1, nothing that
// identifies a person crosses before both people say yes, and P2, everything sent before the tap is
// short-lived, rotates and carries nothing across a rotation. The link cells drive two state machines
// back to back and read every byte each one put on the wire, sealed and opened; the engine cells drive
// the engine over a radio fake of their own.

import CryptoKit
import Foundation
import Testing
@testable import ProximityKit

// MARK: - Support

/// The profile every cell uses: the package namespace's pair row under its own `tap` mode.
private let tapProfile = rendezvousProfile(.packageMesh)

/// That profile under another policy.
private func rendezvousProfile(_ policy: ProximityConnectionPolicy) -> ProximityTapRendezvousProfile {
    ProximityTapRendezvousProfile(
        pair: ProximityPairProfile(
            auditArea: "tapTest", radio: ProximityNamespace.packageTest.family.radios.pair, advertisementMode: "tap",
            policy: policy),
        cardSignature: .featureSignature("pktest.feature.tap-card.v1", framing: .lengthPrefixed),
        sealSalt: .featureKeyDerivationSalt("pktest.feature.tap-seal.v1"),
        questionSeconds: 120, closeDistanceMeters: 3)
}

/// The connect hold every link here taps on, unless its cell hands it another.
private let tapConnect = ProximityTapHold.packageTest

/// A person's long-term identity, in memory, with a count of how often it signed.
@MainActor
private final class Person {
    let name: String
    let signing = Curve25519.Signing.PrivateKey()
    let agreement = Curve25519.KeyAgreement.PrivateKey()
    var signatures = 0
    var signatureOverride: Data?

    init(_ name: String) { self.name = name }

    /// The 16-hex-character fingerprint the engine reports, computed here without the identity type.
    var fingerprint: String {
        String(SHA256.hash(data: signing.publicKey.rawRepresentation).map { String(format: "%02x", $0) }
            .joined().prefix(16))
    }

    var identity: TapRendezvousLongTermIdentity {
        TapRendezvousLongTermIdentity(
            signingKey: signing.publicKey.rawRepresentation,
            keyAgreementKey: agreement.publicKey.rawRepresentation,
            sign: { [self] data in
                signatures += 1
                return try signatureOverride ?? signing.signature(for: data)
            }
        )
    }

    /// Byte strings that would identify this person if they appeared on the wire: each key raw and as
    /// the base64 a JSON frame would carry it in, the fingerprint, and the name.
    var identifyingBytes: [Data] {
        let keys = [signing.publicKey.rawRepresentation, agreement.publicKey.rawRepresentation]
        return keys + keys.map { Data($0.base64EncodedString().utf8) } + [Data(fingerprint.utf8), Data(name.utf8)]
    }
}

/// Two links wired back to back, with every frame each side sent.
@MainActor
private struct LinkPair {
    var a: TapRendezvousLink
    var b: TapRendezvousLink
    var wireA: [Data] = []
    var wireB: [Data] = []
    var outputsA: [TapRendezvousLinkOutput] = []
    var outputsB: [TapRendezvousLinkOutput] = []

    init(connectA: ProximityTapHold = tapConnect, connectB: ProximityTapHold = tapConnect) {
        a = TapRendezvousLink(secrets: .fresh(), profile: tapProfile, connect: connectA)
        b = TapRendezvousLink(secrets: .fresh(), profile: tapProfile, connect: connectB)
    }

    /// Delivers every `.send` in `outputs` to the other side, and on, until nothing is left in flight.
    mutating func pump(_ outputs: [TapRendezvousLinkOutput], fromA: Bool) {
        var queue: [(outputs: [TapRendezvousLinkOutput], fromA: Bool)] = [(outputs, fromA)]
        // R2: bounded; a rendezvous is at most a dozen frames each way.
        for _ in 0..<64 {
            guard !queue.isEmpty else { return }
            let step = queue.removeFirst()
            if step.fromA { outputsA += step.outputs } else { outputsB += step.outputs }
            for case .send(let bytes) in step.outputs {
                if step.fromA {
                    wireA.append(bytes)
                    queue.append((b.receive(bytes), false))
                } else {
                    wireB.append(bytes)
                    queue.append((a.receive(bytes), true))
                }
            }
        }
    }

    /// Hellos both ways, then each side's ranging token.
    mutating func greetAndRange() {
        pump(a.begin(), fromA: true)
        pump(b.begin(), fromA: false)
        pump(a.setLocalRangingToken(Data("token-a".utf8)), fromA: true)
        pump(b.setLocalRangingToken(Data("token-b".utf8)), fromA: false)
    }

    /// Both phones hold within the tap distance for a second.
    mutating func tap(rae: Person, sam: Person) {
        let start = Date(timeIntervalSince1970: 1_000)
        for step in 0..<4 {
            let at = start.addingTimeInterval(Double(step) * 0.4)
            pump(a.distance(0.1, at: at) { (rae.name, Data("look-rae".utf8)) }, fromA: true)
            pump(b.distance(0.1, at: at) { (sam.name, Data("look-sam".utf8)) }, fromA: false)
        }
    }

    /// The messages one side sent, opened with the other side's channel.
    func opened(fromA: Bool) -> [TapRendezvousMessage] {
        let receiver = fromA ? b.channel : a.channel
        return (fromA ? wireA : wireB).compactMap { bytes in
            TapRendezvousEnvelope.decoded(bytes)?.sealed.flatMap { receiver?.open($0) }
        }
    }
}

private func contains(_ haystack: Data, _ needle: Data) -> Bool {
    !needle.isEmpty && haystack.range(of: needle) != nil
}

// MARK: - P1: nothing identifying before both say yes

/// The link's order is the privacy contract: ephemeral hellos, a sealed ranging token, the name and
/// companion only after the tap, the long-term keys only after both said yes.
@MainActor
struct TapRendezvousLinkTests {

    @Test func nothingIdentifyingCrossesBeforeBothSayYes() {
        let rae = Person("Rae Okafor"), sam = Person("Sam Delacroix")
        var pair = LinkPair()
        pair.greetAndRange()
        // Before the tap: no name, no key, no fingerprint, sealed or clear.
        for bytes in pair.wireA { for secret in rae.identifyingBytes { #expect(!contains(bytes, secret)) } }
        #expect(pair.opened(fromA: true).map(\.kind) == [.range])
        pair.tap(rae: rae, sam: sam)
        #expect(pair.outputsA.contains(.tapped) && pair.outputsB.contains(.tapped))
        #expect(pair.outputsA.contains(.ask(name: sam.name, look: Data("look-sam".utf8))))
        #expect(pair.opened(fromA: true).map(\.kind) == [.range, .reveal])
        pair.pump(pair.a.answer(true, identity: rae.identity), fromA: true)
        // Rae said yes, Sam has not: still nothing long-term, and no signature was made.
        #expect(rae.signatures == 0)
        #expect(!pair.opened(fromA: true).contains { $0.kind == .card || $0.signingKey != nil })
        // The wire itself never carries a key, a fingerprint or a name in the clear.
        for bytes in pair.wireA { for secret in rae.identifyingBytes { #expect(!contains(bytes, secret)) } }
        pair.pump(pair.b.answer(true, identity: sam.identity), fromA: false)
        let kindsA = pair.opened(fromA: true).map(\.kind)
        #expect(kindsA == [.range, .reveal, .answer, .card])
        #expect(pair.opened(fromA: false).map(\.kind) == [.range, .reveal, .answer, .card])
        for bytes in pair.wireA + pair.wireB {
            for secret in rae.identifyingBytes + sam.identifyingBytes { #expect(!contains(bytes, secret)) }
        }
        let matchedA = pair.outputsA.compactMap { if case .matched(let m) = $0 { m } else { nil } }
        let matchedB = pair.outputsB.compactMap { if case .matched(let m) = $0 { m } else { nil } }
        #expect(matchedA.map(\.fingerprint) == [sam.fingerprint] && matchedA.first?.displayName == sam.name)
        #expect(matchedB.map(\.signingPublicKey) == [rae.signing.publicKey.rawRepresentation])
    }

    /// Phones side by side, a hand's width apart, tap after a second there and not sooner; past 25 cm they never do.
    @Test func phonesSideBySideTapAfterASecondAndPhonesFurtherOffNever() {
        /// Whether five readings at `meters`, spread over `seconds`, tap.
        func taps(at meters: Double, for seconds: Double) -> Bool {
            var pair = LinkPair()
            pair.greetAndRange()
            let start = Date(timeIntervalSince1970: 1_000)
            for step in 0...4 {
                let at = start.addingTimeInterval(seconds * Double(step) / 4)
                pair.pump(pair.a.distance(meters, at: at) { ("Rae", Data()) }, fromA: true)
            }
            return pair.outputsA.contains(.tapped)
        }
        #expect(taps(at: 0.22, for: 1.0))
        #expect(!taps(at: 0.22, for: 0.9))
        #expect(!taps(at: 0.26, for: 3.0))
    }

    /// **Two apps with different rules: each phone measures its own whole hold, so both must be met.** The wider
    /// phone taps alone and reveals itself; nobody is asked anything until the narrower, longer hold is met too.
    /// What crosses before the tap is a ranging token alone: no distance, no hold.
    @Test func twoPhonesWithDifferentRulesNeedBothMet() {
        var pair = LinkPair(
            connectA: ProximityTapHold(distanceMeters: 0.4, seconds: 0.5),
            connectB: ProximityTapHold(distanceMeters: 0.1, seconds: 1.5))
        pair.greetAndRange()
        let start = Date(timeIntervalSince1970: 1_000)
        /// Both phones read `meters` every tenth of a second over `steps`.
        func hold(_ meters: Double, _ steps: Range<Int>) {
            for step in steps {
                let at = start.addingTimeInterval(Double(step) / 10)
                pair.pump(pair.a.distance(meters, at: at) { ("Rae", Data()) }, fromA: true)
                pair.pump(pair.b.distance(meters, at: at) { ("Sam", Data()) }, fromA: false)
            }
        }
        func asked(_ outputs: [TapRendezvousLinkOutput]) -> Bool {
            outputs.contains { if case .ask = $0 { true } else { false } }
        }
        #expect(pair.opened(fromA: true) == [
            TapRendezvousMessage(kind: .range, sequence: 1, rangingToken: Data("token-a".utf8))
        ])
        hold(0.3, 0..<30)
        #expect(pair.outputsA.contains(.tapped) && !pair.outputsB.contains(.tapped))
        #expect(!asked(pair.outputsA) && !asked(pair.outputsB), "one phone's rule asked for both")
        hold(0.05, 30..<45)
        #expect(!pair.outputsB.contains(.tapped), "1.4 seconds met a hold of 1.5")
        hold(0.05, 45..<47)
        #expect(pair.outputsB.contains(.tapped) && asked(pair.outputsA) && asked(pair.outputsB))
    }

    @Test func notNowSendsNoCardAndSignsNothing() {
        let rae = Person("Rae Okafor"), sam = Person("Sam Delacroix")
        var pair = LinkPair()
        pair.greetAndRange()
        pair.tap(rae: rae, sam: sam)
        pair.pump(pair.a.answer(true, identity: rae.identity), fromA: true)
        pair.pump(pair.b.answer(false, identity: nil), fromA: false)
        #expect(pair.outputsA.contains(.end(.declinedThere)))
        #expect(pair.outputsB.contains(.end(.declinedHere)))
        #expect(rae.signatures == 0 && sam.signatures == 0)
        #expect(!(pair.opened(fromA: true) + pair.opened(fromA: false)).contains { $0.kind == .card })
    }

    @Test func aCardBeforeThisPersonSaidYesIsRefused() throws {
        let rae = Person("Rae Okafor"), sam = Person("Sam Delacroix")
        var pair = LinkPair()
        pair.greetAndRange()
        pair.tap(rae: rae, sam: sam)
        let channel = try #require(pair.b.channel)
        let early = TapRendezvousMessage(
            kind: .card, sequence: 3, signingKey: sam.signing.publicKey.rawRepresentation,
            keyAgreementKey: sam.agreement.publicKey.rawRepresentation, signature: Data(count: 64))
        let bytes = try TapRendezvousEnvelope.sealed(channel.seal(early)).encoded()
        #expect(pair.a.receive(bytes) == [.end(.refused("a card before both said yes"))])
    }

    @Test func aRelayThatSwapsTheHellosReadsNothing() {
        var a = TapRendezvousLink(secrets: .fresh(), profile: tapProfile, connect: tapConnect)
        var b = TapRendezvousLink(secrets: .fresh(), profile: tapProfile, connect: tapConnect)
        var relayToA = TapRendezvousLink(secrets: .fresh(), profile: tapProfile, connect: tapConnect)
        var relayToB = TapRendezvousLink(secrets: .fresh(), profile: tapProfile, connect: tapConnect)
        guard case .send(let helloA) = a.begin().first, case .send(let helloRA) = relayToA.begin().first,
              case .send(let helloRB) = relayToB.begin().first else { Issue.record("no hello"); return }
        _ = a.receive(helloRA)
        _ = b.receive(helloRB)
        _ = relayToA.receive(helloA)
        guard case .send(let range) = a.setLocalRangingToken(Data("token-a".utf8)).first else {
            Issue.record("no range"); return
        }
        // Forwarded unchanged to B, Rae's sealed token does not open under B's key with the relay.
        #expect(b.receive(range).first.map { if case .end(.refused) = $0 { true } else { false } } == true)
    }

    @Test func aReflectedHelloIsRefused() {
        var a = TapRendezvousLink(secrets: .fresh(), profile: tapProfile, connect: tapConnect)
        guard case .send(let hello) = a.begin().first else { Issue.record("no hello"); return }
        #expect(a.receive(hello) == [.end(.refused("a second, malformed or reflected hello"))])
    }

    @Test func aCardSignedForAnotherRendezvousDoesNotVerify() {
        let rae = Person("Rae Okafor"), sam = Person("Sam Delacroix")
        var first = LinkPair()
        first.greetAndRange()
        first.tap(rae: rae, sam: sam)
        first.pump(first.a.answer(true, identity: rae.identity), fromA: true)
        first.pump(first.b.answer(true, identity: sam.identity), fromA: false)
        let stale = first.opened(fromA: false).first { $0.kind == .card }?.signature
        sam.signatureOverride = stale
        var second = LinkPair()
        second.greetAndRange()
        second.tap(rae: rae, sam: sam)
        second.pump(second.a.answer(true, identity: rae.identity), fromA: true)
        second.pump(second.b.answer(true, identity: sam.identity), fromA: false)
        #expect(second.outputsA.contains(.end(.refused("the card's signature does not verify"))))
        #expect(!second.outputsA.contains { if case .matched = $0 { true } else { false } })
    }
}

// MARK: - P2: short-lived, rotating, unlinkable

/// A radio fake that records what it was started with and mints a session id per start, as the pair
/// radio's posture does.
@MainActor
private final class RecordingPairRadio: ProximityPairRadioSession {
    var onPeerDiscovered: ((PeerHandle) -> Void)?
    var onPeerLost: ((PeerHandle) -> Void)?
    var onPeerChannelReady: ((NetworkPeerChannel) -> Void)?
    var onPeerDisconnected: ((PeerHandle, String) -> Void)?
    var onTransportError: ((String) -> Void)?
    var resolveDialer: ((String) -> PeerHandle?)?
    var shouldAcceptDialer: ((PeerHandle) -> Bool)?
    let isDiscoveryPaused = false
    private(set) var advertisedSessionID = ""
    let connectedPeers: [PeerHandle] = []
    private(set) var advertisements: [[String: String]] = []
    private(set) var sessionIDs: [String] = []
    private(set) var stops = 0

    func start(advertisement: [String: String]) throws {
        advertisements.append(advertisement)
        advertisedSessionID = UUID().uuidString
        sessionIDs.append(advertisedSessionID)
    }
    func republish(advertisement: [String: String]) {}
    func rotatePosture() {}
    func stop() {
        stops += 1
        advertisedSessionID = ""
    }
    /// The session id of every peer dialed, in order, and of every tunnel the engine ended.
    private(set) var dialed: [String] = []
    private(set) var ended: [String] = []
    /// Whether a dial is out that has neither connected nor failed.
    var isConnecting = false
    func dial(_ peer: PeerHandle, helloSID: String) { dialed.append(peer.discoveryInfo?["sid"] ?? "") }
    func endTunnel(_ peer: PeerHandle) {
        ended.append(peer.discoveryInfo?["sid"] ?? "")
        isConnecting = false
    }
    func hasConnectingPeers(besides peer: PeerHandle?) -> Bool { isConnecting }
    func pauseDiscovery() {}
    func resumeDiscovery() {}
    func channel(for peer: PeerHandle) -> NetworkPeerChannel { NetworkPeerChannel(peer: peer, host: sink) }
    /// Kept here: a channel holds its host weakly, and with no host every send fails.
    private let sink = Sink()

    /// A channel host that drops every send.
    private final class Sink: NetworkChannelHost {
        func send(_ data: Data, to peer: PeerHandle, mode: PeerDeliveryMode) async throws {}
        func openTransferCount(for peer: PeerHandle) -> Int { 0 }
    }
}

/// Every start and every rotation is a new stranger: fresh secrets, a fresh radio posture, and an
/// advertisement that names nobody.
@MainActor
struct TapRendezvousRotationTests {

    @Test func everyStartAndRotationIsAFreshStranger() {
        let host = PackageTestHost()
        let radio = RecordingPairRadio()
        let engine = ProximityTapRendezvous(
            host: host, profile: tapProfile, makeRadio: { radio }, makeRanging: { MockRangingProvider() }, now: Date.init)
        engine.start()
        let first = engine.secrets.hello
        engine.rotate()
        let second = engine.secrets.hello
        engine.stop()
        engine.start()
        let third = engine.secrets.hello
        engine.stop()
        let hellos = [first, second, third]
        #expect(Set(hellos.map(\.ephemeralKey)).count == 3)
        #expect(Set(hellos.map(\.nonce)).count == 3)
        #expect(Set(radio.sessionIDs).count == 3 && radio.advertisements.count == 3)
        #expect(radio.stops == 3 && engine.rotations == 3)
        // The owner's fields are the version and the mode alone: no name, no fingerprint, no mesh.
        for advertisement in radio.advertisements {
            #expect(advertisement == ["v": "1", "mode": "tap"])
        }
    }

    @Test func theRotationIsAtMostPresencesEpochAndASlowQuestionCannotHoldItForever() {
        #expect(TapRendezvousFormat.rotationInterval <= 900)
        #expect(ProximityTapRendezvousProfile.questionSecondsRange.upperBound < TapRendezvousFormat.rotationInterval)
        #expect(ProximityTapRendezvousProfile.closeDistanceRange.lowerBound >= ProximityTapHold.maximumDistanceMeters)
        func kept(_ seconds: TimeInterval, _ meters: Double) -> [Double] {
            let profile = ProximityTapRendezvousProfile(
                pair: tapProfile.pair, cardSignature: tapProfile.cardSignature, sealSalt: tapProfile.sealSalt,
                questionSeconds: seconds, closeDistanceMeters: meters)
            return [profile.questionSeconds, profile.closeDistanceMeters]
        }
        #expect(kept(120, 3) == [120, 3] && kept(1, 0.2) == [15, 1] && kept(900, 50) == [300, 10] && kept(.nan, .nan) == [15, 1])
    }

    @Test func aStoppedRendezvousForgetsEverything() {
        let host = PackageTestHost()
        let radio = RecordingPairRadio()
        let engine = ProximityTapRendezvous(
            host: host, profile: tapProfile, makeRadio: { radio }, makeRanging: { MockRangingProvider() }, now: Date.init)
        engine.start()
        radio.onPeerDiscovered?(PeerHandle(
            id: UUID(), displayHint: "", discoveryInfo: ["v": "1", "mode": "tap", "sid": "zzz"], advertisedFingerprint: nil))
        engine.stop()
        #expect(!engine.isRunning && engine.closeness == nil && engine.question == nil)
        #expect(engine.advertisedSessionIDForTesting.isEmpty)
    }
}

// MARK: - Meeting again after a link drops

/// A link that drops, or that never forms, must not cost the two phones the rest of the rotation: the
/// browser reports an advertisement once, so a peer this engine forgot would never be reported again.
@MainActor
struct TapRendezvousRelinkTests {

    /// An engine on a fake radio under a clock the cell moves.
    @MainActor
    private final class Bench {
        let host = PackageTestHost()
        let radio = RecordingPairRadio()
        var date = Date(timeIntervalSince1970: 1_000)
        private(set) var engine: ProximityTapRendezvous!

        init() {
            engine = ProximityTapRendezvous(
                host: host, profile: tapProfile, makeRadio: { [radio] in radio },
                makeRanging: { MockRangingProvider() }, now: { [unowned self] in date })
            engine.start()
        }

        /// A peer whose session id sorts after ours ("z…", ours to dial) or before it ("!…", theirs to dial).
        func sight(_ sid: String) -> PeerHandle {
            let peer = PeerHandle(
                id: UUID(), displayHint: "", discoveryInfo: ["v": "1", "mode": "tap", "sid": sid],
                advertisedFingerprint: nil)
            radio.onPeerDiscovered?(peer)
            return peer
        }

        func connect(_ peer: PeerHandle) { radio.onPeerChannelReady?(radio.channel(for: peer)) }

        /// Moves the clock and runs the watchdog every five seconds of it, as the engine does.
        func pass(_ seconds: Int) {
            for _ in 0..<(seconds / 5) {
                date = date.addingTimeInterval(5)
                engine.sweep()
            }
        }
    }

    @Test func aPeerWhoseLinkDroppedIsDialedAgain() {
        let bench = Bench()
        let peer = bench.sight("z1")
        #expect(bench.radio.dialed == ["z1"])
        bench.connect(peer)
        bench.radio.onPeerDisconnected?(peer, "refused: the other phone had not browsed us yet")
        #expect(bench.radio.dialed == ["z1"], "no tight redial loop")
        bench.pass(10)
        #expect(bench.radio.dialed.first == "z1" && bench.radio.dialed.count >= 2)
        bench.engine.stop()
    }

    @Test func aPeerWhoseLinkDroppedIsStillResolvedAndAccepted() {
        let bench = Bench()
        let peer = bench.sight("!1")
        bench.connect(peer)
        bench.radio.onPeerDisconnected?(peer, "the other phone gave up an idle link")
        #expect(bench.radio.resolveDialer?("!1") == peer)
        #expect(bench.radio.shouldAcceptDialer?(peer) == true)
        bench.engine.stop()
    }

    @Test func aPeerThatLeftTheAirIsForgotten() {
        let bench = Bench()
        let peer = bench.sight("!1")
        bench.radio.onPeerLost?(peer)
        #expect(bench.radio.resolveDialer?("!1") == nil)
        bench.engine.stop()
    }

    @Test func anIdleLinkGivesUpAndTheOnlyPhoneAroundIsTriedAgainSoon() {
        let bench = Bench()
        bench.connect(bench.sight("z1"))
        bench.pass(30)
        #expect(bench.radio.ended == ["z1"])
        bench.pass(10)
        #expect(bench.radio.dialed.count >= 2)
        bench.engine.stop()
    }

    @Test func anIdleLinkGivesTheNextPhoneItsTurnFirst() {
        let bench = Bench()
        bench.connect(bench.sight("z1"))
        _ = bench.sight("z2")
        bench.pass(40)
        #expect(Array(bench.radio.dialed.prefix(2)) == ["z1", "z2"])
        bench.engine.stop()
    }

    @Test func aDialThatNeverConnectsIsGivenUp() {
        let bench = Bench()
        _ = bench.sight("z1")
        bench.radio.isConnecting = true
        _ = bench.sight("z2")
        #expect(bench.radio.dialed == ["z1"])
        bench.pass(15)
        #expect(bench.radio.ended == ["z1"])
        #expect(bench.radio.dialed == ["z1", "z2"] || bench.radio.dialed.prefix(2) == ["z1", "z2"])
        bench.engine.stop()
    }

    /// The hard rest stays for a phone that broke the protocol (and, by the same door, one told Not now).
    @Test func aPeerThatBrokeTheProtocolIsLeftAloneForTheFullCooling() async throws {
        let bench = Bench()
        let peer = bench.sight("z1")
        let channel = bench.radio.channel(for: peer)
        bench.radio.onPeerChannelReady?(channel)
        channel.receive(Data("not a frame".utf8), at: bench.date)
        // The frame crosses one main-actor hop. R2: bounded.
        for _ in 0..<200 where bench.radio.ended.isEmpty { try await Task.sleep(for: .milliseconds(5)) }
        #expect(bench.radio.ended == ["z1"])
        #expect(bench.radio.shouldAcceptDialer?(peer) == false)
        bench.pass(40)
        #expect(bench.radio.dialed == ["z1"])
        bench.pass(10)
        #expect(bench.radio.dialed.count >= 2)
        bench.engine.stop()
    }
}

// MARK: - The steps between a link and a distance, as audit lines (0.3.1)

/// Two phones could open a link and never show the rings, and nothing said which step was missing. Each
/// step now writes a line under the profile's audit area: the dial, the link, this side's ranging token,
/// the peer's, ranging starting, the first reading, the provider's suspensions and invalidation, and why
/// a link ended. No line names the other phone.
@MainActor
struct TapRendezvousStepAuditTests {

    /// An engine on a fake radio, under a clock the cell moves, with every line the cell's own calls cause. Each link
    /// gets a ranging mock of its own, as a host gives it: one shared by two links replays the first one's last
    /// state to the second when its `stop()` runs late, as it did on a slow CI simulator (2026-12-18).
    @MainActor
    private final class Bench {
        let host = PackageTestHost()
        let radio = RecordingPairRadio()
        /// The newest link's.
        private(set) var ranging: MockRangingProvider
        let capture = PackageAuditCapture(markedOnly: true)
        var date = Date(timeIntervalSince1970: 1_000)
        private(set) var engine: ProximityTapRendezvous!

        init(hardware: Bool = true, policy: ProximityConnectionPolicy = .packageMesh) {
            ranging = MockRangingProvider(isHardwareSupported: hardware)
            engine = ProximityTapRendezvous(
                host: host, profile: rendezvousProfile(policy), makeRadio: { [radio] in radio },
                makeRanging: { [unowned self] in
                    ranging = MockRangingProvider(isHardwareSupported: hardware)
                    return ranging
                }, now: { [unowned self] in date })
            engine.start()
        }

        /// A peer whose session id sorts after ours ("z…", ours to dial) or before it ("!…", theirs to dial).
        func sight(_ sid: String) -> PeerHandle {
            let peer = PeerHandle(
                id: UUID(), displayHint: "", discoveryInfo: ["v": "1", "mode": "tap", "sid": sid],
                advertisedFingerprint: nil)
            capture.marking { radio.onPeerDiscovered?(peer) }
            return peer
        }

        /// Opens the link and answers the channel the engine reads.
        func connect(_ peer: PeerHandle) -> NetworkPeerChannel {
            let channel = radio.channel(for: peer)
            capture.marking { radio.onPeerChannelReady?(channel) }
            return channel
        }

        /// The other phone's hello and its sealed ranging token, as its own link writes them.
        func peerGreetsAndRanges(on channel: NetworkPeerChannel) throws {
            var peer = TapRendezvousLink(secrets: .fresh(), profile: tapProfile, connect: tapConnect)
            var frames: [Data] = []
            for case .send(let bytes) in peer.begin() { frames.append(bytes) }
            _ = peer.receive(try TapRendezvousEnvelope.hello(engine.secrets.hello).encoded())
            for case .send(let bytes) in peer.setLocalRangingToken(Data("peer-token".utf8)) { frames.append(bytes) }
            capture.marking { for frame in frames { channel.receive(frame, at: date) } }
        }

        /// Moves the clock and runs the watchdog every five seconds of it, as the engine does.
        func pass(_ seconds: Int) {
            capture.marking {
                for _ in 0..<(seconds / 5) {
                    date = date.addingTimeInterval(5)
                    engine.sweep()
                }
            }
        }

        /// The kept events, without the area's prefix, in order.
        var events: [String] { capture.lines.map { String($0.event.dropFirst("tapTest.".count)) } }

        func context(of event: String) -> [String: String]? {
            capture.lines(named: "tapTest.\(event)").first?.context
        }

        /// Waits for `event` to be kept: a frame, a token and a reading each cross a main-actor hop. R2: bounded.
        func wait(for event: String) async throws {
            for _ in 0..<400 where capture.lines(named: "tapTest.\(event)").isEmpty {
                try await Task.sleep(for: .milliseconds(5))
            }
        }
    }

    @Test func aLinkThatMeasuresSaysEveryStepAndNamesNobody() async throws {
        let bench = Bench()
        let peer = bench.sight("z-peer-session-id")
        let channel = bench.connect(peer)
        try await bench.wait(for: "ranging.tokenReady")
        try bench.peerGreetsAndRanges(on: channel)
        try await bench.wait(for: "ranging.started")
        bench.capture.marking { bench.ranging.simulateUnknownDistance() }
        try await bench.wait(for: "ranging.noDistanceYet")
        bench.date = bench.date.addingTimeInterval(4)
        bench.capture.marking {
            bench.ranging.simulateDistance(1.2)
            bench.ranging.simulateDistance(1.1)
        }
        try await bench.wait(for: "ranging.firstDistance")
        #expect(bench.ranging.retryCalls == 1, "a rendezvous link asks to measure again after a timeout")
        bench.pass(15)

        #expect(bench.events == [
            "dial.started", "link.opened", "ranging.tokenReady", "ranging.tokenSent", "ranging.peerTokenReceived",
            "ranging.started", "ranging.noDistanceYet", "ranging.firstDistance", "link.ended",
            "dial.started"   // five seconds after the silent link: the only phone around is tried again
        ], "the steps, in order: \(bench.events)")
        #expect(bench.context(of: "link.opened") == ["role": "dialed"])
        #expect(bench.context(of: "ranging.started") == ["hardware": "true"])
        #expect(bench.context(of: "ranging.firstDistance") == ["close": "true", "seconds": "4"])
        #expect(bench.context(of: "link.ended") == [
            "reason": "silent", "measured": "true", "close": "true", "tapped": "false", "seconds": "14"
        ], "the end's line: \(String(describing: bench.context(of: "link.ended")))")
        // Public repositories read these lines: none carries the peer's session id, a token or a key.
        let secrets = ["z-peer-session-id", "peer-token", Data("peer-token".utf8).base64EncodedString(),
                       bench.engine.secrets.hello.ephemeralKey.base64EncodedString()]
        for line in bench.capture.lines {
            for value in line.context.values + [line.event] {
                for secret in secrets { #expect(!value.contains(secret), "\(line.event) carries \(secret)") }
            }
        }
        bench.engine.stop()
    }

    /// A rendezvous whose policy has no hold could never be tapped, so it never starts and says why.
    @Test func aRendezvousWithoutAHoldNeverStarts() {
        // R2: the two confirmations without a hold.
        for policy in [ProximityConnectionPolicy.packagePair, .packageCoach] {
            let bench = Bench(policy: policy)
            bench.capture.marking { bench.engine.start() }
            #expect(!bench.engine.isRunning && bench.events == ["profile.hasNoHold"], "\(bench.events)")
        }
    }

    /// The engine taps on the hold of its profile's policy.
    @Test func aLinkTapsOnItsProfilesHold() async throws {
        let hold = ProximityTapHold(distanceMeters: 0.1, seconds: 1.5)
        let bench = Bench(policy: .packageMesh(holding: hold))
        var taps = 0
        bench.engine.onTap = { taps += 1 }
        let channel = bench.connect(bench.sight("!1"))
        try await bench.wait(for: "ranging.tokenReady")
        try bench.peerGreetsAndRanges(on: channel)
        try await bench.wait(for: "ranging.started")

        /// One reading, `seconds` on, and the main-actor hop it crosses waited out by the rings it moves.
        func read(_ meters: Double, after seconds: Double) async throws {
            bench.date = bench.date.addingTimeInterval(seconds)
            bench.ranging.simulateDistance(meters)
            let strength = 1 - meters / tapProfile.closeDistanceMeters
            for _ in 0..<400 where bench.engine.closeness != strength { try await Task.sleep(for: .milliseconds(5)) }
            try #require(bench.engine.closeness == strength, "the reading at \(meters) m was not taken")
        }
        for step in 0..<6 { try await read(0.2 + Double(step) / 1_000, after: 0.5) }
        #expect(taps == 0, "20 cm tapped for an app that asks for 10")
        for step in 0..<3 { try await read(0.05 + Double(step) / 1_000, after: 0.6) }
        #expect(taps == 0, "1.2 seconds were a hold of 1.5")
        try await read(0.054, after: 0.6)
        #expect(taps == 1, "\(taps) taps")
        bench.engine.stop()
    }

    @Test func aPhoneThatCannotMintItsTokenSaysSoAndItsLinkEndsUnmeasured() async throws {
        let bench = Bench(hardware: false)
        _ = bench.connect(bench.sight("!1"))
        try await bench.wait(for: "ranging.tokenFailed")
        try await bench.wait(for: "ranging.unsupported")
        bench.pass(30)
        #expect(bench.context(of: "link.opened") == ["role": "accepted"])
        #expect(bench.context(of: "ranging.tokenFailed") == ["error": "hardwareUnsupported"])
        #expect(bench.capture.lines(named: "tapTest.ranging.unsupported").count == 1)
        #expect(bench.capture.lines(named: "tapTest.ranging.tokenReady").isEmpty
                    && bench.capture.lines(named: "tapTest.ranging.tokenSent").isEmpty)
        #expect(bench.context(of: "link.ended") == [
            "reason": "idle", "measured": "false", "close": "false", "tapped": "false", "seconds": "30"
        ])
        bench.engine.stop()
    }

    @Test func aSuspendedResumedAndInvalidatedSessionEachWriteALine() async throws {
        let bench = Bench()
        _ = bench.connect(bench.sight("!1"))
        try await bench.wait(for: "ranging.tokenReady")
        bench.capture.marking {
            bench.ranging.simulateResumed()   // running with no suspension before it: a start, not a resume
            bench.ranging.simulateSuspended()
            bench.ranging.simulateSuspended()
            bench.ranging.simulateResumed()
            bench.ranging.simulateInvalidated(reason: "The user did not allow it.")
        }
        try await bench.wait(for: "ranging.invalidated")
        let ranging = bench.events.filter { $0.hasPrefix("ranging.") && $0 != "ranging.tokenReady" }
        #expect(ranging == ["ranging.suspended", "ranging.resumed", "ranging.invalidated"], "\(ranging)")
        #expect(bench.context(of: "ranging.invalidated") == ["error": "The user did not allow it."])
        #expect(bench.context(of: "link.ended")?["reason"] == "measuringEnded")
        bench.capture.marking { bench.engine.stop() }
    }

    /// Waits for `count` lines of `event`. R2: bounded.
    private func wait(_ bench: Bench, for event: String, count: Int) async throws {
        for _ in 0..<400 where bench.capture.lines(named: "tapTest.\(event)").count < count {
            try await Task.sleep(for: .milliseconds(5))
        }
        try #require(bench.capture.lines(named: "tapTest.\(event)").count == count)
    }

    @Test func aTimedOutPeerKeepsItsLinkAndAPeerThatStoppedEndsIt() async throws {
        let bench = Bench()
        _ = bench.connect(bench.sight("!1"))
        bench.capture.marking { bench.ranging.simulatePeerRemoved(.timedOut) }
        try await wait(bench, for: "ranging.peerRemoved", count: 1)
        #expect(bench.context(of: "ranging.peerRemoved") == ["reason": "timedOut", "measured": "false", "seconds": "0"])
        #expect(bench.context(of: "link.ended") == nil, "the provider measures again on the same link")
        bench.capture.marking { bench.ranging.simulatePeerRemoved(.peerEnded) }
        try await wait(bench, for: "link.ended", count: 1)
        #expect(bench.context(of: "link.ended")?["reason"] == "peerStoppedMeasuring")
        bench.engine.stop()
    }

    /// A phone that may not measure must not be dialed every few seconds for ever; a distance clears the count.
    @Test func linksThatKeepLosingMeasuringStopEndingEarly() async throws {
        let bench = Bench()
        let peer = bench.sight("!1")
        for lost in 1...ProximityTapRendezvous.maxQuickEnds {
            _ = bench.connect(peer)
            bench.capture.marking { bench.ranging.simulateInvalidated(reason: "code 1: no") }
            try await wait(bench, for: "link.ended", count: lost)
        }
        _ = bench.connect(peer)
        bench.capture.marking { bench.ranging.simulateInvalidated(reason: "code 1: no") }
        try await wait(bench, for: "ranging.invalidated", count: ProximityTapRendezvous.maxQuickEnds + 1)
        bench.pass(25)
        #expect(bench.capture.lines(named: "tapTest.link.ended").count == ProximityTapRendezvous.maxQuickEnds)
        bench.pass(5)
        #expect(bench.capture.lines(named: "tapTest.link.ended").last?.context["reason"] == "idle")
        bench.engine.stop()
    }

    @Test func theRingsGoWithTheMeasuringAndASuspendedLinkWaitsToResume() async throws {
        let bench = Bench()
        let channel = bench.connect(bench.sight("!1"))
        try await bench.wait(for: "ranging.tokenReady")
        try bench.peerGreetsAndRanges(on: channel)
        try await bench.wait(for: "ranging.started")
        bench.capture.marking { bench.ranging.simulateDistance(1) }
        try await bench.wait(for: "ranging.firstDistance")
        #expect(bench.engine.closeness != nil)
        bench.capture.marking { bench.ranging.simulateSuspended() }
        try await bench.wait(for: "ranging.suspended")
        #expect(bench.engine.closeness == nil)
        bench.pass(15)
        #expect(bench.context(of: "link.ended") == nil)
        bench.capture.marking { bench.ranging.simulateResumed() }
        try await bench.wait(for: "ranging.resumed")
        bench.pass(5)
        #expect(bench.context(of: "link.ended") == nil, "the silence is counted from the resume")
        bench.pass(5)
        #expect(bench.context(of: "link.ended")?["reason"] == "silent")
        bench.engine.stop()
    }

    @Test func aRefusedDialerABrokenProtocolAndALostDialEachSayWhy() async throws {
        let bench = Bench()
        let first = bench.sight("z1")
        let channel = bench.connect(first)
        let other = bench.sight("!2")
        let whileLinked = bench.capture.marking { bench.radio.shouldAcceptDialer?(other) }
        #expect(whileLinked == false)
        #expect(bench.context(of: "dialer.refused") == ["reason": "linkUp"])

        bench.capture.marking { channel.receive(Data("not a frame".utf8), at: bench.date) }
        try await bench.wait(for: "link.ended")
        #expect(bench.context(of: "link.ended")?["reason"] == "refused")
        #expect(bench.context(of: "link.ended")?["detail"] == "unreadable frame")
        let whileCooling = bench.capture.marking { bench.radio.shouldAcceptDialer?(first) }
        #expect(whileCooling == false)
        #expect(bench.capture.lines(named: "tapTest.dialer.refused").map { $0.context["reason"] } == ["linkUp", "cooling"])

        // The other phone's turn passed; a dial to a third that fails, and one that never connects.
        let third = bench.sight("z3")
        #expect(bench.capture.lines(named: "tapTest.dial.started").count == 2, "\(bench.events)")
        bench.capture.marking { bench.radio.onPeerDisconnected?(third, "refused") }
        #expect(bench.capture.lines(named: "tapTest.dial.failed").count == 1)
        bench.pass(10)
        bench.radio.isConnecting = true
        bench.pass(15)
        #expect(bench.capture.lines(named: "tapTest.dial.timedOut").count == 1, "\(bench.events)")
        bench.engine.stop()
    }
}

// MARK: - The mesh's narrowed stranger door

/// A host that meets new people by tapping narrows the mesh's open doors to the keys it already has a
/// reason to admit. Every other stranger is refused at the channel introduction, with nothing recorded.
struct MeshStrangerDoorTests {

    @Test func narrowedDoorsAdmitOnlyTheirKeys() {
        let meshID = UUID()
        let local = MeshIntroductionHarness.endpoint(meshID: meshID, sessionID: "local")
        let matched = MeshIntroductionHarness.endpoint(meshID: meshID, sessionID: "matched")
        let bystander = MeshIntroductionHarness.endpoint(meshID: meshID, sessionID: "bystander")
        let roster = MeshIntroductionRoster(
            members: [local.hello.signingPublicKey], admitsStrangersProvisionally: true,
            admissibleStrangers: [matched.hello.signingPublicKey])
        var nonces = MeshIntroductionNonceCache()
        var forMatched = MeshChannelIntroductionExchange(role: .responder, localHello: local.hello)
        var forBystander = MeshChannelIntroductionExchange(role: .responder, localHello: local.hello)
        #expect(forMatched.receive(matched.hello, roster: roster, nonces: &nonces) == nil)
        #expect(forBystander.receive(bystander.hello, roster: roster, nonces: &nonces) == .unknownIdentity)
        #expect(forBystander.bind(channelBindingHash: MeshIntroductionHarness.binding) == nil)
    }

    @Test func unnarrowedDoorsAreUnchangedAndShutDoorsAdmitNobody() {
        let key = Data(repeating: 7, count: 32)
        #expect(MeshIntroductionRoster(members: [], admitsStrangersProvisionally: true).admitsStrangerProvisionally(key))
        #expect(!MeshIntroductionRoster(members: [], admissibleStrangers: [key]).admitsStrangerProvisionally(key))
        let many = Set((0..<40).map { Data(repeating: UInt8($0), count: 32) })
        let capped = MeshIntroductionRoster(members: [], admitsStrangersProvisionally: true, admissibleStrangers: many)
        #expect(capped.admissibleStrangers?.count == MeshIntroductionRoster.maxAdmissibleStrangers)
    }
}

/// A yes can be taken back while the other person has not answered, and a yes nobody answers ends.
@MainActor
struct TapRendezvousWaitingTests {

    @Test func withdrawingWithNothingUpIsANoOpAndTheWaitIsBounded() {
        let host = PackageTestHost()
        let engine = ProximityTapRendezvous(
            host: host, profile: tapProfile, makeRadio: { RecordingPairRadio() }, makeRanging: { MockRangingProvider() },
            now: Date.init)
        engine.start()
        engine.withdraw()
        engine.sweep()
        #expect(engine.isRunning && engine.question == nil && !engine.isWaitingForPeer)
        #expect(tapProfile.questionSeconds <= 120)
        engine.stop()
    }
}
