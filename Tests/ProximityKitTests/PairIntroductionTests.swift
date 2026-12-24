// PairIntroductionTests.swift
// ProximityKitTests
//
// Who a pair session says this device is (0.3.0). A kept friend its host recognizes gets the device's own
// identity with every frame sealed to them; a device the person here picked gets it in the clear, as every
// release before this one sends it; anyone else is introduced to keys made for that one connection, with no
// name and no ranging token.
//
// What the cells hold:
//
//   - a stranger who connects reads no lasting key, no fingerprint and no name in anything they are sent, two
//     visits share no key, and the share they send still arrives;
//   - two friends trade a share with no readable envelope on the wire, each verified under its own identity;
//   - a device that copied a friend's record and one that claims the friend's key-agreement key commit
//     nothing and are sent no share; one that replays the friend's introduction reads nothing and delivers
//     nothing of its own;
//   - a device that claims the picked one's session id, one that connects while a pick waits, and one with a
//     friend's tag but no flag are strangers;
//   - on a connection in the clear, a payload signed by another key than the introduction's is not delivered;
//   - a device with no sealed-introduction flag (a release before 0.3.0) still gets what the person sends it;
//   - sending to a device that connected first names this person and keeps the throwaway keys;
//   - the key a sender showed is reported as one that may be temporary over a connection this device opened,
//     and as lasting over one the sender opened;
//   - the throwaway identity touches no keychain row, and the record says it reads sealed introductions only
//     when the host can recognize a friend.
//
// Every cell runs the real session over the real radio with its framework objects suppressed, its channels
// joined by an in-memory wire that keeps every frame, so nothing starts Bonjour.

import Foundation
@testable import ProximityKit
import Testing

/// The pair session's introductions: friends sealed, strangers a throwaway, the picked as before.
@Suite @MainActor struct PairIntroductionTests {

    /// The bundle's in-memory keychain, read as each cell's suite instance is built.
    let keychain = PackageTestEnvironment.keychain

    // MARK: - Strangers

    /// **A stranger learns nothing that lasts, and their share still arrives.** The stranger here is a
    /// phone of a release before 0.3.0: it reads no flag and introduces itself in the clear.
    @Test func aStrangerIsIntroducedToAThrowawayAndTheirShareArrives() async throws {
        let robin = try Phone("Robin Featherstone")
        var keys: [Data] = []
        // R2: bounded by the two visits.
        for visit in 1...2 {
            let (wire, channel) = try robin.admit(record(sid: "stranger-\(visit)"))
            try await until { !wire.envelopes.isEmpty }
            let shown = try #require(wire.envelopes.first)
            keys.append(shown.senderSigningPublicKey)

            let stranger = OldPhone(wire: wire, channel: channel)
            try await stranger.introduce()
            try await until { wire.envelopes.contains { $0.payloadTypeToken == Phone.heartbeat } }
            try stranger.send(Data("soup \(visit)".utf8), to: shown)
            try await until { robin.inbox.payloads.count == visit }

            #expect(robin.inbox.payloads.last == Data("soup \(visit)".utf8), "the stranger's share did not arrive")
            #expect(wire.envelopes.allSatisfy { $0.senderDisplayName.isEmpty }, "the name reached a stranger")
            #expect(wire.identifying(robin).isEmpty, "a stranger was sent \(wire.identifying(robin))")
            let body = try JSONSerialization.jsonObject(with: shown.payload) as? [String: Any]
            #expect(body?["discoveryToken"] == nil, "a stranger was handed a ranging token")
            robin.session.stop()
            robin.session.start()
        }
        #expect(Set(keys).count == 2, "two visits showed the same key")
        try robin.tearDown()
    }

    /// **Sending to a device that connected first names this person and nothing else of them.**
    @Test func aShareSentBackToAStrangerCarriesTheNameAndTheThrowawayKeys() async throws {
        let robin = try Phone("Robin Featherstone")
        let (wire, channel) = try robin.admit(record(sid: "stranger"))
        try await until { !wire.envelopes.isEmpty }
        let stranger = OldPhone(wire: wire, channel: channel)
        try await stranger.introduce()
        try await until { robin.session.nearbyPeers.first?.fingerprint != nil }
        robin.session.send(Phone.note("salad"), to: try #require(robin.session.nearbyPeers.first))
        try await until { stranger.notes.count == 1 }
        #expect(stranger.notes == [Data("salad".utf8)])
        #expect(wire.envelopes.last { $0.payloadTypeToken == Phone.noteToken }?.senderDisplayName == "Robin Featherstone")
        #expect(wire.identifying(robin).contains("name"), "the search misses a name that was sent in the clear")
        #expect(wire.identifying(robin, besidesName: true).isEmpty, "the share carried a lasting key")
        try robin.tearDown()
    }

    /// **A sender's key is lasting when the sender opened the connection, and may not be when this device did.**
    @Test(arguments: [false, true])
    func aSendersKeyMayBeTemporaryOnlyOverAConnectionOpenedHere(_ dialedHere: Bool) async throws {
        let robin = try Phone("Robin Featherstone")
        let row = try robin.browse(record(sid: "sender"))
        if dialedHere {
            robin.session.send(Phone.note("bread"), to: try #require(robin.session.nearbyPeers.first))
        }
        let (wire, channel) = robin.open(row, dialed: dialedHere)
        let sender = OldPhone(wire: wire, channel: channel)
        try await sender.introduce()
        try await until { robin.session.nearbyPeers.first?.fingerprint != nil }
        let shown = try #require(wire.envelopes.first)
        try sender.send(Data("soup".utf8), to: shown)
        try await until { robin.inbox.payloads.count == 1 }
        #expect(robin.inbox.temporaryKeys == [dialedHere])
        let unknown = ProximityCoordinator(
            identity: robin.identity, transport: channel, ranging: NoopRangingProvider(), inspector: nil,
            payloadHandler: nil, trustPolicy: nil, replayCache: ReplayCache(), displayName: "", timeoutSeconds: 1)
        #expect(robin.session.peerKeyMayBeTemporary(on: unknown), "a pairing that is gone was vouched for")
        try robin.tearDown()
    }

    /// **The person picked this device, and it is of a release before 0.3.0: it gets what it always got.**
    @Test func aPickedDeviceWithoutTheFlagGetsTheOwnIdentityAndTheShare() async throws {
        let robin = try Phone("Robin Featherstone")
        let row = try robin.browse(record(sid: "older"))
        robin.session.send(Phone.note("bread"), to: try #require(robin.session.nearbyPeers.first))
        let (wire, channel) = robin.open(row, dialed: true)
        let older = OldPhone(wire: wire, channel: channel)
        try await older.introduce()
        try await until { older.notes.count == 1 }
        #expect(older.notes == [Data("bread".utf8)])
        #expect(wire.envelopes.first?.senderSigningPublicKey == robin.identity.localSigningPublicKey,
                "a share the person sent no longer comes from them, so nobody can block its sender")
        try robin.tearDown()
    }

    /// The devices the person here did not pick, though something about them says they might have.
    enum Unpicked: CaseIterable {
        /// Connects naming the picked device's session id, which anybody can read off the air.
        case claimsThePickedSessionID
        /// Connects while the person's send to another device is still waiting.
        case connectsWhileAPickWaits
        /// Carries a friend's tag and no flag: that friend's older release, or a copy with the flag dropped.
        case carriesAFriendsTagWithoutTheFlag
    }

    /// **Only the device this one dialed for the person is the picked one.**
    @Test(arguments: Unpicked.allCases)
    func aDeviceThePersonDidNotPickMeetsAThrowaway(_ unpicked: Unpicked) async throws {
        let robin = try Phone("Robin Featherstone"), sam = try Phone("Samantha Delacroix")
        let picked = try robin.browse(record(sid: "picked"))
        let pickedRow = try #require(robin.session.nearbyPeers.first)
        let wire: Wire
        switch unpicked {
        case .claimsThePickedSessionID:
            robin.session.send(Phone.note("tea"), to: pickedRow)
            wire = robin.open(picked).wire
        case .connectsWhileAPickWaits:
            robin.session.send(Phone.note("tea"), to: pickedRow)
            wire = robin.open(try robin.browse(record(sid: "another"))).wire
        case .carriesAFriendsTagWithoutTheFlag:
            robin.keeps(sam, tag: "pair-tag-01=")
            let older = ProximityPairAdvertisement.ownerFields(mode: "pair", name: "", friendTags: ["pair-tag-01="])
            wire = try robin.admit(ProximityPairAdvertisement.publishedFields(from: older, sessionID: "sam-older")).wire
        }
        try await until { !wire.envelopes.isEmpty }
        #expect(!wire.envelopes.isEmpty, "\(unpicked) was not answered")
        #expect(wire.identifying(robin).isEmpty, "\(unpicked) was sent \(wire.identifying(robin))")
        try robin.tearDown()
        try sam.tearDown()
    }

    /// **Nobody's payload is delivered as somebody else's.** The device behind the connection shows an
    /// introduction Sam signed in the clear, then signs a share with a key of its own.
    @Test func aPayloadFromAnotherSignerThanTheIntroducedOneIsNotDelivered() async throws {
        let robin = try Phone("Robin Featherstone"), sam = try Phone("Samantha Delacroix")
        let (wire, channel) = try robin.admit(record(sid: "stranger"))
        try await until { !wire.envelopes.isEmpty }
        channel.receive(try JSONEncoder().encode(try OldPhone.introduction(of: sam.identity)), at: Date())
        try await until { robin.session.nearbyPeers.contains { $0.fingerprint == sam.identity.localFingerprint } }
        let other = OldPhone(wire: wire, channel: channel)
        try other.identity.ensureProvisioned()
        try other.send(Data("not Sam's".utf8), to: try #require(wire.envelopes.first))
        try await until { !robin.inbox.payloads.isEmpty || robin.session.connectionCountForTesting == 0 }
        #expect(robin.inbox.payloads.isEmpty, "a payload was delivered as \(robin.inbox.senders), who did not sign it")
        #expect(robin.session.connectionCountForTesting == 0, "the pairing outlived a frame from another signer")
        try robin.tearDown()
        try sam.tearDown()
    }

    // MARK: - Friends

    /// **Two friends trade a share and the wire shows no envelope**, in an app with a mesh and in one without.
    @Test(arguments: [true, false])
    func twoFriendsTradeAShareWithEveryFrameSealed(_ hasMesh: Bool) async throws {
        let namespace = hasMesh ? ProximityNamespace.packageTest : .packageTestWithoutMesh
        let robin = try Phone("Robin Featherstone", in: namespace), sam = try Phone("Samantha Delacroix", in: namespace)
        robin.keeps(sam, tag: "pair-tag-01=")
        sam.keeps(robin, tag: "pair-tag-01=")
        let samRow = try robin.browse(sam.record), robinRow = try sam.browse(robin.record)
        robin.session.send(Phone.note("pie"), to: try #require(robin.session.nearbyPeers.first))
        let (toSam, robinChannel) = robin.open(samRow, dialed: true, notify: false)
        let (toRobin, samChannel) = sam.open(robinRow, notify: false)
        toSam.far = samChannel
        toRobin.far = robinChannel
        robin.radio.onPeerChannelReady?(robinChannel)
        sam.radio.onPeerChannelReady?(samChannel)
        try await until { sam.inbox.payloads.count == 1 }

        #expect(sam.inbox.payloads == [Data("pie".utf8)], "the share did not arrive")
        #expect(sam.inbox.senders == [robin.identity.localFingerprint], "the friend is not who was verified")
        #expect(robin.session.nearbyPeers.first?.fingerprint == sam.identity.localFingerprint)
        #expect(toSam.frames.count >= 4 && toSam.envelopes.isEmpty && toRobin.envelopes.isEmpty,
                "a frame between friends went out readable")
        #expect((toSam.identifying(robin) + toRobin.identifying(sam)).isEmpty)
        try robin.tearDown()
        try sam.tearDown()
    }

    /// The ways a device that is not Sam can act after copying Sam's whole record off the air.
    enum Impostor: CaseIterable {
        /// Answers with an introduction of its own in the clear.
        case plain
        /// Seals an introduction claiming Sam's key-agreement key, both public keys known from an earlier leak.
        case claimsTheKeyAgreementKey
        /// Passes on an introduction Sam really signed for Robin, then goes on in the clear.
        case replaysThenSpeaksPlainly
        /// Passes it on, then a frame in the clear that Sam did sign.
        case replaysThenRepeatsSamInTheClear
    }

    /// **A copied record opens nothing.** Robin picks the row named Sam; the device behind it reads no key and
    /// no name, and is never sent the share.
    @Test(arguments: Impostor.allCases)
    func aDeviceBehindACopiedRecordIsSentNothingItCanRead(_ impostor: Impostor) async throws {
        let robin = try Phone("Robin Featherstone"), sam = try Phone("Samantha Delacroix")
        robin.keeps(sam, tag: "pair-tag-01=")
        sam.keeps(robin, tag: "pair-tag-01=")
        let row = try robin.browse(sam.record)
        robin.session.send(Phone.note("pie"), to: try #require(robin.session.nearbyPeers.first))
        let (wire, channel) = robin.open(row, dialed: true)
        try await until { !wire.frames.isEmpty }
        let other = OldPhone(wire: wire, channel: channel)
        let robinKey = robin.identity.localKeyAgreementPublicKey
        switch impostor {
        case .plain:
            try await other.introduce()
        case .claimsTheKeyAgreementKey:
            let forged = try other.introduction(claiming: sam.identity.localKeyAgreementPublicKey)
            channel.receive(try sam.sealed(forged, to: robinKey), at: Date())
        case .replaysThenSpeaksPlainly, .replaysThenRepeatsSamInTheClear:
            channel.receive(try sam.sealed(try OldPhone.introduction(of: sam.identity), to: robinKey), at: Date())
            try await until { wire.frames.count >= 4 }
            try other.identity.ensureProvisioned()
            if impostor == .replaysThenSpeaksPlainly {
                try other.send(Data("not Sam's".utf8), to: try OldPhone.introduction(of: robin.identity))
            } else {
                channel.receive(try JSONEncoder().encode(try OldPhone.heartbeat(of: sam.identity)), at: Date())
            }
            try await until { !robin.inbox.payloads.isEmpty || robin.session.connectionCountForTesting == 0 }
            #expect(robin.session.connectionCountForTesting == 0, "a sealed pairing outlived a frame in the clear")
        }
        try await until { robin.session.lastSendOutcome != nil || wire.frames.count >= 4 }
        #expect(wire.envelopes.isEmpty, "\(impostor) was sent a readable envelope")
        #expect(wire.identifying(robin).isEmpty, "\(impostor) read \(wire.identifying(robin))")
        #expect(other.notes.isEmpty, "\(impostor) opened the share")
        #expect(robin.inbox.payloads.isEmpty, "\(impostor) delivered a payload as Sam")
        if impostor == .plain || impostor == .claimsTheKeyAgreementKey {
            #expect(robin.session.lastSendOutcome.map { $0.result != .sent } == true, "\(impostor) was taken for Sam")
        }
        try robin.tearDown()
        try sam.tearDown()
    }

    // MARK: - The record and the throwaway

    /// **The record claims the flag only when the host can recognize a friend**, and the flag is believed
    /// only on an advertisement of this session's mode.
    @Test func theRecordSaysItReadsSealedIntroductionsOnlyWithAResolver() throws {
        let robin = try Phone("Robin Featherstone")
        #expect(ProximityPairAdvertisement.readsSealedIntroductions(robin.record, mode: "pair"))
        #expect(!ProximityPairAdvertisement.readsSealedIntroductions(robin.record, mode: "tap"))
        robin.session.resolveFriend = nil
        robin.session.setNameDisclosure(toEveryone: false, friendTags: ["other-tag-1="])
        #expect(!ProximityPairAdvertisement.readsSealedIntroductions(robin.record, mode: "pair"))
        try robin.tearDown()
    }

    /// **A throwaway identity keeps nothing.** It is ready without a keychain row, its wipe sweeps no row of
    /// the device's, and once wiped it never mints again.
    @Test func aThrowawayIdentityTouchesNoKeychainRow() throws {
        let host = PackageTestHost()
        let own = host.makeProximityIdentity()
        try own.ensureProvisioned()
        let first = try IdentityService.throwaway(under: host.proximityNamespace)
        let second = try IdentityService.throwaway(under: host.proximityNamespace)
        try first.ensureProvisioned()
        #expect(first.keychainService.isEmpty && first.provisioningParticipant == nil && first.isThrowaway)
        #expect(Set([own, first, second].map(\.localSigningPublicKey)).count == 3)
        #expect(Set([own, first, second].map(\.localKeyAgreementPublicKey)).count == 3)
        try first.wipe()
        #expect(first.localSigningPublicKey.isEmpty)
        #expect(throws: IdentityError.self) { try first.ensureProvisioned() }
        let again = host.makeProximityIdentity()
        try again.ensureProvisioned()
        #expect(again.localSigningPublicKey == own.localSigningPublicKey, "the wipe took the device's own rows")
        try host.tearDown()
    }

    // MARK: - Helpers

    /// The record a device with no friend tags and no flag publishes: a stranger's, or an older release's.
    private func record(sid: String) -> [String: String] {
        ProximityPairAdvertisement.publishedFields(
            from: ProximityPairAdvertisement.ownerFields(mode: "pair", name: "", friendTags: []), sessionID: sid)
    }

    /// Waits for `done`, three seconds at the most; the cell's own expectation then says what is missing.
    private func until(_ done: () -> Bool) async throws {
        // R2: bounded by 300 polls.
        for _ in 0..<300 where !done() { try await Task.sleep(for: .milliseconds(10)) }
    }

    // MARK: - Support

    /// One device of this release: a host, its pair session over a suppressed radio, and what it received.
    @MainActor
    private final class Phone {

        static var noteToken: String { "pktest.note.v1" }
        static var heartbeat: String { "pktest.session.beat.v1" }

        let host: PackageTestHost
        let radio: NetworkPairSession
        let session: ProximityPairSession
        /// The device's own identity, read from the rows its session reads.
        let identity: IdentityService
        let inbox = Inbox()
        private var friends: [String: ProximityPairFriend] = [:]
        private var links: [UUID: MeshLinkKey] = [:]

        /// `name` is long on purpose: ``Wire/identifying(_:besidesName:)`` searches sealed bytes for it, and a short one
        /// turns up in ciphertext by chance ("Sam" did).
        init(_ name: String, in namespace: ProximityNamespace = .packageTest) throws {
            host = PackageTestHost(namespace: namespace, displayName: name)
            let profile = ProximityPairProfile(
                auditArea: "pktest.pair", radio: host.proximityNamespace.family.radios.pair, advertisementMode: "pair", policy: .packagePair)
            radio = NetworkPairSession(namespace: host.proximityNamespace, profile: profile)
            identity = host.makeProximityIdentity()
            try identity.ensureProvisioned()
            let built = radio
            session = ProximityPairSession(host: host, profile: profile, makeRadio: { built })
            try radio.runWithoutRadiosForTesting()
            session.payloadHandler = inbox
            inbox.session = session
            session.resolveFriend = { [weak self] tags in tags.compactMap { self?.friends[$0] }.first }
            // The real start, so the session's own watch over its pairings runs: it is what commits them.
            session.start()
            session.setNameDisclosure(toEveryone: false, friendTags: ["nobody-near="])
        }

        /// What this device publishes now.
        var record: [String: String] { radio.advertisedFieldsForTesting }

        /// Keeps `friend`, sharing `tag` with them this epoch.
        func keeps(_ friend: Phone, tag: String) {
            friends[tag] = ProximityPairFriend(signingPublicKey: friend.identity.localSigningPublicKey,
                                               keyAgreementPublicKey: friend.identity.localKeyAgreementPublicKey)
            session.setNameDisclosure(toEveryone: false, friendTags: [tag])
        }

        /// Browses a device publishing `record`, and answers its handle.
        func browse(_ record: [String: String]) throws -> PeerHandle {
            let sid = try #require(record[ProximityPairAdvertisement.sessionIDKey])
            let instance = host.proximityNamespace.family.radios.meshInstanceNamePrefix
                + String(IdentityService.fingerprint(of: Data(sid.utf8)).prefix(12))
            let link = MeshLinkKey("\(instance).\(radio.serviceType).local.")
            radio.noteBrowsedForTesting(link, instanceName: instance, advertisement: record)
            let peer = radio.handleForTesting(link)
            links[peer.id] = link
            return peer
        }

        /// Opens the channel to `peer` through the session's own channel-ready door, over a tunnel this
        /// device dialed or answered.
        func open(
            _ peer: PeerHandle, dialed: Bool = false, notify: Bool = true
        ) -> (wire: Wire, channel: NetworkPeerChannel) {
            if let link = links[peer.id] { radio.bookTunnelForTesting(link, role: dialed ? .initiator : .responder) }
            let wire = Wire()
            let channel = NetworkPeerChannel(peer: peer, host: wire)
            if notify { radio.onPeerChannelReady?(channel) }
            return (wire, channel)
        }

        /// A device publishing `record` connects, with nobody here picking it.
        func admit(_ record: [String: String]) throws -> (wire: Wire, channel: NetworkPeerChannel) {
            let peer = try browse(record)
            let sid = try #require(record[ProximityPairAdvertisement.sessionIDKey])
            #expect(radio.resolveInboundForTesting(ProximityPairDialHello(sessionID: sid)) != nil, "the dialer was refused")
            return open(peer)
        }

        /// `envelope` in a sealed introduction's wrapper. The transport seal authenticates the sender's public
        /// key alone, so this stands for anybody who knows both public keys.
        func sealed(_ envelope: ProximityIdentityEnvelope, to key: Data) throws -> Data {
            try JSONEncoder().encode(SealedIntroductionEnvelope(
                sealedIntroduction: identity.seal(try JSONEncoder().encode(envelope), to: key)))
        }

        static func note(_ text: String) -> ProximityPairSession.Outgoing {
            ProximityPairSession.Outgoing(
                payloadTypeToken: noteToken, summary: PayloadSummary(title: "Note"), subject: text,
                encode: { Data(text.utf8) })
        }

        func tearDown() throws {
            session.stop()
            try host.tearDown()
        }
    }

    /// What a device's session delivered.
    @MainActor
    private final class Inbox: ProximityPayloadHandling {
        private(set) var payloads: [Data] = []
        private(set) var senders: [String] = []
        /// What the session said of each sender's key, asked as the payload arrived.
        private(set) var temporaryKeys: [Bool] = []
        weak var session: ProximityPairSession?

        func proximityCoordinator(
            _ coordinator: ProximityCoordinator, didReceive envelope: ProximityIdentityEnvelope, plaintext: Data,
            from peer: ProximityCoordinator.PeerIdentity?
        ) {
            payloads.append(plaintext)
            senders.append(peer?.fingerprint ?? "")
            if let session { temporaryKeys.append(session.peerKeyMayBeTemporary(on: coordinator)) }
        }
    }

    /// One direction of a tunnel: keeps every frame, and hands it to the far channel when there is one.
    @MainActor
    private final class Wire: NetworkChannelHost {
        private(set) var frames: [Data] = []
        weak var far: NetworkPeerChannel?

        /// The frames anybody holding this end reads as an envelope.
        var envelopes: [ProximityIdentityEnvelope] {
            frames.compactMap { try? JSONDecoder().decode(ProximityIdentityEnvelope.self, from: $0) }
        }

        /// What in the readable frames identifies `phone`: a lasting key, its fingerprint, or its name.
        func identifying(_ phone: Phone, besidesName: Bool = false) -> [String] {
            let keys = [("signing key", phone.identity.localSigningPublicKey),
                        ("key-agreement key", phone.identity.localKeyAgreementPublicKey)]
            var found: [String] = []
            // R2: bounded by the frames of one short session.
            for frame in frames {
                let text = String(decoding: frame, as: UTF8.self).replacingOccurrences(of: "\\/", with: "/")
                found += keys.filter { text.contains($0.1.base64EncodedString()) }.map(\.0)
                if text.contains(phone.identity.localFingerprint) { found.append("fingerprint") }
                if !besidesName, text.contains(phone.host.proximityDisplayName) { found.append("name") }
            }
            return found
        }

        func send(_ data: Data, to peer: PeerHandle, mode: PeerDeliveryMode) async throws {
            frames.append(data)
            let at = Date()
            Task { [weak far] in far?.receive(data, at: at) }
        }

        func openTransferCount(for peer: PeerHandle) -> Int { 0 }
    }

    /// The far end of a wire as a release before 0.3.0 plays it: everything in the clear, under keys of its own.
    @MainActor
    private final class OldPhone {
        let wire: Wire
        let channel: NetworkPeerChannel
        let identity: IdentityService

        init(wire: Wire, channel: NetworkPeerChannel) {
            self.wire = wire
            self.channel = channel
            identity = PackageTestHost().makeProximityIdentity()
        }

        /// The notes it was sent and could open.
        var notes: [Data] {
            wire.envelopes.filter { $0.payloadTypeToken == Phone.noteToken }
                .compactMap { try? $0.verify(identityService: identity, replayCache: nil) }
        }

        /// An introduction signed by `identity`.
        static func introduction(of identity: IdentityService) throws -> ProximityIdentityEnvelope {
            let words = identity.namespace.family.vocabulary.session.identityIntroduction
            return try ProximityIdentityEnvelope.signed(
                identityService: identity, senderDisplayName: "", payloadTypeToken: words.payloadType,
                payloadSummary: PayloadSummary(title: words.summaryTitle), payload: Data(#"{"rangingMode":"rssi"}"#.utf8),
                expiresAt: Date().addingTimeInterval(300))
        }

        /// A heartbeat signed by `identity`.
        static func heartbeat(of identity: IdentityService) throws -> ProximityIdentityEnvelope {
            let words = identity.namespace.family.vocabulary.session.heartbeat
            return try ProximityIdentityEnvelope.signed(
                identityService: identity, senderDisplayName: "", payloadTypeToken: words.payloadType,
                payloadSummary: PayloadSummary(title: words.pingTitle), payload: Data("{}".utf8),
                expiresAt: Date().addingTimeInterval(60))
        }

        func introduce() async throws {
            try identity.ensureProvisioned()
            channel.receive(try JSONEncoder().encode(try Self.introduction(of: identity)), at: Date())
            await Task.yield()
        }

        /// Its own introduction, naming somebody else's key-agreement key in place of its own.
        func introduction(claiming key: Data) throws -> ProximityIdentityEnvelope {
            try identity.ensureProvisioned()
            let own = try Self.introduction(of: identity)
            var forged = ProximityIdentityEnvelope(
                schemaVersion: own.schemaVersion, envelopeID: own.envelopeID,
                senderSigningPublicKey: own.senderSigningPublicKey, senderKeyAgreementPublicKey: key,
                senderDisplayName: "", recipientFingerprint: nil, payloadTypeToken: own.payloadTypeToken,
                payloadEncryption: .none, payloadSummary: own.payloadSummary, payload: own.payload,
                createdAt: own.createdAt, expiresAt: own.expiresAt, signature: Data())
            forged.signature = try identity.sign(
                canonicalBytes(for: forged, in: identity.purposes), purpose: identity.purposes.signature.identityEnvelopeV2)
            return forged
        }

        /// Sends a note sealed to the keys `shown` introduced.
        func send(_ payload: Data, to shown: ProximityIdentityEnvelope) throws {
            let key = shown.senderKeyAgreementPublicKey
            channel.receive(try JSONEncoder().encode(ProximityIdentityEnvelope.signed(
                identityService: identity, senderDisplayName: "Old", payloadTypeToken: Phone.noteToken,
                payloadEncryption: .sealedTo(recipientKeyAgreementPublicKey: key),
                payloadSummary: PayloadSummary(title: "Note"), payload: try identity.seal(payload, to: key),
                expiresAt: Date().addingTimeInterval(300))), at: Date())
        }
    }
}
