// PingNamespace.swift
// ProximityPing
//
// The example's protocol namespace: every label, radio value, token, keychain row and file name
// ProximityKit reads, spelled for this app and for no other. Labels begin `proximityping.`, the
// radios are `_proxping-*._udp`, and the keychain rows sit under `org.example.proximityping`, so
// nothing here can validate as another app's bytes, share its keychain rows, or browse its radios.
//
// ProximityKit offers no default namespace and no builder: a label is a source literal
// (`StaticString`), so a host spells each one. The example runs only a pair session, so its family states
// no mesh: no mesh radio, label or message.

import Foundation
import ProximityKit

extension ProximityNamespace {

    /// The example's namespace: its own family (labels, radios, QR scheme, vocabulary) and its own
    /// installation (keychain rows, storage names, log subsystem, peer-name policy).
    nonisolated static let proximityPing = ProximityNamespace(
        family: ProximityNamespace.Family(
            purposes: ProximityPingLiterals.purposes,
            radios: ProximityPingLiterals.radios,
            verifyQR: ProximityNamespace.VerifyQR(urlScheme: "proxping"),
            vocabulary: ProximityPingLiterals.vocabulary
        ),
        installation: ProximityPingLiterals.installation
    )
}

extension ProximityPairProfile {

    /// The one kind of connection the example makes: a pair session on its namespace's pair radio,
    /// advertising and believing the TXT mode `ping`.
    nonisolated static let proximityPing = ProximityPairProfile(
        auditArea: "ping",
        radio: ProximityNamespace.proximityPing.family.radios.pair,
        advertisementMode: "ping",
        // The person picks the other device from the list, so nothing more is asked of them.
        policy: ProximityConnectionPolicy(
            label: "ping", confirmation: .onceVerified, reconnects: true,
            maximumInboundBytes: ProximityConnectionPolicy.inboundCeilingBytes)
    )
}

/// The example's two payload tokens: a ping, and the pong that answers it. Both are in the
/// namespace's `payloads.known` and must arrive sealed.
nonisolated enum PingPayload {
    /// A ping's payload token.
    static let ping = "proximityping.ping.v1"
    /// A pong's payload token.
    static let pong = "proximityping.pong.v1"
}

/// The example namespace's literals, one group per property.
private nonisolated enum ProximityPingLiterals {

    /// The five labels of a family that runs no mesh and refuses legacy formats; and no feature salts.
    static let purposes = ProximityNamespace.Purposes(
        signature: ProximityNamespace.Signature(
            identityEnvelopeV2: "proximityping.canonical.identity-envelope.v2",
            proximityQRIdentityV1: "proximityping.verify.qr.v1",
            proximityQRResponseV1: "proximityping.verify.response.v1",
            legacyV1: .refused
        ),
        keyDerivation: ProximityNamespace.KeyDerivation(proximityTransportV1: "proximityping.proximity.v1"),
        aead: ProximityNamespace.AEAD(proximityTransportV2: "proximityping.proximity.transport.aead.v2")
    )

    /// The two radios of a family that runs no mesh (only the pair radio runs here), the instance-name
    /// prefixes and the certificates' common name. The service types are the ones Info.plist lists
    /// under `NSBonjourServices`.
    static let radios = ProximityNamespace.Radios(
        presence: ProximityNamespace.Radio(serviceType: "_proxping-near._udp", alpn: "proxping-near-v1"),
        pair: ProximityNamespace.Radio(serviceType: "_proxping-pair._udp", alpn: "proxping-pair-v1"),
        pairInstanceNamePrefix: "proxping-",
        presenceInstanceNamePrefix: "pp-",
        tlsCommonName: "proxping"
    )

    /// The session's own three messages, and the ping and the pong, which must arrive sealed.
    static let vocabulary = ProximityNamespace.Vocabulary(
        session: ProximityNamespace.SessionMessages(
            identityIntroduction: ProximityNamespace.SessionMessage(
                payloadType: "proximityping.session.hello.v1", summaryTitle: "Ping hello"),
            identityAcknowledge: ProximityNamespace.SessionMessage(
                payloadType: "proximityping.session.welcome.v1", summaryTitle: "Ping welcome"),
            heartbeat: ProximityNamespace.Heartbeat(
                payloadType: "proximityping.session.beat.v1", pingTitle: "Ping beat", replyTitle: "Ping beat back")),
        payloads: ProximityNamespace.PayloadRules(
            known: ["proximityping.session.hello.v1", "proximityping.session.welcome.v1",
                    "proximityping.session.beat.v1", PingPayload.ping, PingPayload.pong],
            sealingRequired: [PingPayload.ping, PingPayload.pong]),
        capabilities: ProximityNamespace.Capabilities(
            known: ["proximityping-framing"], wire2: "proximityping-framing", assumedForLegacyPeers: [])
    )

    /// The keychain rows, storage names, log subsystem and peer-name policy of this app alone.
    static let installation = ProximityNamespace.Installation(
        keychain: ProximityNamespace.Keychain(
            identity: ProximityNamespace.Keychain.IdentityRows(
                service: "org.example.proximityping.identity", signingPrivateKey: "signing.private",
                keyAgreementPrivateKey: "agreement.private", signingPublicKeyCache: "signing.public",
                keyAgreementPublicKeyCache: "agreement.public"),
            meshSessionSealKey: ProximityNamespace.Keychain.Row(
                service: "org.example.proximityping.mesh-session", account: "session.seal"),
            meshRoutedSealKey: ProximityNamespace.Keychain.Row(
                service: "org.example.proximityping.mesh-routed", account: "routed.seal")),
        storage: ProximityNamespace.Storage(
            directoryName: "ProximityPing", meshSessionContextFileName: "Session.sealed",
            meshRoutedIndexFileName: "Routed.sealed", meshRoutedChunkDirectoryName: "RoutedChunks"),
        logSubsystem: "org.example.proximityping",
        peerNames: ProximityNamespace.PeerNames(maxLength: 24, floor: "A nearby device")
    )
}
