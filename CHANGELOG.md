# Changelog

ProximityKit's releases, newest first. The version rule is the README's "Versioning" section: while
the version is 0.y, y moves for a break (of the public API, a wire format, an on-disk format or a
frozen token) and z for additions and fixes; from 1.0 those become the major and the minor version. A
consumer pins `exact:`. Every tag that writes a format, or a version of one, that no earlier folder
holds adds `Tests/ProximityKitTests/Fixtures/<tag>/` with those bytes, generated once from its code by
a generator committed beside the others in `Scripts/cross-version-fixtures/` (0.1.0's is
`generate-0.1.0.swift.txt`, which no target compiles), and `CrossVersionFixtureTests` decodes every
folder with today's code, so a break in what a tag wrote is a test failure in this repository before it
is a release. The cells hold the read direction, today's decoders on a tag's bytes, and the write
direction where an encoding is deterministic (re-encoded byte for byte) and for the verification
ceremony, through today's QR writer and ceremony on both sides (each JSON payload holding every key and
value the tag wrote, a fresh nonce or signature aside); a format a tag's table marks "no fixture" is
not held.

## 0.5.0 — unreleased

ProximityKit's own choices about what an app's connections do become the app's, so y moves. **No wire or on-disk
change to anything 0.4.x has; 0.4.x and 0.5.0 phones meet on every radio.** The hosted session is a new radio of its
own, off unless a family states it, and writes nothing to disk but the files an app accepts. No new on-disk format, so
no fixture folder.

### Changed

- **A connection has no kinds, only a policy its app hands it.** `ProximityConnectionPolicy` replaces
  `ProximitySessionMode` and the coordinator's `Mode`: a `label` (the app's own word, written where the mode's name
  was), a `confirmation` (`whenClose(_:)`, `byPerson(rememberedPeersSkip:)` or `onceVerified`), `reconnects`, and
  `maximumInboundBytes`, at most 16 MiB. No field has a default.
  - `ProximityCoordinator.begin(role:policy:)` replaces `begin(role:mode:)`, `beginJoin(policy:)` replaces
    `beginFriendJoin()`, and an inspector's `beginSession` is handed the policy.
  - `ProximityHost` gains `proximityMesh`, a `ProximityMeshSettings` with the policy, with no default. `ProximityPairProfile` gains `policy`, with none.
  - To stay as 0.4.x was: friend mode is `whenClose` 0.25 m for 1 s, reconnecting, at `inboundCeilingBytes`; the pair
    session is the same with `onceVerified`; trainer mode is `byPerson(rememberedPeersSkip: true)`, not
    reconnecting, at 4 MiB.
- **ProximityKit bounds what it is told about closeness, because it stands for consent** (`ProximityTapHold`). A
  distance over 1 m is cut to 1 m. A value that is not finite or not above zero, or a hold over 2 seconds, is refused:
  closeness then never connects anyone, and `proximity.tapHold.refused` is logged. The three seconds within which
  this phone must itself have read the peer close, before a peer's message may complete a connection, stay
  ProximityKit's own and do not follow the hold.
- **Two phones whose holds differ each measure by their own.** In the mesh each phone needs a reading inside its own
  distance, no more than three seconds old, but only the first phone's hold time counts: when its hold completes, the
  other phone connects too, however long its own app asked for. In the tap rendezvous both whole holds are needed, each
  phone's distance and time.
- A tap rendezvous taps on the hold of its pair profile's policy, and one without a hold never starts
  (`<auditArea>.profile.hasNoHold`).
- **How long a mesh waits is the app's, within limits.** `ProximityMeshSettings.searchGiveUpSeconds` and
  `.joinRequestSeconds`, each kept between half a minute and an hour, replace
  `MeshNetworkManager.discoveryGiveUpInterval` and `.admissionRequestLifetime` (five minutes each). A manager reads them
  once, when it is built, and shows them as `settings`.
- **A mesh nobody named is called what the app says** (`ProximityMeshSettings.newMeshName`), kept to 40 characters on one
  line. ProximityKit's own list of word pairs is gone.
- **How long a tap's question waits and how near shows are the app's, within limits**: `ProximityTapRendezvousProfile`
  gains `questionSeconds` (15 to 300; it was 120) and `closeDistanceMeters` (1 to 10; it was 3).
- **`CoachVerificationCeremony` is `ProximityPeerVerificationCeremony`**, the QR ceremony of any session with one peer,
  every rule and audit event as it was. The pair radio's error and log sentences say "pair", not "recipe".
- **Heart words leave the API**: `MeshRoutedReentryReport.heartsPending` is `smallItemsPending`, and
  `MeshNetworkManager.heartDropBundleProvider` is `prekeyBundleProvider`. The introduction's JSON key
  `heartDropPrekeyBundle` and every audit event and key stay as they were.
- **The routed types are the app's own list.** `ProximityNamespace.RoutedTypes(tokens:reserved:)` replaces the four
  fields `photo`, `tempMessage`, `heart` and `control`. The list may be empty; every token on it is held to the same
  rules, and a violation names it by place (`family.vocabulary.routedTypes.tokens[0]`). A row under a reserved token is
  now refused by the mesh, not only by custom. An app that keeps its spellings keeps its bytes.
- **What a host says to a person who joins is the host's message.** `MeshNetworkManager.registerJoinMessage(forToken:content:handler:)`
  replaces `vouchListExchange` and the `MeshVouchListExchange` protocol, `MeshFriendVouchListPayload` and the mesh
  message `friendVouchList`. ProximityKit still says when it goes out (after each verified commit, and to everyone when a
  mesh is founded), signs it, and reads one from committed members only, under the audit line it had
  (`mesh.vouchList.droppedUncommittedSlot`). An app that registers the same token over the same fields sends the same bytes.
- `ProximityCommitDetector`'s initializer is `init(hold:)`.
- **What goes wrong inside a mesh is a reason, not an English sentence.** `MeshNetworkManager.meshProblem`, a
  `MeshSessionProblem`, replaces `meshError`; `clearMeshProblem()` dismisses it. An app that wrote its own sentences into
  `meshError` publishes them itself.

### Added

- **The hosted session.** One device lists a name and a number, one other finds it and joins:
  `ProximityHostedSession` and `ProximityGuestSession`, and the `ProximityHostedPair` both hold. There are no
  identities and nothing to set up. The join commits to a throwaway key before either side shows its own, and
  gives both people the same six digits to compare and both apps the same binding value to sign in a later
  pairing step; everything after it is sealed. The listing is withdrawn once someone is in. After a drop only
  the same guest gets back in, by a secret that lives in memory. A dial follows a listing that is replaced
  under it, and a listener that dies while the app is away is back when the app says it is active again.
  The app says in `ProximityGuestPatience` how long a dial and a return may take, how long to wait for the
  host's `answer` on one connection, and how many `extraDials` to make when a connection carries nothing (0 for
  none). ProximityKit keeps `answer` at two seconds or more and `extraDials` at three or fewer, and never dials again
  once the host has answered.
  A host answers at most ten joins that are then broken off, and a guest gives up after ten such dials
  (`ProximityHostedError.tooManyUnfinishedJoins`), so nobody can try numbers until two match.
- **Large files over a hosted session,** disk to disk in 1 MiB pieces: the receiving app is asked first, a drop
  carries on from the last whole piece, and a file whose SHA-256 is wrong is deleted. A device that locks a
  protected file in the middle only holds the transfer, on both sides.
  `waitingFor` says which device it waits for. A file the device refuses though it is not locked ends as `notPermitted`, and `ProximityFileDestination.isPartialFile(_:)`
  tells an app which unfinished files to delete when it starts.
- **`ProximityNamespace.Family.hostedSession`,** an optional group, nil by default: a radio and four labels,
  judged for soundness and collisions with all the others. An app that uses it also lists the group's service
  type under `NSBonjourServices`.
- **A mesh is optional.** An app that runs none states none of it: `ProximityNamespace`'s `Signature`, `KeyDerivation`,
  `AEAD`, `Purposes`, `Radios` and `Vocabulary` each gain an initializer without the mesh's part. `Family.hasMesh` says
  which kind it is, and `Radios.mesh`, `Radios.meshHeartbeat` and the vocabulary's `mesh`, `routedTypes` and
  `membershipRecordKinds` are optional. A mesh is stated whole or not at all (`Violation.incompleteMesh(field:)`). A
  `MeshNetworkManager` on a namespace without one starts nothing: `meshProblem` is `namespaceHasNoMesh`, and
  `mesh.namespace.hasNoMesh` is logged. A pair session, a tap rendezvous and presence work as before. The example app's
  namespace now states five labels where it stated thirty-seven. Nor does such an app name the two mesh keychain rows or
  the three mesh file names: `Keychain(identity:)` and `Storage(directoryName:)`, which a family with a mesh is refused with.
- **Small items are any app's**, a short message or a snippet such as JSON, sent to a mesh and delivered only when the
  app's `MeshRoutedLedgerJudge` accepts it. Its row says how large one may be, at most
  `MeshRoutedTypeEntry.smallItemCeilingBytes` (64 KiB); a larger row is cut to it. `MeshRoutedOpaqueBody` is a ready body
  of plain bytes. ProximityKit never reads or runs one, and a snippet is data an app must never execute.
- `ProximityPairSession.answerPairing(_:to:)`, for a pair profile whose policy waits for closeness or a person. The
  answer names the connection it is for, the `id` of the `ProximityPairCandidate` that `Event.confirming(_:)` now carries
  with the peer's verified fingerprint and its row's name; any other answer does nothing. The person has five minutes
  from the moment the peer is verified, and a peer that never says who it is keeps the 25 seconds it had. A profile
  that measures closeness ranges with the host's provider.
- **A pair session hands the app nothing from a peer that was not let in.** What such a peer sends while it waits is kept,
  at most eight payloads and a mebibyte of them past the first, delivered in order on a yes and thrown away on a no, a
  timeout, a lost link or a stop, with one `proximity.heldPayloads` line. A sender's `sent` still means only that it was
  handed to the transport. Under `onceVerified` a verified peer is in, so a share arrives as it did.
- `MeshNetworkManager.pendingManualCommits` and `commitManualProximity(slotID:)` also serve a policy that asks a person.

### Removed

- **The foreground anchor**: `ProximityForegroundAnchoring` and `ProximityCoordinator`'s `foregroundAnchor:` parameter. It
  did nothing in any build.
- **What only one app used**: `ProtectedSidecar` with `SidecarSeal`, `ProximityTrustStore` and `FriendsDiscoveryEntry`
  are that app's files now. ProximityKit asked none of them anything. The 0.1.0 fixture of a sidecar stays in the folder.
- `ProximityCommitDetector.commitDistanceMeters` and `.commitDwellSeconds`. An app that draws "close enough" asks its
  own hold: `hold.contains(meters)`.
- `ProximityCoordinator.maxTrainerModeInboundBytes`: the size is the policy's.
- Trainer mode's second, 5 cm gate. It never fired: distance is measured only after the introduction it stood before.

## 0.4.1 — proposed 2026-12-19 (not tagged)

Additions and fixes, so z moves. **No wire or on-disk change; 0.4.0 and 0.4.1 phones meet on every radio.**
It writes no new format, so it adds no fixture folder. The one public signature that grows,
`ProximityIdentityEnvelope.verify`, takes its new parameter with a default, so a host's calls compile and
behave as before.

### Fixed

- **Two phones whose clocks differed by more than about 30 seconds lost their connection just after they
  verified each other.** A heartbeat lapsed 60 seconds after its sender's clock and its answer 30 seconds
  after, the receiver judged that by its own clock, and any envelope past its expiry ended the connection.
  Heartbeats and their answers are now signed for five minutes, as the introduction and every payload are,
  so clocks may differ by up to five minutes. A heartbeat that is past its expiry all the same, as one from
  a phone on 0.4.0 or older can be, is dropped: it is not answered and is no sign of life, so against such
  a phone a connection can still end after 90 seconds. Any other envelope past its expiry still ends the
  connection.

### Added

- `ProximityIdentityEnvelope.verify` takes the instant to judge the expiry at (`now:`, this device's clock by
  default), and a `ProximityCoordinator` passes its own clock.
- For tests: the mesh manager's internal initializer takes the clock its envelopes are signed and judged by
  (`envelopeClock:`), so a test on a slow machine can hold it still.
- **`ProximityPairSession.rotatePosture()`** gives a listening pair radio a fresh instance name, certificate and
  `sid` with its record unchanged. A changed record already did that; a host with no friend tags to rotate
  hands in the same record every time, and calls this instead. It answers `false`, and changes nothing, while a
  connection attempt is under way. No wire change.
- **`ProximityPairSession.peerKeyMayBeTemporary(on:)`** says whether the key a peer showed on a connection may be
  one made for that connection alone, so a host does not file anything lasting under it. No wire change.

## 0.4.0 — 2026-12-18

A documented behavior changes, so y moves (the README's rule). **No wire or on-disk change; 0.3.x and 0.4.0
phones meet on every radio.** It writes no new format, so it adds no fixture folder. `RangingProvider`
gains `peerRemovals` and `retryAfterTimeouts()`, both with a default, so a host's own provider compiles and
behaves as before.

### Changed

- **Two phones connect at 25 cm, held for 1 second** (15 cm for 0.8 s before), for the tap rendezvous and for
  the friend mesh's commit alike. At 15 cm a reading off by some 10 cm restarted the hold for phones held side
  by side, and bringing them closer, top to top, opens iOS's own contact sharing instead. Each phone measures for itself,
  so against a 0.3.x phone the pair still needs that phone's 15 cm. The trainer mode's 5 cm gate is unchanged.

### Fixed

- **A tap rendezvous link that stopped measuring waited out 30 seconds.** A link had one try at measuring: when
  the peer timed out (phones still apart, or a suspension on one of them) nothing measured again on it, and the
  closeness stayed up with nothing behind it. The peer is now measured again after each timeout. A link whose
  session the system ended, whose peer ended its own, or that went silent for 8 seconds with the peer within 3 m
  ends at once, before a tap only, and a fresh one is dialed after the usual 5 seconds. After three such links in
  a row without a distance the 30 seconds apply again. A suspension or 8 seconds without a distance clears the
  closeness. The mesh's ranging is unchanged.

### Added

- `ProximityCommitDetector.commitDistanceMeters` and `.commitDwellSeconds`, public, so a host that says "close
  enough" reads the figures instead of copying them. They are also the detector's defaults.
- `RangingPeerRemoval`, `RangingProvider.peerRemovals` and `RangingProvider.retryAfterTimeouts()`.
- **Why measuring stopped, in the rendezvous's audit lines.** `ranging.peerRemoved` says the provider dropped the
  other phone and why, `ranging.invalidated` carries the system's error code before its text, and `link.ended` has
  three more reasons: `measuringEnded`, `peerStoppedMeasuring` and `silent`.

## 0.3.1 — 2026-12-18

Additions and fixes, so z moves. **No wire or on-disk change; 0.3.0 and 0.3.1 phones meet on every radio.**
The public API gains `RangingProvider.pause()` and `resume()`, both with a default that does nothing, so a
host's own provider compiles and behaves as before. It writes no new format, so it adds no fixture folder.
The pair radio's record can carry one more optional TXT key, `f`, only when a host's profile lists features;
a profile that lists none writes the record 0.3.0 wrote, and 0.3.0 carries the key through and reads nothing
from it.

### Fixed

- **A mesh tunnel cancelled just before its introduction ended the app.** The channel binding read
  `NetworkConnection.securityProtocolMetadata`, which Network.framework declares non-optional and which
  traps when the connection has no QUIC metadata, as a cancelled one has not (Fernlet build 694,
  2026-12-17, iOS 27.2.1, in front). The metadata is now looked up by its definition, so such a tunnel has
  no binding and is dropped; on a live tunnel the secret is the same (checked at both ends of a loopback
  pair on macOS 26.6.2). An inbound tunnel is also checked again after the wait for its datagram flow,
  where a stop or the introduction deadline can drop it. No wire, on-disk or public API change.
- **A distance reading no longer redraws the host's app.** Every Ultra Wideband reading, several a second for
  each peer and for the whole session, wrote the observed `MeshNetworkManager.slots`, so every view reading
  anything derived from it (`hasCommittedPeer`, `sessionParticipants`) was redrawn for a value that had not
  changed. Readings now live in a box each slot holds, and a slot's `kind` is written only when it changes.
- **Ranging rests once two phones are linked.** It ran until the session ended, though after the commit a
  distance is read only to rank the active seats and to choose whom a full mesh drops. A link pauses its
  ranging once BOTH ends have committed and the mesh has at most three others, and runs it again when the mesh
  grows past that. `lastKnownDistance` is nil while it rests. A phone on 0.3.0 keeps measuring by itself and
  gets no distance back, which it has no use for either.

### Added

- **A pair profile can say what it takes besides its first payload.** `ProximityPairProfile` gains
  `advertisedFeatures` (empty by default; at most four tokens of 1 to 16 lowercase ASCII letters or digits,
  or the session refuses the profile). The record lists them sorted under the TXT key `f`, and each browsed
  row reads them back as `ProximityPairPeer.features`. A host can then send a second kind of payload over the
  one pair radio and offer it only to a device that reads it (Fernlet: recipes and workouts on one radio in
  place of two). A plain claim, as every TXT field is.
- **A browsed row carries its record's friend tags**, `ProximityPairPeer.friendTags`: the opaque values the
  host already matches for the row's name, so it can tell that a row is someone it lists another way.
  Both new fields default to empty in `ProximityPairPeer`'s initializer and stay on a row once it verifies.
- **`MeshNetworkManager.sendFeatureEnvelopeReportingResult(_:encodable:via:sealed:)`**: the feature send,
  answering whether the envelope was handed to the seat's channel, for a feature that tells a person how
  its send ended. `true` is "handed over", never "delivered".

None of the rest changes what a radio or a link does: every one is an audit line.

- **The tap rendezvous says each step between a link and a distance.** Two phones could open a link and
  never show the rings, and the only line was `<auditArea>.ranging.didNotStart`. New lines under the
  profile's audit area: `dial.started`, `dial.failed`, `dial.timedOut`, `dialer.refused` (why this phone
  would not take a dial), `link.opened`, `link.notTaken`, `ranging.tokenReady`, `ranging.tokenFailed`,
  `ranging.tokenSent`, `ranging.peerTokenReceived`, `ranging.started`, `ranging.unsupported`,
  `ranging.noDistanceYet`, `ranging.firstDistance`, `ranging.suspended`, `ranging.resumed`,
  `ranging.invalidated` and `link.ended` (why, whether anything was measured, and after how many seconds).
  The article's Tap rendezvous section lists each with its context. A ranging token that could not be
  minted was dropped without a word (`try?`); it is `ranging.tokenFailed` now.
- **The pair radio says each step of coming up**, with the radio's kind (`radio`, the profile's audit
  area): `pair.quic.listenerReady`, `.registered`, `.listenerWaiting`, `.browserStarted`, `.browserReady`,
  `.browserWaiting`, `.dialStarted`. A listener or browser in `.waiting` (Wi-Fi off) reached only the debug
  log. Presence writes the same six bring-up steps under `presence.quic.`.

### Changed

- `pair.quic.advertised`, `.resumed`, `.sighted`, `.connected`, `.helloRefused` and `.browserFailed` carry
  one more context key, `radio`. No event name changes. A host test that compares one of those contexts
  whole adds the key.
- No audit line added here carries a peer's name, key, fingerprint, session id, ranging token or Bonjour
  instance name; `TapRendezvousStepAuditTests` and `PairRadioStepAuditTests` hold that.

## 0.3.0 — 2026-12-13

Tag `0.3.0`, commit `7d40beab` (the merge of proximitykit#16). Documented behavior of the pair session
changes, so y moves (the README's rule). **The wire stays compatible: 0.2.x and 0.3.0 phones meet on every radio**, pair sessions included. It writes one
format no earlier folder holds, the pair radio's TXT record with the `si` flag, so it adds `Fixtures/0.3.0/`,
generated by `Scripts/cross-version-fixtures/generate-0.3.0.swift.txt`.

### Changed

- **A pair session introduces this device by its own identity only to a friend or to a device the person
  picked.** Through 0.2.2 any device that connected to a listening pair radio was introduced to the device's
  lasting keys, in the clear, and then to its name, since a pairing commits with no user step. Now:
  - a kept friend the host recognizes (`resolveFriend`, below), whose record carries the flag, gets this
    device's own identity with **every** frame sealed to their key-agreement key, and is heard only under
    their signing key, so a device that copied the friend's record reads nothing and is not taken for them;
  - a device the person here picked to send to, and this one dialed, gets it in the clear, as before: the
    share comes from them, and a receiver who blocked them still refuses it;
  - anyone else gets a throwaway identity minted in memory for that one connection, and no name. A share
    they send still arrives. A share sent back to them names this person and keeps the throwaway keys.
- **A pairing hears only the peer that was introduced on it.** A frame signed by another key ends it.
  Through 0.2.2 a device could show somebody else's recent introduction and then have a payload of its own
  delivered as theirs.
- **A pair session measures no distance.** It commits by itself and never read one, so it no longer asks its
  host for a ranging provider, and hands no device a ranging token.

### Added

- **`ProximityPairSession.resolveFriend`** and **`ProximityPairFriend`**: the host recognizes a kept friend
  from the friend tags a record carries and answers with the two keys it holds for them. A host that leaves
  it nil recognizes nobody, and its record does not carry the flag.
- **The pair record's `si` key**: this build reads a sealed introduction. Earlier releases ignore it.

### Known limits

- A 0.2.x phone still introduces itself in the clear to whoever connects, until it is updated. Update both.
- A record whose tags name a friend but which lacks the flag may be an earlier release's or a copy with the
  flag dropped. A person who picks that row sends to whoever answers, as through 0.2.2.
- An inbound connection is the device it says it is only by a public session id. One that claims the
  picked device's gets no lasting key, and can still be handed the share.
- Throwaway keys cannot be matched to a blocked one. A person who picks a row nobody recognizes may be
  sending to somebody they blocked, and that person can send back on the same connection. A share from a
  device that connected to send it is checked against its own key, as before.
- The record's name, session id and certificate change with the friend tags. A device whose host hands it
  no tags keeps them until its radio restarts or a pairing ends, as through 0.2.2.

## 0.2.2 — 2026-12-12

Tag `0.2.2`, commit `c960648c` (the merge of proximitykit#14). Fixes only, so z moves (the README's
rule). No public API, wire format, on-disk format or frozen token is added, changed or removed, so it
adds no fixture folder, and 0.2.1 and 0.2.2 phones meet.

### Fixed

- **Two phones that lost a tap-rendezvous link can meet again.** `ProximityTapRendezvous` forgot a peer
  when its tunnel went down, and the radio reports an unchanged advertisement once, so after any dropped
  link (the 30-second idle give-up, or a dial that arrived before the other phone had browsed this one)
  the pair stayed strangers until one side rotated, up to 15 minutes. A dropped peer is now kept until
  the browser loses it, and tried again after 5 seconds, behind any other phone nearby. A dial that never
  connects is given up after 10 seconds. A peer declined, matched or refused still rests for 45 seconds.
  No public API or wire change; the fix needs the phone that forgets to have it, so update both.
- **A peer the pair radio's browser loses while its tunnel is up is announced when it returns.** The radio
  kept its record for the tunnel, so the unchanged advertisement was never reported again.

## 0.2.1 — 2026-12-01

Tag `0.2.1`, commit `799e8213` (the merge of proximitykit#12). Additions only, so z moves (the README's
rule). No public API, wire format, on-disk format or frozen token is changed or removed, and nothing new
is written to the wire or to disk, so it adds no fixture folder. **0.2.0 and 0.2.1 phones meet on the
mesh**: the channel introduction stays at `protocolVersion` 2, the dial proof and every frame are
byte-for-byte 0.2.0's, and each addition below is a decision one phone makes about itself (what it
shows, when it declines, whom it refuses). The four close the package follow-ups the Fernlet
repository's friends & mesh state-map round (its PR #252) worked around in the host.

### Added

- **`MeshNetworkManager.sessionSearchGaveUp` is public** (read-only, observable). True from the moment
  door 3 ends a search (the host's timeout through `endSessionAfterDiscoveryTimeout()`, or the
  manager's own give-up clock) until the next search starts; a stand-down or a leave does not clear it.
  A host no longer infers "the search gave up" from radios that are down.
- **`MeshNetworkManager.endedSessionState`** (observable) and **`MeshSessionEndedState`**
  (`departed`, `terminated`, `expired`): how the current session ended, or nil. It stays after
  `leaveMesh()` until the next `startJoin()`, as the machine's state does. An ended mesh is left with
  `leaveSession()`: `leaveSessionAfterNotifyingPeers()` over one transferred custody and emitted a fresh
  departure for a session the machine refused to move.
- **Join requests expire in the package.** `admissionRequestLifetime` (300 s),
  `admissionRequestQueuedAt(_:)` and `admissionRequestExpiresAt(_:)`. Every request in
  `pendingAdmissionRequests` is stamped the first time it appears there, whoever wrote the list, and the
  manager declines one nobody answered within the lifetime (audit `mesh.admissionRequest.expired`). An
  answered, declined or re-asked request starts afresh; leaving the mesh forgets every time.
- **`MeshNetworkManager.removeLocally(_:)`**, the local half of a block: cuts this device's live link to
  the person, bars their next introduction here for the rest of the session, leaves them out of the
  participants, the keep-as-friend roster, the descriptor merges and this device's key wraps, drops a
  join request of theirs and asks for a rotation (audit `mesh.member.removedLocally`). It signs and sends
  nothing, so other members keep them until a removal reaches quorum. `block(_:)` is unchanged and
  does not call it: the host's block hook runs inside `block(_:)`, and a final pair's removal proposal
  ends the session with a signed termination that needs the link `removeLocally(_:)` would cut, so the
  host decides the order.
- **`MeshNetworkManager.barredSigningPublicKeys`**: long-term keys the host blocked. A roster member
  whose key is in the set is refused at the channel introduction as `barredMember`, with the join doors
  open or shut; a key nobody seated stays a stranger for the doors to judge. Read on every introduction,
  never persisted, and it does not cut a live link (that is `removeLocally(_:)`).

## 0.2.0 — 2026-11-15

Tag `0.2.0`, commit `11d4458e` (the merge of proximitykit#10). Breaks of a wire format, a namespace
initializer and frozen tokens, so y moves.

**0.1.x phones and 0.2.0 phones do not meet on the mesh.** The channel introduction's
`protocolVersion` moves from 1 to 2 and a dial proof now runs before either hello (below); a 0.1.x
hello is refused as `unsupportedProtocolVersion`. Pair-radio and presence peers still meet across the
two. The owner accepted this break on 2026-11-15.

It writes three formats, or versions of one, that `Fixtures/0.1.0/` does not hold (the channel
introduction at version 2, the dial proof's frame and accept, and the pair record with friend tags), so
it adds `Fixtures/0.2.0/`, generated by `Scripts/cross-version-fixtures/generate-0.2.0.swift.txt` over
0.1.0's cast. `CrossVersionFixtureTests` reads it, and pins that 0.1.0's version-1 hello is now refused.

### Changed (breaking)

- **The mesh dialer no longer shows its long-term key to whatever it dials.** Before either side sends
  `MeshChannelHello` (the frame that carries its long-term signing key), the dialer sends a
  `MeshDialProof` frame: exactly 24 truncated tags,
  `HMAC-SHA256(k, 0x01 ‖ exporterBinding)[0..<12]`, one per peer it would accept, padded with random tags
  and shuffled, where `k` is `IdentityService.meshDialProofKey(with:)` (static-static X25519, HKDF under
  the new namespace label `keyDerivation.meshDialProofV1`). The responder answers
  `HMAC(k, 0x02 ‖ binding)[0..<16]` only when one tag is one of its own candidates', and otherwise
  closes the tunnel having sent nothing; the dialer sends its hello only after checking the accept.
  The candidates are the gossiped mesh's members and the host's new
  `MeshNetworkManager.dialProofPeerKeyAgreementKeys` (its kept friends and the people a tap matched).
  A stranger outside both never completes a tunnel, so the legacy path that admitted any stranger
  while the doors were open, with `admissibleStrangerSigningKeys` nil, is gone. A refusal reports
  `noDialProof`.
- `ProximityNamespace.KeyDerivation.init` takes a seventh label, `meshDialProofV1` (an HKDF salt); every
  host declares one.
- **The mesh `sid` is part of the radio's posture, not of the launch.** `MeshNetworkManager` mints a
  new one at every radio start and every 900 s presence epoch (audit `mesh.quic.sessionIDRotated`), and
  `NetworkMeshSession` re-mints its Bonjour instance name and TLS identity with each new `sid`, so a
  scanner cannot link a phone's sightings for as long as the app runs. Live tunnels keep the `sid` their
  introduction verified.

- The pair radio's frozen diagnostic tokens move from `recipe.quic.*` to `pair.quic.*` (every one:
  `advertised`, `connected`, `dialRefused`, `helloRefused`, `pendingBooked`, `pendingEnded`, `sighted`,
  `stopped`, `paused`, `resumed`, `registrationWithdrawn`, `browserFailed`, `namespaceUnsound`,
  `redundantTunnelClosed`, `transferStream`, `transferStreamFailed`, `transferStreamRefused`), and its log category from `proximity.recipe.quic` to `proximity.pair.quic`.
  "Recipe" is one host's word for the radio; the package's is "pair". A host that filtered its log on
  the old spelling filters on the new one.
- **SEC-L29: the pair radio no longer advertises the device's display name by default.**
  `ProximityPairSession` publishes `name` only after its host calls
  `setNameDisclosure(toEveryone: true, friendTags:)`; read it back as `advertisesNameToEveryone`. The
  record carries the host's rotating friend tags instead (`t`, `t1`, chunked as the presence record's
  are, at most 24), and `resolveFriendName` lets the host name a browsed row from them, ahead of any
  advertised name. A 0.1.x reader of a 0.2.0 record finds no `name` and shows its peer-name floor,
  which is the point; a 0.2.0 reader of a 0.1.x record still reads its `name`. The record's `v` stays
  `1`: the tag keys are additive and a reader that does not know them ignores them.

### Added

- `ProximityPairSession.setNameDisclosure(toEveryone:friendTags:)`, `advertisesNameToEveryone` and
  `resolveFriendName`. A changed record re-registers a running radio under a fresh posture (instance
  name, TLS identity and `sid`), and an unchanged one does not.

### Fixed

- A pair-radio dial that fails before its channel opens re-announces the peer's browsed record at once,
  so the owner, which forgets a peer at every disconnect, lists it again. Before, only a resume paid
  that sighting, and a dial that never paired never resumes, so the row stayed gone until a refresh.
- Every mesh envelope `MeshNetworkManager.sendEnvelopeCore` signs now carries `expiresAt`, five minutes
  after it was signed (the pair coordinator's lifetime), so a captured frame cannot be replayed into a
  later tunnel once the replay cache that saw it is gone.
- CI's test-count floor literals (`MIN_TESTS`, `MIN_SUITES` in `.github/workflows/ci.yml`) move to the
  inventory 0.1.2 declares, 1015 tests in 143 suites; proximitykit#8 raised the inventory and the hygiene
  counts but not them, so its run and `main`'s failed at the Walls step. No code changes.

## 0.1.2 — 2026-10-31

Tag `0.1.2`, commit `c0a3ffab` (the merge of proximitykit#8). Additions and a privacy fix, so z moves. No
public API, wire format, on-disk format or frozen token is changed or removed; the new wire format below is
new, so it writes no format a fixture folder holds, and it adds no fixture folder.

### Added

- `ProximityTapRendezvous`, meeting someone new by tapping phones with nothing that identifies either
  person sent before both say yes. It runs on the pair radio's row under the host's own TXT mode,
  advertising only `v`, `mode` and the radio's per-posture `sid`, and rotates its whole posture (Bonjour
  name, TLS identity, `sid`, an in-memory X25519 key and nonce, and a fresh Nearby Interaction session
  per link) at every start and at least every 900 s. After two ephemeral hellos every message is
  ChaChaPoly-sealed under the key they agree: the ranging token, then, once this phone measured the
  15 cm dwell, the name and companion look, then the answer, and only once both people said yes the
  long-term keys, signed over the rendezvous transcript (`ProximityTapRendezvousMatch`). Rings show
  within 3 m (`closeness`). The host supplies the profile and both labels
  (`ProximityTapRendezvousProfile`). `withdraw()` takes back a yes the other person has not answered,
  and a yes left unanswered for two minutes ends the link.
- `MeshNetworkManager.admissibleStrangerSigningKeys`: a host may narrow the open join doors to the keys
  it names (its friends and the people a rendezvous matched); every other stranger is refused at the
  channel introduction. `nil`, the default, keeps D-4.3 Option 1's doors.

### Fixed

- The mesh's QUIC responder now sends its channel hello, the one frame carrying its long-term signing
  key, only after accepting the dialer's hello. A stranger the doors refuse, or a probe dialing to
  collect keys, is refused having been sent nothing. Accepted peers see the same frames in the same
  order as before.

## 0.1.1 — 2026-10-17

Tag `0.1.1`, commit `e09affe4` (the merge of proximitykit#6). A fix release: no public API, wire
format, on-disk format or frozen token is changed or removed, and every 0.1.0 API is kept, so z moves.
It writes no format, and no version of one, that `Fixtures/0.1.0/` does not hold, so it adds no
fixture folder.

### Fixed

- Every radio's listener now takes every inbound connection for as long as it lives. Each was
  built with a finite new-connection limit (the mesh 8, the recipe radio 3, presence 4), which
  Network.framework spends one per connection created and never refunds, so each went deaf after
  that many inbound connections since its listener was last built (refused, failed and twin
  connections included) until a start, resume, republish or epoch boundary: the mesh after eight
  inbound connections, the recipe radio after three and presence after four. The radios' own pending
  caps and identification deadlines bound an inbound flood instead (`ProximityRadioListenerTests`).
- Presence drops a pending inbound connection that delivers no dial hello within 5 s, at the next
  arrival (no timer). A connection that never opened a stream used to keep its place until the
  radio stopped, because QUIC's idle timeout fails such a connection without ending it; four of
  them refused every friend's dial for the rest of the session.
- The pair radio no longer refuses a dialer's hello because another inbound connection is pending
  without one. Only a pending connection whose dial hello has been read counts as connecting
  (`hasConnectingPeers(besides:)`, which the session's inbound gate asks), and one exists only inside
  its own ruling. Before, a dialer's own silent second connection (likeliest a dual-stack race on a
  cold start), or any device that opened a connection and stayed silent, refused every hello for as
  long as it held its place: until the radio stopped, for one that never opened a stream, or up to
  QUIC's 90 s idle timeout, for one that did. The two-device cap holds, at the radio's one-tunnel
  floor and the owner's held connection. The narrower window changes the session's two other reads
  of it too: such a connection no longer fails the user's own sends as `.connectingToAnother`; and a
  browser or listener failure at runtime now stands the radio down to retry, where such a connection
  kept it from standing down for as long as it stayed pending, and so also cancels an inbound dial
  whose hello is still being read at that moment (accepted: that dialer's share fails and can be
  retried).
- The pair radio drops a pending inbound connection that delivers no readable hello within 5 s, at
  the next arrival or the next ruling on another connection, whether or not that ruling read a hello;
  a connection whose own ruling has begun is ruled on however long its read took. The radio still owns
  no timer.

### Added

- `ProximityPairSession.inspector` (read-only, weak) and
  `ProximityPairSession.init(host:profile:inspector:)`: every pairing's coordinator reports to the
  recorder its host binds.
- Audit: `recipe.quic.helloRefused` gains `reason` (`unreadable`, `unresolved`, `ownerRefused`,
  `keptEstablished`, `tunnelHeld`) and `pending`; new `recipe.quic.pendingBooked` (`connection`,
  `pending`) and `recipe.quic.pendingEnded` (`connection`; `reason`: `admitted`, `refused`,
  `connectionEnded`, `helloDeadline`, `stopped`; `stage`: `awaitingStream`, `readingHello`,
  `helloDelivered`; `pending`); `recipe.quic.connected` gains `interface` (`wifi`, `wiredEthernet`,
  `loopback`, `cellular`, `other`, `unknown`).

### Tests, scripts and documentation

- The package's tests hold every cell of the Fernlet repository's tests that read ProximityKit's
  sources (plan step A1.3's batch D): the routed, mesh, session, continuation, photo-review, pair,
  presence, identity, golden, wipe, audit-bridge, transport and localization source walls, each over
  this repository's tree at its floor.
- The no-tracking scan holds `Sources/` to four rules the Fernlet repository's whole-tree privacy
  scans held this code to: no URL scheme on a line of code, no web view or in-app browser, no
  pasteboard, and no defaults or iCloud key-value store. A P9 honesty cell holds the recipe radio's
  `.remove` stand-in in existence.
- Versioning (plan step A2's groundwork): this file, the README's "Versioning" section, and
  `CrossVersionFixtureTests` over `Fixtures/0.1.0/`: 58 files of 0.1.0's wire and on-disk bytes, each
  SHA-256 pinned, decoded, verified and opened with today's code, the verification ceremony's QR,
  challenge, response and two signed transcripts among them, and the generator that wrote them,
  `Scripts/cross-version-fixtures/generate-0.1.0.swift.txt`. The manifest declares the folder as the
  test target's one resource (`.copy("Fixtures")`), which `Scripts/manifest-scan.py` holds whatever
  qualifies or spaces another rule, CODEOWNERS owns the folder and the suite, and `.gitattributes`
  keeps git from converting the fixtures' line endings.
- The hygiene rule I9 hosts the keychain suites of the Fernlet repository's tests as they are
  written: a suite admits `.serialized`, a display name and a literal or `.allCases` argument
  collection; a fixture enum whose every member that reaches the keychain reads the in-memory
  keychain's installer first is a kind of its own; and a file may be listed under more than one kind.
  The test support gains a participant-less `IdentityService(keychainService:)` binding and
  `PackageSwitchableInstallBinding`, an install binding a cell can switch, held to the answers of
  Fernlet's adapter case for case.
- The package's tests hold the 17 suites of the Fernlet repository's tests that reach the keychain
  and open no store (plan step A1's batch B, 157 tests), under their Fernlet names: the routed
  chunker, manifest signing, recipient key wrap, drain answer and heart target, the membership record
  verifier, key-agreement verification, a joiner's ledger adoption, the dial policy through a live
  manager, the partition's branch view, the removal quorum's arithmetic, expiry, partition table and
  signatures, an evicted slot releasing its transport link, and `IdentityServiceTests`.
- The hygiene rule I9 holds the store suites of the Fernlet repository's tests as they are written: in
  a file it lists, a line that names a mesh store is held as a keychain line, and the file's rows
  state where its stores' scopes come from; `.production(` stays refused in every file. Only `private`
  hides a member from the rule, an argument collection may not name a static member its file
  declares unless it is a literal constant, and the readers follow a declaration past a line ending
  in `=`. `PackageSwitchableInstallBinding` gains the scripted override, an answer a cell changes
  partway through the work it wraps, and `PackageTestHost` can be built over it.
- The package's tests hold batch C's 22 suites of the Fernlet repository's tests that reach the
  keychain and open a store (plan step A1, 184 tests; others that do both, such as
  `MeshSessionLifecycleManagerTests`, stay in Fernlet's tests), under their Fernlet names: the routed
  store's load, durability and error vocabulary, the inventory builder, every cap at every door it
  guards, the parked-set drop rule and the sweeps, custody's parity with the reassembler, the
  persisted delivery map and the evidence behind each custodied rung, the custody and recipient
  receipts' signing and doors, the routed inventory's signing and door, the hand-off's batch doors,
  the session store's round trip and durability, the session's restore mapping, and the removal frame
  and rotation through a live manager.
- `CrossVersionFixtureTests` drives today's verification ceremony against tag 0.1.0's:
  `ProximityVerifyQR.makeURL` writes the QR a 0.1.0 scanner reads, and `CoachVerificationCeremony`,
  as the scanner and as the displayer, interoperates with 0.1.0's response transcript, its layout read
  from the fixture; each of the ceremony's JSON payloads holds every key and value 0.1.0 wrote, a
  fresh nonce or signature aside, so a key added since is an addition, not a failure.
  `MeshRoutedCustodyCommitGuardTests` holds the custody commit's answer to a partly staged item:
  `.incomplete` from the index alone, nothing read, repaired or written.
- Rule I9 follows a keychain line through the members that name it: in a suite file, no static member
  or nested type, at any depth and in an extension too, that holds one or names one that does is
  reachable from another type unless it is `private` or nested in a `private` type; in every listed
  file but the installer's, no static stored property reaches the keychain or holds a storage scope,
  a test host or a listed fixture's or support type's value, directly or through a typealias; a
  support type holds no keychain line in a nested type; a bare declaration that a member access
  continues is a keychain line; and a fixture member's first statement ends at its first `;`. What it
  does not read is stated beside it: a parameter's default value, a `lazy` or closure-wrapped ready
  marker, and a `@Suite` nested in another type, which the inventory and the test-count floor refuse.

### Consumers

- Fernlet: re-pin to 0.1.1, moving its four pin sites together (`FernletKit/Package.swift`, the app
  project's `exactVersion` and both `Package.resolved`). Its DEBUG feasibility probe
  (`App/Fernlet/Proximity/Feasibility/NetworkMeshFeasibilityProbe.swift`) still sets the finite
  `newConnectionLimit` the radios dropped.
  `RecipeShareOverQUICTests.aSecondDialerArrivingWhileOneIsMidHelloIsRefused` stays green and now
  means "a second connection whose hello has been read refuses"; re-word it, its sibling's message
  and the fake radio's window doc. 0.1.1 changes radio behaviour, so device-check
  it on a second device before it ships: the pair radio, presence hearts past four in one epoch, and
  a long mesh session.

## 0.1.0 — 2026-10-15

Tag `0.1.0`, commit `6648094f`: the first release, and the revision the Fernlet repository consumes
(`exact: "0.1.0"`).

### What it holds

- The library `ProximityKit` (iOS 26, macOS 26, Swift tools 6.2, no package dependencies), moved here
  from the Fernlet repository's `FernletKit/Sources/ProximityKit` with its git history: the device
  identity (Ed25519 and X25519 keys in the keychain, this device only), the signed and sealed identity
  envelope, the QUIC radios over Bonjour (mesh, presence and pair), the session coordinator, the
  friend mesh (membership records, removal quorum, epochs and key rotation, key-agreement
  advertisements, routed delivery with custody and receipts, the sealed session and routed stores),
  the pair session, the presence engine, ranging over NearbyInteraction where a host provides it, and
  the trust and verification ceremonies.
- One seam to its host, `ProximityHost`, and a host-supplied `ProximityNamespace`: every signature,
  seal, key derivation, radio, keychain row and file name is bound to the host's labels, so two apps'
  bytes never validate as each other's.
- Its tests (514 tests in 60 suites at the tag), the walls in `Scripts/`, CI, and the example app
  `Examples/ProximityPing`.

### Fixed since the code left the Fernlet repository

- F1: the pair radio announces every record it browses once more after a resume, changed or not, so
  a peer the pair session forgot at a disconnect only one side saw (a refused hello) is listed again,
  and resolves as a dialer again, without a refresh (`NetworkPairSession`, `ProximityPairSessionTests`).

### Formats and their version markers

Wire (each message's labels, radios and tokens are the host namespace's):

| Format | Marker or version | Notes |
|---|---|---|
| `ProximityIdentityEnvelope` (JSON) | `schemaVersion` 2, minted; 1, verified only | v2 is signed over the binary canonical bytes, v1 over the legacy sorted-key JSON, under the namespace's verify-only legacy label, when it accepts legacy peers |
| Sealed payload (an envelope's `.sealedTo`, a sealed introduction) | `FPT2` prefix | ephemeral X25519, HKDF-SHA256, ChaCha20-Poly1305; the unmarked pre-Phase 4 format is refused by name |
| wire2 framing inside a sealed payload | tag `0x01` deflate, `0x02` raw | padded to 256, 512, 1024, 2048, 4096 bytes, then whole 4096s; used when the peer advertises the host's `wire2` capability |
| `SealedIntroductionEnvelope` (JSON) | its one key, `sealedIntroduction` | carries only ciphertext; the signed envelope is inside |
| `ProximityPrekeyBundle` (JSON) | keys and values, in no fixed order | `signedPrekey` optional and additive |
| Group-key wrap | `FGK2` prefix, 96 bytes | the unmarked 92-byte layout is refused by name |
| Mesh metadata seal | `FMGM2` prefix | read only; 0.1.0 writes none, so no fixture |
| Mesh frames on a QUIC stream (`NetworkMeshWire`) | 4-byte big-endian length | at most 16 MiB; handshake frames at most 4096 bytes |
| Mesh channel introduction (hello, signed introduction) | `protocolVersion` 1 | signed over the transcript bound to the TLS exporter's channel binding |
| Mesh payloads (`MeshPayloads.swift`): state change, admission request and grant, admission token, removal proposal and second, vouch list, key rotation, key ack, rotation sync, coordinator beacon | admission token canonical v2; the legacy JSON signature verified | JSON |
| Membership frames: admission, departure, removal, termination, inventory digest, epoch heads, signed removal proposal and vote, key-agreement advertisements | each signed under its own `…V1` label | JSON; epoch references are canonical strings with a derived epoch id |
| Routed frames: manifest, chunk, custody receipt, recipient receipt, inventory, drain answer | each signed under its own `…V1` label | JSON; content-key wraps per destination |
| Routed item seal | `FMRI1` prefix | AES-GCM under the content key |
| Pair dial hello, presence dial hello (JSON) | `v` = `1` | |
| TXT records: pair, presence, mesh link | `v` = `1` for pair and presence | the mesh link's `fp` is withheld |
| Framed labels | raw prefix, 8-byte big-endian length prefix, or none (verify-only) | per label role |
| Verification QR (`<host scheme>://verify?d=`, the base64url JSON of `ProximityVerifyQR.Payload`) | `version` 1 | Ed25519 over a fixed-width transcript: the namespace's QR label, the version byte, both public keys, the big-endian timestamp and the 16-byte nonce |
| Verification challenge and response (JSON, sealed) | none | the response signs the namespace's response label, the scanner's key-agreement key, the challenge nonce and the QR nonce, every field fixed-length |
| The session coordinator's introduction and heartbeat payloads (JSON inside its signed envelopes) | additive optional keys | private types only a running session writes and reads, so no fixture |

On disk:

| Format | Marker or version | Notes |
|---|---|---|
| Column seal (both mesh stores' files) | `0x03` (V3) | ChaCha20-Poly1305 under an HKDF key from the store's seal key, bound to the host's install binding; `0x02` (V2) and unprefixed blobs are refused as retired |
| `MeshSessionContext` | `schemaVersion` 3 | the namespace's session file, V3-sealed |
| `MeshRoutedIndex` and its chunk files | index `schemaVersion` 2 | the namespace's index file and chunk folder, each V3-sealed |
| `ProtectedSidecar` | none | the value's JSON, sealed by the host's seal when it supplies one |
| Keychain rows (identity keys, the two seal keys) | none | raw 32-byte keys under the namespace's services and accounts, after first unlock, this device only, never synchronized |
