// ProximityHostedSessionTypes.swift
// ProximityKit/HostedSession
//
// The values a hosted session and its app exchange: the limits the app sets, the number it lists, the
// reasons a session refuses or ends, and what a live connection runs over. Wording is the app's: every
// reason here is a case, never a sentence to show.

import Foundation

// MARK: - ProximityHostedLimits

/// The sizes an app accepts on a hosted session, each held under a ceiling the app cannot raise.
public nonisolated struct ProximityHostedLimits: Equatable, Sendable {

    /// The most bytes a message may ever hold.
    public static let messageBytesCeiling = 256 * 1_024
    /// The most bytes a file may ever hold: 4 GiB.
    public static let fileBytesCeiling = 4 * 1_024 * 1_024 * 1_024

    /// The most bytes one message may hold, in either direction.
    public let messageBytes: Int
    /// The most bytes an offered file may hold. A larger offer is refused before the app is asked.
    public let fileBytes: Int

    /// Sets both limits, each brought into 0 to its ceiling.
    ///
    /// - Parameters:
    ///   - messageBytes: The most bytes one message may hold.
    ///   - fileBytes: The most bytes an offered file may hold; 0 for an app that takes no files.
    public init(messageBytes: Int, fileBytes: Int) {
        self.messageBytes = min(max(messageBytes, 0), Self.messageBytesCeiling)
        self.fileBytes = min(max(fileBytes, 0), Self.fileBytesCeiling)
    }
}

// MARK: - ProximityGuestPatience

/// How long a guest waits and how often it tries, which the person holding the device feels, so the app says.
///
/// **A connection may carry nothing.** A radio that changes its road can finish a connection's handshake and
/// then lose all of it for many seconds, while a fresh one gets through. ``answer`` and ``extraDials`` say when
/// a dial gives such a connection up and how often. How it is done is not the app's: each fresh connection has
/// fresh keys and a fresh commitment, all of them count as one dial and end with ``dial``, and none is made
/// once the host has answered. A device in the middle could otherwise have the numbers drawn again until two
/// match.
public nonisolated struct ProximityGuestPatience: Equatable, Sendable {

    /// The longest ``dial`` or ``return`` may be: one hour.
    public static let ceiling: Duration = .seconds(3_600)
    /// The shortest ``answer`` may be: two seconds. Peer-to-peer Wi-Fi may need that long to connect at all.
    public static let answerFloor: Duration = .seconds(2)
    /// The most ``extraDials`` may be. A host answers ten unfinished joins and then leaves the air, so one dial
    /// must not be able to use many of them up.
    public static let extraDialsCeiling = 3

    /// How long a dial may take, any extra dial and any replacement listing it follows included.
    public let dial: Duration
    /// How long to wait for the host's first answer, from the start of each connection, before giving that
    /// connection up. It holds for each try to return too, which also ends after ProximityKit's own eight
    /// seconds.
    public let answer: Duration
    /// How many fresh connections a dial may make after its first when the host does not answer; with 0 it
    /// stays on the one it has. Each one whose answer was sent but lost on the way costs the host one of the
    /// ten unfinished joins it allows. Tries to return are not counted here: they go on until ``return`` ends,
    /// and cost the host none.
    public let extraDials: Int
    /// How long to look for the host after a drop before the session ends.
    public let `return`: Duration

    /// Sets every value, each brought into its range: ``dial`` and ``return`` into one second to ``ceiling``,
    /// ``answer`` into ``answerFloor`` to ``dial``, and ``extraDials`` into 0 to ``extraDialsCeiling``. When
    /// ``dial`` is shorter than ``answerFloor``, ``answer`` is the floor.
    ///
    /// - Parameters:
    ///   - dial: How long a dial may take.
    ///   - answer: How long to wait for the host's first answer on one connection.
    ///   - extraDials: How many fresh connections a dial may make after its first; 0 for none.
    ///   - return: How long to look for the host after a drop.
    public init(dial: Duration, answer: Duration, extraDials: Int, return: Duration) {
        self.init(dial: dial, answer: answer, extraDials: extraDials, return: `return`, answerFloor: Self.answerFloor)
    }

    /// The same with a floor of the caller's choosing, for a test that cannot wait seconds.
    init(dial: Duration, answer: Duration, extraDials: Int, return: Duration, answerFloor: Duration) {
        self.dial = min(max(dial, .seconds(1)), Self.ceiling)
        self.answer = max(min(answer, self.dial), answerFloor)
        self.extraDials = min(max(extraDials, 0), Self.extraDialsCeiling)
        self.return = min(max(`return`, .seconds(1)), Self.ceiling)
    }
}

// MARK: - ProximityHostedNumber

/// The number a host lists beside its name, so two hosts in one room can be told apart. It is public:
/// anyone nearby can read it, and it proves nothing.
public nonisolated enum ProximityHostedNumber: Equatable, Sendable {

    /// The most digits a listed number may hold.
    public static let maximumDigits = 12

    /// The app's own number: 1 to ``maximumDigits`` digits, `0` to `9`.
    case given(String)
    /// ProximityKit draws one of this many digits.
    case drawn(digits: Int)

    /// The digits to list, or nil when the app's number is not one.
    func digits() -> String? {
        switch self {
        case .given(let digits):
            return Self.isNumber(digits) ? digits : nil
        case .drawn(let count):
            guard (1...Self.maximumDigits).contains(count) else { return nil }
            // R2: at most `maximumDigits` draws.
            return (0..<count).map { _ in String(Int.random(in: 0...9)) }.joined()
        }
    }

    /// Whether `text` is 1 to ``maximumDigits`` ASCII digits.
    static func isNumber(_ text: String) -> Bool {
        guard (1...maximumDigits).contains(text.utf8.count) else { return false }
        return text.utf8.allSatisfy { (UInt8(ascii: "0")...UInt8(ascii: "9")).contains($0) }
    }
}

// MARK: - ProximityHostedError

/// Why a hosted session, a message or a file could not be started.
public nonisolated enum ProximityHostedError: Error, Equatable, Sendable {
    /// The namespace's family declares no hosted session.
    case notDeclared
    /// The display name has nothing left to list once cleaned.
    case unusableName
    /// The number is not 1 to 12 digits.
    case unusableNumber
    /// The session is already doing something else: stop or leave first.
    case busy
    /// The listing is no longer there.
    case listingGone
    /// Too many joins were answered and then broken off. ProximityKit allows ten, because each one gives a
    /// device in the middle one more try at a matching number. A host that hits this is off the air until
    /// its app starts it again; a guest cannot dial until its app stops browsing and starts again.
    case tooManyUnfinishedJoins
    /// Nobody is connected.
    case notConnected
    /// The message is empty or larger than the limit.
    case messageSize
    /// Too many messages or files are already waiting to go.
    case tooManyWaiting
    /// The file is empty, unreadable or larger than ``ProximityHostedLimits/fileBytesCeiling``.
    case unusableFile
    /// The file's name is not a plain token: see ``ProximityFileOffer/isUsableName(_:)``.
    case unusableFileName
    /// The radio could not start; the text is for a log, never for a person.
    case radio(String)
}

// MARK: - ProximityGuestEnd

/// Why a guest's dial or session is over.
public nonisolated enum ProximityGuestEnd: Equatable, Sendable {
    /// This device left.
    case left
    /// The host ended the pair.
    case hostEnded
    /// The host already has someone, or did not accept this device.
    case refused
    /// The dial took longer than the app allows.
    case timedOut
    /// The listing being dialed went away and nothing replaced it.
    case listingWithdrawn
    /// The host did not turn up again in the time the app allows.
    case hostNotFound
    /// The dial failed; the text is for a log, never for a person.
    case failed(String)
}

// MARK: - ProximityHostedRoute

/// What a live connection runs over, and how it came up.
public nonisolated struct ProximityHostedRoute: Equatable, Sendable {

    /// The interfaces the connection may use, best first, as `name(kind)`: `awdl0(wifi)`, `en0(wifi)`.
    public let interfaces: [String]
    /// Seconds from the dial, or from the connection's arrival at the host, to the end of the join.
    public let secondsToJoin: Double
    /// Whether this connection is a return after a drop.
    public let isReturn: Bool
}

// MARK: - HostedTiming

/// The waits that are ProximityKit's own. An app never sees them; a test shortens them.
nonisolated struct HostedTiming: Sendable {
    /// How often each side says it is still there.
    var beat: Duration = .seconds(2)
    /// How long without a single byte counts as gone.
    var silence: Duration = .seconds(10)
    /// How long an arriving connection has to finish the join.
    var joinDeadline: Duration = .seconds(10)
    /// How long an arriving connection that says it is the guest coming back has to prove it.
    var returnProof: Duration = .seconds(2)
    /// How long to wait for the replacement of a listing that went away while it was dialed.
    var replacementGrace: Duration = .seconds(2)
    /// How long one attempt to return may take.
    var returnAttempt: Duration = .seconds(8)
    /// The pause before a listener, a browse, a return or a file that broke is tried again.
    var retryPause: Duration = .seconds(1)
    /// How long a goodbye may wait behind what is already being sent.
    var goodbyeWait: Duration = .seconds(1)
    /// How long a last frame is given to leave before its connection is let go.
    var flush: Duration = .milliseconds(200)

    /// Sleeps for `duration`.
    ///
    /// - Returns: False when the task was cancelled first.
    static func pause(_ duration: Duration) async -> Bool {
        do {
            try await Task.sleep(for: duration)
            return !Task.isCancelled
        } catch {
            return false
        }
    }
}
