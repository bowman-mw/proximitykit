// ProximityNamespace+Installation.swift
// ProximityKit/Namespace
//
// The installation half of `ProximityNamespace`: what belongs to one app on one device. Names and
// the peer-name policy only: each keychain row's accessibility and synchronizable class stay
// ProximityKit code, where the key-custody walls read them, the directory the names resolve under
// stays the host's to pass, and the sanitizer the policy's cap and floor apply to stays ProximityKit's.

import Foundation

nonisolated extension ProximityNamespace {

    // MARK: - Installation

    /// What belongs to this app on this device: its keychain rows, its storage names, its log
    /// subsystem and how it shows a peer's name.
    ///
    /// Two apps of one family keep separate installations, so they share a wire and never a key, a file
    /// or a log stream. That matters most on an unsandboxed Mac, where two apps can otherwise reach
    /// the same Application Support folder.
    public nonisolated struct Installation: Hashable, Sendable {
        /// The keychain rows ProximityKit writes for the device identity and the two mesh seal keys.
        public let keychain: Keychain
        /// The installation folder's name and the two mesh stores' on-disk names.
        public let storage: Storage
        /// The `os.Logger` subsystem the three radios log under. Never on the wire.
        public let logSubsystem: String
        /// How this app shows a display name a peer supplied: the cap and the floor.
        public let peerNames: PeerNames

        /// Assembles an installation.
        ///
        /// - Parameters:
        ///   - keychain: The identity's and the two mesh seal keys' keychain rows.
        ///   - storage: The installation folder's name and the two mesh stores' on-disk names.
        ///   - logSubsystem: The radios' log subsystem.
        ///   - peerNames: How this app shows a peer's name.
        public init(keychain: Keychain, storage: Storage, logSubsystem: String, peerNames: PeerNames) {
            self.keychain = keychain
            self.storage = storage
            self.logSubsystem = logSubsystem
            self.peerNames = peerNames
        }
    }

    // MARK: - Keychain

    /// The names of the keychain rows ProximityKit writes for the device identity and the two mesh seal
    /// keys. The heart dead-drop's keychain service and the moderation ban store's are FernletSocial's.
    ///
    /// Row names only. Each row's accessibility and synchronizable class stay ProximityKit code, where
    /// the key-custody walls read them: a host names its rows and never weakens how they are kept.
    public nonisolated struct Keychain: Hashable, Sendable {

        /// One keychain row: a service and an account.
        public nonisolated struct Row: Hashable, Sendable {
            /// The row's keychain service.
            public let service: String
            /// The row's account within that service.
            public let account: String

            /// Names one row.
            ///
            /// - Parameters:
            ///   - service: The row's keychain service.
            ///   - account: The row's account within that service.
            public init(service: String, account: String) {
                self.service = service
                self.account = account
            }
        }

        /// The device identity's rows: one service, four accounts.
        public nonisolated struct IdentityRows: Hashable, Sendable {
            /// The keychain service holding all four rows.
            public let service: String
            /// The Ed25519 signing private key's account.
            public let signingPrivateKey: String
            /// The X25519 key-agreement private key's account.
            public let keyAgreementPrivateKey: String
            /// The cached signing public key's account.
            public let signingPublicKeyCache: String
            /// The cached key-agreement public key's account.
            public let keyAgreementPublicKeyCache: String

            /// Names the identity's rows.
            ///
            /// - Parameters:
            ///   - service: The keychain service holding all four rows.
            ///   - signingPrivateKey: The signing private key's account.
            ///   - keyAgreementPrivateKey: The key-agreement private key's account.
            ///   - signingPublicKeyCache: The cached signing public key's account.
            ///   - keyAgreementPublicKeyCache: The cached key-agreement public key's account.
            public init(
                service: String, signingPrivateKey: String, keyAgreementPrivateKey: String,
                signingPublicKeyCache: String, keyAgreementPublicKeyCache: String
            ) {
                self.service = service
                self.signingPrivateKey = signingPrivateKey
                self.keyAgreementPrivateKey = keyAgreementPrivateKey
                self.signingPublicKeyCache = signingPublicKeyCache
                self.keyAgreementPublicKeyCache = keyAgreementPublicKeyCache
            }
        }

        /// The device identity's rows.
        public let identity: IdentityRows
        /// The row of the key that seals the mesh-session context file. For an app that runs no mesh it is a name
        /// made from the identity's service, and nothing is ever kept under it.
        public let meshSessionSealKey: Row
        /// The row of the key that seals the routed store; for an app that runs no mesh, as above.
        public let meshRoutedSealKey: Row
        /// Whether the host named the two mesh rows itself, which a family with a mesh requires.
        let statesMesh: Bool

        /// Names the identity's and the two mesh seal keys' keychain rows.
        ///
        /// - Parameters:
        ///   - identity: The device identity's rows.
        ///   - meshSessionSealKey: The mesh-session seal key's row.
        ///   - meshRoutedSealKey: The routed store's seal key's row.
        public init(identity: IdentityRows, meshSessionSealKey: Row, meshRoutedSealKey: Row) {
            self.identity = identity
            self.meshSessionSealKey = meshSessionSealKey
            self.meshRoutedSealKey = meshRoutedSealKey
            self.statesMesh = true
        }

        /// Names the keychain rows of an app that runs no mesh: the identity's alone. A family with a mesh is
        /// refused with it (``ProximityNamespace/Violation/incompleteMesh(field:)``).
        ///
        /// - Parameter identity: The device identity's rows.
        public init(identity: IdentityRows) {
            self.identity = identity
            self.meshSessionSealKey = Row(service: identity.service + ".unused-mesh-session", account: "unused")
            self.meshRoutedSealKey = Row(service: identity.service + ".unused-mesh-routed", account: "unused")
            self.statesMesh = false
        }
    }

    // MARK: - Storage

    /// The on-disk names ProximityKit writes: the folder an installation's files live in and the two
    /// mesh stores' entries inside it.
    ///
    /// Names only. Where the folder sits is its host's call (plan step A0.6.6): this module computes
    /// no directory and reads no platform location, so a host states its root
    /// (``ProximityHost/proximitySupportDirectory``), and ``directory(under:)`` puts this
    /// installation's folder under a base the host picks. Fernlet's app keeps its files in `.fernlet`'s
    /// folder under its container's Application Support (`FernletConnections`'
    /// `FernletProximityStorage.productionDirectory`), which FernletSocial's production heart-drop
    /// scope reads too.
    public nonisolated struct Storage: Hashable, Sendable {
        /// The folder this installation's files live in, under a base its host picks: one path
        /// component, never another installation's of the same family
        /// (``ProximityNamespace/installationCollisions(with:)``), so two apps keep apart under one
        /// shared base.
        public let directoryName: String
        /// The sealed mesh-session context file. For an app that runs no mesh, this and the two names below are
        /// fixed ones that no file is ever written under.
        public let meshSessionContextFileName: String
        /// The routed store's sealed index file.
        public let meshRoutedIndexFileName: String
        /// The directory holding the routed store's chunk files.
        public let meshRoutedChunkDirectoryName: String
        /// Whether the host named the mesh stores' entries itself, which a family with a mesh requires.
        let statesMesh: Bool

        /// Names the installation's folder and the two mesh stores' on-disk entries.
        ///
        /// - Parameters:
        ///   - directoryName: The folder this installation's files live in, under a base its host
        ///     picks.
        ///   - meshSessionContextFileName: The sealed mesh-session context file.
        ///   - meshRoutedIndexFileName: The routed store's sealed index file.
        ///   - meshRoutedChunkDirectoryName: The routed store's chunk directory.
        public init(
            directoryName: String, meshSessionContextFileName: String,
            meshRoutedIndexFileName: String, meshRoutedChunkDirectoryName: String
        ) {
            self.directoryName = directoryName
            self.meshSessionContextFileName = meshSessionContextFileName
            self.meshRoutedIndexFileName = meshRoutedIndexFileName
            self.meshRoutedChunkDirectoryName = meshRoutedChunkDirectoryName
            self.statesMesh = true
        }

        /// Names the folder of an app that runs no mesh. A family with a mesh is refused with it
        /// (``ProximityNamespace/Violation/incompleteMesh(field:)``).
        ///
        /// - Parameter directoryName: The folder this installation's files live in, under a base its host picks.
        public init(directoryName: String) {
            self.directoryName = directoryName
            self.meshSessionContextFileName = "unused-mesh-session"
            self.meshRoutedIndexFileName = "unused-mesh-index"
            self.meshRoutedChunkDirectoryName = "unused-mesh-chunks"
            self.statesMesh = false
        }

        /// This installation's folder under `base`: `base/<directoryName>/`, a directory URL.
        ///
        /// Pure: it reads no file system and no platform location, and creates nothing. The base is
        /// the host's: on iOS its app container's Application Support, on an unsandboxed Mac a folder
        /// no other app shares. Under `URL.applicationSupportDirectory`, `.fernlet`'s is
        /// `Application Support/Fernlet`, built exactly as Fernlet's proximity root has always been.
        ///
        /// - Parameter base: The directory the host keeps its installation folders in.
        /// - Returns: ``directoryName`` appended to `base` as a directory.
        public func directory(under base: URL) -> URL {
            base.appendingPathComponent(directoryName, isDirectory: true)
        }
    }

    // MARK: - PeerNames

    /// How this app shows a display name a peer supplied, once ProximityKit's sanitizer has dropped
    /// the scalars that hide or reorder text and collapsed its whitespace: at most ``maxLength``
    /// characters of it, or ``floor`` when nothing displayable is left.
    ///
    /// Presentation, which is why it is the installation's and not the family's: two apps of one
    /// family may show a peer's name differently. ProximityKit applies it wherever a peer's name
    /// enters it (an envelope's sender, a roster row, the name display), and its public coercion,
    /// ``ProximityDisplayName/peerDisplayName(_:in:)``, applies it for the host's features (for
    /// Fernlet, FernletSocial's vouch list, chat, session hearts and photos, and presence); and it
    /// caps the name the pair radio advertises at ``maxLength`` too. ``ProximityNamespace/soundness``
    /// holds the cap to at most 63 characters and
    /// at least the identifiers the name display hides in a name cut to it (a key fingerprint's 16
    /// characters and the family's mesh instance-name prefix), and the floor to a name the sanitizer
    /// leaves exactly as it is, so moderating a floored name again gives the floor back, and the floor
    /// is never empty, which keeps it apart from a peer's withheld (empty) name.
    public nonisolated struct PeerNames: Hashable, Sendable {
        /// The most characters a peer's sanitized name keeps: `Character`s, so a letter and its
        /// combining marks count once.
        public let maxLength: Int
        /// What this device shows, and records, for a peer whose name sanitizes to nothing. It is
        /// stored wherever the name it stands in for is (a roster row, a trust record), so it is a
        /// fixed string, not copy resolved at display.
        public let floor: String

        /// Names the policy.
        ///
        /// - Parameters:
        ///   - maxLength: The most characters a peer's sanitized name keeps.
        ///   - floor: What a peer's name that sanitizes to nothing is shown as.
        public init(maxLength: Int, floor: String) {
            self.maxLength = maxLength
            self.floor = floor
        }
    }
}
