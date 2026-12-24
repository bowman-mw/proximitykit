// MeshJoinMessage.swift
// ProximityKit/Mesh
//
// A message a host sends each person let into a mesh, once, as they are let in: what the app says is the
// app's, and when it goes out, how it is signed and whose copy is read are the engine's.
//
// It is sent at the engine's two commit moments: after each verified commit, and to every committed slot
// when a mesh is promoted at a first commit. It is read from committed slots only. Fernlet's use is its
// vouch list, which names friends of friends; the payload and its rules are Fernlet's.

import Foundation

// MARK: - MeshJoinMessage

/// One registered join message: the payload token it goes out under, and the app's content.
///
/// Registered through ``MeshNetworkManager/registerJoinMessage(forToken:content:handler:)``.
@MainActor struct MeshJoinMessage {

    /// The most join messages one manager holds: each is one frame to each person who joins.
    nonisolated static let maximumCount = 8

    /// The payload token the message is signed and titled under.
    let token: String

    /// The payload to send now, or nil to send nothing. Asked once per person per commit.
    let content: @MainActor () -> (any Encodable)?
}
