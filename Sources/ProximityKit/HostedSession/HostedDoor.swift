// HostedDoor.swift
// ProximityKit/HostedSession
//
// Waiting without being held. A send may never return once its connection drops, cancelled or not, so
// whatever waits for one must be able to leave without it.

import Foundation

// MARK: - HostedDoor

/// Where the host's streams wait until the join is done. The host may open one the moment it lets the
/// guest in, and a stream that arrives while nobody takes streams is lost, so the guest takes them from
/// the start and holds them here. Whoever gives a dial up settles its door, or its waiters stay for good.
final class HostedDoor {
    private var link: HostedLink?
    private var isSettled = false
    private var waiting: [CheckedContinuation<HostedLink?, Never>] = []

    /// Lets everyone through to `link`, or sends everyone away. Only the first word counts.
    func settle(_ link: HostedLink?) {
        guard !isSettled else { return }
        isSettled = true
        self.link = link
        let waiting = waiting
        self.waiting = []
        // R2: bounded by `HostedLink.maximumServedStreams`.
        for one in waiting { one.resume(returning: link) }
    }

    /// The link, once there is one; nil when there will be none, or when too many wait.
    func passed() async -> HostedLink? {
        guard !isSettled else { return link }
        guard waiting.count < HostedLink.maximumServedStreams else { return nil }
        return await withCheckedContinuation { waiting.append($0) }
    }
}

// MARK: - HostedAside

/// Work that may never return.
enum HostedAside {

    /// Runs `work` and waits for it, or for this task to be cancelled, whichever comes first. A
    /// connection's streams are served in a group that waits for every one of them, so one stuck send
    /// would otherwise keep the connection and all it holds.
    static func run(_ work: @escaping @MainActor @Sendable () async -> Void) async {
        let done = HostedDoor()
        let task = Task {
            await work()
            done.settle(nil)
        }
        await withTaskCancellationHandler {
            _ = await done.passed()
        } onCancel: {
            task.cancel()
            Task { @MainActor in done.settle(nil) }
        }
    }
}
