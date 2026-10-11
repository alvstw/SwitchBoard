namespace SwitchBoard.Network.Domain.Engine;

// Domain events of the Engine context: facts, past tense, immutable, carrying plain values and no secrets.

/// <summary>The gateway to the engine's web UI started accepting connections.</summary>
public sealed record EngineUiOpened(string Address, DateTimeOffset OpenedAt, DateTimeOffset ExpiresAt);

/// <summary>The gateway to the engine's web UI was closed on request, ahead of its expiry.</summary>
public sealed record EngineUiClosed(DateTimeOffset ClosedAt);
