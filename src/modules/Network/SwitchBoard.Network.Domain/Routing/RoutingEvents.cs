namespace SwitchBoard.Network.Domain.Routing;

// Domain events of the Routing context: facts, past tense, immutable, carrying plain values.

/// <summary>A proxy group now sends its traffic through a different member.</summary>
public sealed record ProxySelected(string Group, string? Previous, string Current, DateTimeOffset OccurredAt);
