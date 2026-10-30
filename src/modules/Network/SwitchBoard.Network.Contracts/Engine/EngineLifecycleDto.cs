namespace SwitchBoard.Network.Contracts.Engine;

/// <summary>The physical state reported by the lifecycle authority, separate from whether evidence is current.</summary>
public enum VerifiedNetworkState
{
    Stopped,
    Sealed,
    Running,
}

public enum ProofAvailability
{
    Unknown,
    Current,
    Unavailable,
}

/// <summary>A safe received receipt, not a grant to perform a lifecycle operation.</summary>
public sealed record EngineLifecycleReceiptDto(
    VerifiedNetworkState State,
    long Generation,
    long FencingEpoch,
    DateTimeOffset ObservedAt);

/// <summary>Unknown and Unavailable carry no current receipt and do not mean Stopped.</summary>
public sealed record EngineLifecycleDto(
    ProofAvailability Proof,
    EngineLifecycleReceiptDto? Receipt,
    string? UnavailableReason);
