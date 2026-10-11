using SwitchBoard.Network.Contracts.Engine;

namespace SwitchBoard.Network.Domain.Engine;

/// <param name="Address">Where the gateway listens while open, for example <c>http://127.0.0.1:9090</c>.</param>
public sealed record EngineUiStatus(EngineUiState State, string? Address, DateTimeOffset? ExpiresAt)
{
    public static EngineUiStatus Closed { get; } = new(EngineUiState.Closed, null, null);
}
