using SwitchBoard.Domain.Shared.Engine;

namespace SwitchBoard.Application.Contracts.Engine;

/// <param name="Address">What to enter as the backend in the engine UI, while it is open.</param>
/// <param name="Url">Where to open the engine UI in a browser, while it is open.</param>
public sealed record EngineUiDto(EngineUiState State, string? Address, string? Url, DateTimeOffset? ExpiresAt);

/// <param name="Secret">What to enter as the secret in the engine UI. Returned only here; valid until it closes.</param>
public sealed record EngineUiGrantDto(EngineUiDto EngineUi, string Secret)
{
    // SECURITY INVARIANT: the response to opening the engine UI carries its secret, so it never prints it.
    public override string ToString() => $"{nameof(EngineUiGrantDto)} {{ EngineUi = {EngineUi}, Secret = [redacted] }}";
}
