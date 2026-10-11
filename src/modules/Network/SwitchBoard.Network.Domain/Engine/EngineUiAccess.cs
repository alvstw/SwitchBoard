using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Contracts.Engine;

namespace SwitchBoard.Network.Domain.Engine;

/// <summary>
/// A decision to let a browser use the engine's own web UI for a limited time. The engine UI is a full
/// client of the engine's controller, so access to it is never standing: it is opened deliberately, by someone
/// allowed to, with a fresh secret, and it ends by itself.
/// </summary>
public sealed class EngineUiAccess
{
    private EngineUiAccess(EngineUiSecret secret, DateTimeOffset openedAt, DateTimeOffset expiresAt)
    {
        Secret = secret;
        OpenedAt = openedAt;
        ExpiresAt = expiresAt;
    }

    public EngineUiSecret Secret { get; }

    public DateTimeOffset OpenedAt { get; }

    public DateTimeOffset ExpiresAt { get; }

    /// <summary>Grants access from <paramref name="now"/> for the requested time, or the default when none is given.</summary>
    public static Result<EngineUiAccess, Error> Grant(DateTimeOffset now, TimeSpan? lifetime)
    {
        var requested = lifetime ?? TimeSpan.FromMinutes(EngineUiConsts.DefaultLifetimeMinutes);
        if (requested <= TimeSpan.Zero || requested > TimeSpan.FromMinutes(EngineUiConsts.MaxLifetimeMinutes))
        {
            return new InvalidValueError(
                $"The engine UI can be opened for between 1 and {EngineUiConsts.MaxLifetimeMinutes} minutes.");
        }

        return new EngineUiAccess(EngineUiSecret.Generate(), now, now + requested);
    }

    public bool IsOpenAt(DateTimeOffset now) => now < ExpiresAt;

    /// <summary>Whether the presented secret admits a request at the given instant.</summary>
    public bool Admits(string? presentedSecret, DateTimeOffset now)
    {
        // The secret is always compared, so an expired grant refuses in the same time as a wrong secret.
        var matches = Secret.Matches(presentedSecret);
        return matches && IsOpenAt(now);
    }
}
