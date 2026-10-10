using SwitchBoard.Application.Contracts.Audit;
using SwitchBoard.Application.Contracts.Messaging;
using SwitchBoard.Domain.Shared.Access;
using SwitchBoard.Domain.Shared.Audit;

namespace SwitchBoard.Application.Contracts.Access;

/// <summary>Issues a new access token.</summary>
/// <param name="Lifetime">How long the token stays valid; <c>null</c> issues a token that never expires.</param>
public sealed record IssueAccessToken(string Name, AccessPermissions Permissions, TimeSpan? Lifetime, ActorDto Actor)
    : ICommand<IssuedAccessTokenDto>, IControlCommand
{
    ControlActionKind IControlCommand.ActionKind => ControlActionKind.IssueAccessToken;

    string IControlCommand.AuditTarget => Name;

    string? IControlCommand.AuditRequestedValue => Permissions.ToString();
}

/// <summary>Revokes an access token. It stops working at once.</summary>
public sealed record RevokeAccessToken(Guid TokenId, ActorDto Actor) : ICommand<AccessTokenDto>, IControlCommand
{
    ControlActionKind IControlCommand.ActionKind => ControlActionKind.RevokeAccessToken;

    string IControlCommand.AuditTarget => TokenId.ToString("N");

    string? IControlCommand.AuditRequestedValue => null;
}

/// <summary>Lists every access token, oldest first. Secrets are never stored, so none are returned.</summary>
public sealed record ListAccessTokens : IQuery<IReadOnlyList<AccessTokenDto>>;

/// <summary>
/// Resolves a presented bearer token to what it entitles its holder to. Anything that is not a currently valid
/// token fails the same way, without saying why.
/// </summary>
public sealed record AuthenticateAccessToken(string? BearerToken) : IQuery<AccessGrantDto>
{
    // SECURITY INVARIANT: this message carries a secret, so it never prints it. Anything that logs or formats
    // a message, including the bus's own diagnostics, sees only the redacted form.
    public override string ToString() => $"{nameof(AuthenticateAccessToken)} {{ BearerToken = [redacted] }}";
}
