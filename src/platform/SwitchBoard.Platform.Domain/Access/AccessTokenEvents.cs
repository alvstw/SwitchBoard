using SwitchBoard.Platform.Contracts.Access;

namespace SwitchBoard.Platform.Domain.Access;

// Domain events of the Access context. They are facts: past tense, immutable, and free of secrets. They carry
// plain values rather than value objects so they can cross a queue or be stored without translation.

/// <summary>A new access token exists.</summary>
public sealed record AccessTokenIssued(
    Guid TokenId,
    string Name,
    AccessPermissions Permissions,
    DateTimeOffset IssuedAt,
    DateTimeOffset? ExpiresAt);

/// <summary>An access token stopped being valid by decision, ahead of any expiry.</summary>
public sealed record AccessTokenRevoked(Guid TokenId, string Name, DateTimeOffset RevokedAt);

/// <summary>An access token authenticated a request and its "last used" instant is due for an update.</summary>
public sealed record AccessTokenUsed(Guid TokenId, DateTimeOffset UsedAt);
