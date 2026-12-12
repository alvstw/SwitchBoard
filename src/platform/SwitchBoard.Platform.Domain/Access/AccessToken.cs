using SwitchBoard.Kernel;
using SwitchBoard.Platform.Contracts.Access;

namespace SwitchBoard.Platform.Domain.Access;

/// <summary>
/// UUIDv7 identity of an <see cref="AccessToken"/> aggregate.
/// </summary>
public readonly record struct AccessTokenId
{
    public Guid Value { get; }

    private AccessTokenId(Guid value) => Value = value;

    public static AccessTokenId New(TimeProvider clock) => new(EntityId.NewGuidV7(clock));

    public static Result<AccessTokenId> Create(Guid value) =>
        value == Guid.Empty
            ? new InvalidValueError("AccessTokenId must not be empty.", nameof(value))
            : new AccessTokenId(value);

    public override string ToString() => Value.ToString("D");
}

/// <summary>
/// Constrained human label for an access token.
/// </summary>
public sealed record AccessTokenLabel
{
    public string Value { get; }

    private AccessTokenLabel(string value) => Value = value;

    public static Result<AccessTokenLabel> Create(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return new InvalidValueError("Access token label must not be empty.", nameof(raw));
        }

        var trimmed = raw.Trim();
        if (trimmed.Length > AccessLimits.MaxLabelLength)
        {
            return new InvalidValueError($"Access token label exceeds {AccessLimits.MaxLabelLength} characters.", nameof(raw));
        }

        foreach (var ch in trimmed)
        {
            if (char.IsControl(ch))
            {
                return new InvalidValueError("Access token label contains disallowed control characters.", nameof(raw));
            }
        }

        return new AccessTokenLabel(trimmed);
    }

    public override string ToString() => Value;
}

/// <summary>
/// Lowercase SHA-256 hex digest of a token secret. Secret plaintext is never stored in the aggregate.
/// </summary>
// SECURITY INVARIANT: INV-SECRETS-ISOLATED
// AccessToken holds only the SHA-256 digest of a bearer token and redacts its ToString().
public sealed record AccessTokenHash
{
    public string Value { get; }

    private AccessTokenHash(string value) => Value = value;

    public static Result<AccessTokenHash> Create(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw) || raw.Length != AccessLimits.TokenHashHexLength)
        {
            return new InvalidValueError("Access token hash must be 64 lowercase hexadecimal characters.", nameof(raw));
        }

        foreach (var ch in raw)
        {
            if (ch is not ((>= '0' and <= '9') or (>= 'a' and <= 'f')))
            {
                return new InvalidValueError("Access token hash must be lowercase hexadecimal.", nameof(raw));
            }
        }

        return new AccessTokenHash(raw);
    }

    public override string ToString() => "[REDACTED-TOKEN-HASH]";
}

public sealed record TokenAlreadyRevokedError(AccessTokenId TokenId)
    : Error(ErrorCode.Conflict, $"Access token '{TokenId}' has already been revoked.");

public sealed record TokenExpiredError(AccessTokenId TokenId)
    : Error(ErrorCode.Unauthorized, $"Access token '{TokenId}' has expired.");

public sealed record AccessTokenIssuedEvent(
    AccessTokenId TokenId,
    AccessTokenLabel Label,
    AccessPermission Permission,
    DateTimeOffset OccurredAtUtc)
    : DomainEvent(OccurredAtUtc);

public sealed record AccessTokenRevokedEvent(
    AccessTokenId TokenId,
    DateTimeOffset OccurredAtUtc)
    : DomainEvent(OccurredAtUtc);

/// <summary>
/// Aggregate root governing issuance, validity, and revocation of an API access token.
/// </summary>
public sealed class AccessToken
{
    public AccessTokenId Id { get; }

    public AccessTokenLabel Label { get; }

    public AccessTokenHash TokenHash { get; }

    public AccessPermission Permission { get; }

    public DateTimeOffset CreatedAtUtc { get; }

    public DateTimeOffset? ExpiresAtUtc { get; }

    public DateTimeOffset? RevokedAtUtc { get; private set; }

    private AccessToken(
        AccessTokenId id,
        AccessTokenLabel label,
        AccessTokenHash tokenHash,
        AccessPermission permission,
        DateTimeOffset createdAtUtc,
        DateTimeOffset? expiresAtUtc,
        DateTimeOffset? revokedAtUtc)
    {
        Id = id;
        Label = label;
        TokenHash = tokenHash;
        Permission = permission;
        CreatedAtUtc = createdAtUtc;
        ExpiresAtUtc = expiresAtUtc;
        RevokedAtUtc = revokedAtUtc;
    }

    public static Result<(AccessToken Token, AccessTokenIssuedEvent Event)> Issue(
        AccessTokenLabel label,
        AccessTokenHash tokenHash,
        AccessPermission permission,
        DateTimeOffset? expiresAtUtc,
        TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(label);
        ArgumentNullException.ThrowIfNull(tokenHash);
        ArgumentNullException.ThrowIfNull(clock);

        if (!Enum.IsDefined(permission))
        {
            return new InvalidValueError("Unknown access permission.", nameof(permission));
        }

        var now = clock.GetUtcNow();
        if (expiresAtUtc.HasValue && expiresAtUtc.Value <= now)
        {
            return new InvalidValueError("Access token expiration must be in the future.", nameof(expiresAtUtc));
        }

        var id = AccessTokenId.New(clock);
        var token = new AccessToken(id, label, tokenHash, permission, now, expiresAtUtc, revokedAtUtc: null);
        return (token, new AccessTokenIssuedEvent(id, label, permission, now));
    }

    public static AccessToken Rehydrate(
        AccessTokenId id,
        AccessTokenLabel label,
        AccessTokenHash tokenHash,
        AccessPermission permission,
        DateTimeOffset createdAtUtc,
        DateTimeOffset? expiresAtUtc,
        DateTimeOffset? revokedAtUtc) =>
        new(id, label, tokenHash, permission, createdAtUtc, expiresAtUtc, revokedAtUtc);

    public bool IsActiveAt(DateTimeOffset atUtc) =>
        RevokedAtUtc is null && (!ExpiresAtUtc.HasValue || ExpiresAtUtc.Value > atUtc);

    public Result<AccessTokenRevokedEvent> Revoke(TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(clock);
        if (RevokedAtUtc.HasValue)
        {
            return new TokenAlreadyRevokedError(Id);
        }

        var now = clock.GetUtcNow();
        RevokedAtUtc = now;
        return new AccessTokenRevokedEvent(Id, now);
    }
}
