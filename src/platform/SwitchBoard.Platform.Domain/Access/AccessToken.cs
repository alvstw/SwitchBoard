using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Domain;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Platform.Contracts.Access;

namespace SwitchBoard.Platform.Domain.Access;

/// <summary>
/// A revocable, expiring grant of permissions to whoever holds its secret. The aggregate keeps only a digest of
/// the secret, so reading the store never yields a usable token.
/// </summary>
public sealed class AccessToken : AggregateRoot<AccessTokenId>
{
    /// <summary>
    /// How precisely "last used" is tracked. Coarse on purpose: authenticating must not cause a write on every
    /// request.
    /// </summary>
    public static readonly TimeSpan UseRecordResolution = TimeSpan.FromMinutes(5);

    private const AccessPermissions KnownPermissions =
        AccessPermissions.Observe | AccessPermissions.Control | AccessPermissions.Administer;

    private AccessToken()
    {
    }

    private AccessToken(
        AccessTokenId id,
        AccessTokenName name,
        AccessPermissions permissions,
        SecretDigest secretDigest,
        DateTimeOffset issuedAt,
        DateTimeOffset? expiresAt)
        : base(id)
    {
        Name = name;
        Permissions = permissions;
        SecretDigest = secretDigest;
        IssuedAt = issuedAt;
        ExpiresAt = expiresAt;
    }

    public AccessTokenName Name { get; private set; } = null!;

    public AccessPermissions Permissions { get; private set; }

    public SecretDigest SecretDigest { get; private set; } = null!;

    public DateTimeOffset IssuedAt { get; private set; }

    public DateTimeOffset? ExpiresAt { get; private set; }

    public DateTimeOffset? RevokedAt { get; private set; }

    public DateTimeOffset? LastUsedAt { get; private set; }

    public static Result<AccessToken, Error> Issue(
        AccessTokenId id,
        AccessTokenName name,
        AccessPermissions permissions,
        SecretDigest secretDigest,
        DateTimeOffset now,
        TimeSpan? lifetime)
    {
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(secretDigest);

        if (permissions == AccessPermissions.None || (permissions & ~KnownPermissions) != 0)
        {
            return new InvalidValueError("An access token must grant at least one known permission.");
        }

        if (lifetime is { } requested && requested <= TimeSpan.Zero)
        {
            return new InvalidValueError("An access token lifetime must be positive.");
        }

        return new AccessToken(id, name, permissions, secretDigest, now, lifetime is null ? null : now + lifetime);
    }

    /// <summary>The fact that this token was issued, for publication once it has been stored.</summary>
    public AccessTokenIssued ToIssuedEvent() => new(Id.Value, Name.Value, Permissions, IssuedAt, ExpiresAt);

    public AccessTokenStatus StatusAt(DateTimeOffset now)
    {
        if (RevokedAt is not null)
        {
            return AccessTokenStatus.Revoked;
        }

        return ExpiresAt is { } expiry && expiry <= now ? AccessTokenStatus.Expired : AccessTokenStatus.Active;
    }

    /// <summary>
    /// The instant the token stopped being valid: when it was revoked, or when it expired, whichever came
    /// first. Nothing while it is still valid. An expiry that has not come yet is not one.
    /// </summary>
    public DateTimeOffset? DeadSince(DateTimeOffset now) => DeadSince(ExpiresAt, RevokedAt, now);

    /// <summary>
    /// The same judgement from a token's two ends alone, for where nothing else of a token is known: the
    /// store's upkeep reads these two instants of every token, and not the tokens.
    /// </summary>
    public static DateTimeOffset? DeadSince(DateTimeOffset? expiresAt, DateTimeOffset? revokedAt, DateTimeOffset now)
    {
        DateTimeOffset? expired = expiresAt is { } expiry && expiry <= now ? expiry : null;
        return revokedAt is { } revoked && (expired is not { } passed || revoked < passed) ? revoked : expired;
    }

    /// <summary>Decides whether the presented secret may act as this token at the given instant.</summary>
    public bool Authenticates(AccessTokenSecret presented, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(presented);

        // SECURITY INVARIANT: the digest is always compared, even for a revoked or expired token, so the time a
        // refusal takes does not reveal the token's status to someone guessing secrets.
        var secretMatches = SecretDigest.Equals(presented.ComputeDigest());
        return secretMatches && StatusAt(now) == AccessTokenStatus.Active;
    }

    /// <summary>
    /// Revokes the token. Revocation is permanent and keeps its first instant, so revoking again changes nothing
    /// and yields no event.
    /// </summary>
    public Maybe<AccessTokenRevoked> Revoke(DateTimeOffset now)
    {
        if (RevokedAt is not null)
        {
            return Maybe<AccessTokenRevoked>.None;
        }

        RevokedAt = now;
        return new AccessTokenRevoked(Id.Value, Name.Value, now);
    }

    /// <summary>Whether enough time has passed since the recorded use for a new one to be worth storing.</summary>
    public bool IsUseRecordDue(DateTimeOffset now) =>
        LastUsedAt is not { } last || now - last >= UseRecordResolution;

    /// <summary>
    /// Notes that the token was used. Returns <c>true</c> only when the stored instant moved, which happens at
    /// most once per <see cref="UseRecordResolution"/>.
    /// </summary>
    public bool RecordUse(DateTimeOffset now)
    {
        if (!IsUseRecordDue(now))
        {
            return false;
        }

        LastUsedAt = now;
        return true;
    }
}
