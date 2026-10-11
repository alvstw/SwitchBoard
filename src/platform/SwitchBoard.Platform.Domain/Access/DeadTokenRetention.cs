using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Platform.Contracts.Access;

namespace SwitchBoard.Platform.Domain.Access;

/// <summary>
/// How long an access token is kept after it stopped being valid: long enough to answer which token that was.
/// The audit trail keeps a token's id and name in each of its entries, so removing the token orphans nothing.
/// </summary>
public sealed record DeadTokenRetention
{
    private DeadTokenRetention(TimeSpan period) => Period = period;

    /// <summary>What holds when no setting says otherwise: ninety days.</summary>
    public static DeadTokenRetention Default { get; } = new(TimeSpan.FromDays(AccessTokenConsts.DefaultDeadRetentionDays));

    /// <summary>How long a token is kept after the instant it expired or was revoked.</summary>
    public TimeSpan Period { get; }

    public static Result<DeadTokenRetention, Error> Create(int days)
    {
        if (days is < AccessTokenConsts.LowestDeadRetentionDays or > AccessTokenConsts.HighestDeadRetentionDays)
        {
            return new InvalidValueError(
                $"An access token is kept for between {AccessTokenConsts.LowestDeadRetentionDays} and {AccessTokenConsts.HighestDeadRetentionDays} days after it expired or was revoked; {days} was given.");
        }

        return new DeadTokenRetention(TimeSpan.FromDays(days));
    }

    /// <summary>
    /// Decides whether a token goes: it stopped being valid longer ago than the period. A token that is still
    /// valid never goes, however old it is, and one that died exactly a period ago is kept: in doubt, a token
    /// is kept.
    /// </summary>
    public bool Removes(AccessToken token, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(token);

        return Removes(token.DeadSince(now), now);
    }

    /// <summary>
    /// Decides the same from the instant a token died, as <see cref="AccessToken.DeadSince(DateTimeOffset)"/>
    /// gives it: nothing for a token that is still valid.
    /// </summary>
    // SECURITY INVARIANT: a token that is still valid is never removed. Only a token that has an instant at
    // which it stopped being valid can go, and only when that instant is further back than the period.
    public bool Removes(DateTimeOffset? deadSince, DateTimeOffset now) => deadSince is { } died && died < now - Period;
}
