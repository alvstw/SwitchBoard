using SwitchBoard.Kernel.Results;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Domain.Access;

namespace SwitchBoard.Platform.Tests.Access;

public sealed class DeadTokenRetentionTests
{
    private static readonly DateTimeOffset Issued = new(2026, 10, 10, 8, 0, 0, TimeSpan.Zero);
    private static readonly TimeSpan Kept = TimeSpan.FromDays(AccessTokenConsts.DefaultDeadRetentionDays);
    private static readonly TimeSpan Instant = TimeSpan.FromTicks(1);

    private static AccessToken Token(TimeSpan? lifetime = null) => AccessToken.Issue(
        AccessTokenId.New(Issued),
        AccessTokenName.Create("dashboard").Value,
        AccessPermissions.Observe,
        AccessTokenSecret.Generate().ComputeDigest(),
        Issued,
        lifetime).Value;

    private static AccessToken Revoked(DateTimeOffset at, TimeSpan? lifetime = null)
    {
        var token = Token(lifetime);
        Assert.True(token.Revoke(at).HasValue);
        return token;
    }

    // The value the owner agreed to, and the range a setting may choose from. A change to one is a decision.
    [Fact]
    public void Unless_a_setting_says_otherwise_a_dead_token_is_kept_for_ninety_days()
    {
        Assert.Equal(90, AccessTokenConsts.DefaultDeadRetentionDays);
        Assert.Equal((1, 365), (AccessTokenConsts.LowestDeadRetentionDays, AccessTokenConsts.HighestDeadRetentionDays));

        Assert.Equal(TimeSpan.FromDays(90), DeadTokenRetention.Default.Period);
        Assert.Equal(DeadTokenRetention.Default, DeadTokenRetention.Create(AccessTokenConsts.DefaultDeadRetentionDays).Value);
    }

    [Theory]
    [InlineData(1, true)]
    [InlineData(90, true)]
    [InlineData(365, true)]
    [InlineData(0, false)]
    [InlineData(-1, false)]
    [InlineData(366, false)]
    [InlineData(int.MaxValue, false)]
    public void The_period_is_between_a_day_and_a_year(int days, bool valid)
    {
        var created = DeadTokenRetention.Create(days);

        Assert.Equal(valid, created.IsSuccess);
        if (valid)
        {
            Assert.Equal(TimeSpan.FromDays(days), created.Value.Period);
        }
        else
        {
            Assert.IsType<InvalidValueError>(created.Error);
            Assert.Contains($"between 1 and 365 days after it expired or was revoked; {days} was given", created.Error.Message, StringComparison.Ordinal);
        }
    }

    // SECURITY INVARIANT: a token that is still valid is never removed, however old it is and however long it
    // was left unused. Only a token that no longer opens anything goes.
    [Theory]
    [InlineData(1)]
    [InlineData(91)]
    [InlineData(3650)]
    [InlineData(36500)]
    public void A_token_that_never_expires_and_was_not_revoked_never_goes(int daysLater)
    {
        var token = Token();
        var now = Issued.AddDays(daysLater);

        Assert.Null(token.DeadSince(now));
        Assert.Equal(AccessTokenStatus.Active, token.StatusAt(now));
        Assert.False(DeadTokenRetention.Default.Removes(token, now));
        Assert.False(DeadTokenRetention.Create(AccessTokenConsts.LowestDeadRetentionDays).Value.Removes(token, now));
    }

    [Fact]
    public void A_token_that_is_still_valid_is_never_touched_however_old_it_is()
    {
        var token = Token(lifetime: TimeSpan.FromDays(3650));
        var lastValidInstant = Issued.AddDays(3650) - Instant;

        Assert.Null(token.DeadSince(lastValidInstant));
        Assert.False(DeadTokenRetention.Default.Removes(token, lastValidInstant));
    }

    [Fact]
    public void An_expired_token_is_dead_from_the_instant_it_expired()
    {
        var token = Token(lifetime: TimeSpan.FromDays(30));
        var expiry = Issued.AddDays(30);

        Assert.Null(token.DeadSince(expiry - Instant));
        Assert.Equal(expiry, token.DeadSince(expiry));
        Assert.Equal(expiry, token.DeadSince(expiry.AddYears(5)));
    }

    // Exactly at the limit, a token is kept: it goes when it has been dead for longer than the period.
    [Fact]
    public void An_expired_token_goes_once_it_has_been_dead_for_longer_than_the_period()
    {
        var token = Token(lifetime: TimeSpan.FromDays(30));
        var expiry = Issued.AddDays(30);

        Assert.False(DeadTokenRetention.Default.Removes(token, expiry));
        Assert.False(DeadTokenRetention.Default.Removes(token, expiry + Kept - Instant));
        Assert.False(DeadTokenRetention.Default.Removes(token, expiry + Kept));
        Assert.True(DeadTokenRetention.Default.Removes(token, expiry + Kept + Instant));
        Assert.True(DeadTokenRetention.Default.Removes(token, expiry.AddYears(5)));
    }

    [Fact]
    public void A_revoked_token_inside_the_window_is_kept_and_one_outside_it_goes()
    {
        var revokedAt = Issued.AddDays(3);
        var token = Revoked(revokedAt);

        Assert.Equal(revokedAt, token.DeadSince(revokedAt));
        Assert.False(DeadTokenRetention.Default.Removes(token, revokedAt));
        Assert.False(DeadTokenRetention.Default.Removes(token, revokedAt + Kept - Instant));
        Assert.False(DeadTokenRetention.Default.Removes(token, revokedAt + Kept));
        Assert.True(DeadTokenRetention.Default.Removes(token, revokedAt + Kept + Instant));
    }

    // "After the instant the token expired or was revoked": whichever made it stop working, which is the first.
    [Fact]
    public void A_token_that_was_revoked_and_also_expired_is_dead_from_whichever_came_first()
    {
        var revokedFirst = Revoked(Issued.AddDays(10), lifetime: TimeSpan.FromDays(30));
        var expiredFirst = Revoked(Issued.AddDays(50), lifetime: TimeSpan.FromDays(30));
        var later = Issued.AddDays(60);

        Assert.Equal(Issued.AddDays(10), revokedFirst.DeadSince(later));
        Assert.Equal(Issued.AddDays(30), expiredFirst.DeadSince(later));

        // And an expiry that has not come yet is not what a revoked token died of.
        Assert.Equal(Issued.AddDays(10), revokedFirst.DeadSince(Issued.AddDays(20)));

        Assert.False(DeadTokenRetention.Default.Removes(expiredFirst, Issued.AddDays(30) + Kept));
        Assert.True(DeadTokenRetention.Default.Removes(expiredFirst, Issued.AddDays(30) + Kept + Instant));
    }

    // The store's upkeep knows a token by its two ends alone: it reads those of every token, and not the
    // tokens. What it is told of such a token is what the token itself would have said.
    [Fact]
    public void A_token_known_only_by_its_expiry_and_its_revocation_is_judged_as_the_token_is()
    {
        AccessToken[] tokens =
        [
            Token(),
            Token(lifetime: TimeSpan.FromDays(30)),
            Revoked(Issued.AddDays(10)),
            Revoked(Issued.AddDays(10), lifetime: TimeSpan.FromDays(30)),
            Revoked(Issued.AddDays(50), lifetime: TimeSpan.FromDays(30)),
        ];
        DateTimeOffset[] instants = [Issued, Issued.AddDays(10), Issued.AddDays(30), Issued.AddDays(30) + Kept, Issued.AddDays(30) + Kept + Instant, Issued.AddYears(9)];

        Assert.All(tokens, token => Assert.All(instants, now =>
        {
            Assert.Equal(token.DeadSince(now), AccessToken.DeadSince(token.ExpiresAt, token.RevokedAt, now));
            Assert.Equal(
                DeadTokenRetention.Default.Removes(token, now),
                DeadTokenRetention.Default.Removes(AccessToken.DeadSince(token.ExpiresAt, token.RevokedAt, now), now));
        }));

        // A token of which nothing says that it died never goes.
        Assert.Null(AccessToken.DeadSince(expiresAt: null, revokedAt: null, Issued.AddYears(50)));
        Assert.False(DeadTokenRetention.Default.Removes(deadSince: null, Issued.AddYears(50)));
    }

    [Fact]
    public void A_shorter_period_takes_a_dead_token_sooner_and_a_longer_one_later()
    {
        var token = Revoked(Issued);
        var aDay = DeadTokenRetention.Create(1).Value;
        var aYear = DeadTokenRetention.Create(365).Value;

        Assert.True(aDay.Removes(token, Issued.AddDays(1) + Instant));
        Assert.False(aYear.Removes(token, Issued.AddDays(365)));
        Assert.True(aYear.Removes(token, Issued.AddDays(365) + Instant));
    }
}
