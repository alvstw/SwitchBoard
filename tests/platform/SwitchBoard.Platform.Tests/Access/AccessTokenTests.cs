using SwitchBoard.Kernel.Results;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Domain.Access;

namespace SwitchBoard.Platform.Tests.Access;

public sealed class AccessTokenTests
{
    private static readonly DateTimeOffset Now = new(2026, 10, 10, 8, 0, 0, TimeSpan.Zero);

    private static (AccessToken Token, AccessTokenSecret Secret) Issue(TimeSpan? lifetime = null)
    {
        var id = AccessTokenId.New(Now);
        var credential = AccessTokenCredential.Create(id);
        var token = AccessToken.Issue(
            id,
            AccessTokenName.Create("dashboard").Value,
            AccessPermissions.Observe,
            credential.Secret.ComputeDigest(),
            Now,
            lifetime);
        return (token.Value, credential.Secret);
    }

    private static CSharpFunctionalExtensions.Result<AccessToken, Error> TryIssue(
        AccessPermissions permissions = AccessPermissions.Observe,
        TimeSpan? lifetime = null) => AccessToken.Issue(
            AccessTokenId.New(Now),
            AccessTokenName.Create("dashboard").Value,
            permissions,
            AccessTokenSecret.Generate().ComputeDigest(),
            Now,
            lifetime);

    // The identity is the model's to make, from the clock it is handed, and never the store's to give: a UUID
    // of version 7, which carries that instant to the millisecond, so that tokens sort by when they were issued.
    [Fact]
    public void An_identity_is_a_version_7_uuid_made_from_the_instant_it_is_handed()
    {
        var earlier = AccessTokenId.New(Now);
        var later = AccessTokenId.New(Now.AddMilliseconds(1));

        Assert.Equal(7, earlier.Value.Version);
        Assert.Equal(Now.ToUnixTimeMilliseconds(), Convert.ToInt64(earlier.ToString()[..12], 16));
        Assert.NotEqual(earlier, AccessTokenId.New(Now));
        Assert.True(earlier.CompareTo(later) < 0);
        Assert.True(string.CompareOrdinal(earlier.ToString(), later.ToString()) < 0);
    }

    [Theory]
    [InlineData(AccessPermissions.None)]
    [InlineData((AccessPermissions)8)]
    [InlineData(AccessPermissions.Observe | (AccessPermissions)64)]
    public void Issue_refuses_a_token_without_a_known_permission(AccessPermissions permissions)
    {
        var issued = TryIssue(permissions);

        Assert.True(issued.IsFailure);
        Assert.IsType<InvalidValueError>(issued.Error);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void Issue_refuses_a_lifetime_that_is_not_positive(int days)
    {
        Assert.IsType<InvalidValueError>(TryIssue(lifetime: TimeSpan.FromDays(days)).Error);
    }

    [Fact]
    public void Issue_sets_the_expiry_from_the_lifetime_and_can_announce_itself()
    {
        var (token, _) = Issue(lifetime: TimeSpan.FromDays(90));

        Assert.Equal(Now.AddDays(90), token.ExpiresAt);
        Assert.Equal(AccessTokenStatus.Active, token.StatusAt(Now));
        Assert.Equal(
            new AccessTokenIssued(token.Id.Value, "dashboard", AccessPermissions.Observe, Now, Now.AddDays(90)),
            token.ToIssuedEvent());
    }

    [Fact]
    public void The_matching_secret_authenticates_an_active_token()
    {
        var (token, secret) = Issue();

        Assert.True(token.Authenticates(secret, Now));
    }

    [Fact]
    public void A_different_secret_does_not_authenticate()
    {
        var (token, _) = Issue();

        Assert.False(token.Authenticates(AccessTokenSecret.Generate(), Now));
    }

    [Fact]
    public void Revoking_yields_the_event_and_ends_authentication()
    {
        var (token, secret) = Issue();

        var revoked = token.Revoke(Now.AddMinutes(1));

        Assert.Equal(new AccessTokenRevoked(token.Id.Value, "dashboard", Now.AddMinutes(1)), revoked.Value);
        Assert.Equal(AccessTokenStatus.Revoked, token.StatusAt(Now.AddMinutes(1)));
        Assert.False(token.Authenticates(secret, Now.AddMinutes(1)));
    }

    [Fact]
    public void Revoking_twice_changes_nothing_and_yields_no_second_event()
    {
        var (token, _) = Issue();
        token.Revoke(Now.AddMinutes(1));

        var again = token.Revoke(Now.AddMinutes(5));

        Assert.True(again.HasNoValue);
        Assert.Equal(Now.AddMinutes(1), token.RevokedAt);
    }

    [Fact]
    public void A_token_stops_authenticating_at_the_instant_it_expires()
    {
        var (token, secret) = Issue(lifetime: TimeSpan.FromHours(1));

        Assert.True(token.Authenticates(secret, Now.AddHours(1).AddTicks(-1)));
        Assert.False(token.Authenticates(secret, Now.AddHours(1)));
        Assert.Equal(AccessTokenStatus.Expired, token.StatusAt(Now.AddHours(1)));
    }

    [Fact]
    public void Use_is_recorded_at_most_once_per_resolution()
    {
        var (token, _) = Issue();
        var almost = AccessToken.UseRecordResolution - TimeSpan.FromSeconds(1);

        Assert.True(token.IsUseRecordDue(Now));
        Assert.True(token.RecordUse(Now));
        Assert.False(token.IsUseRecordDue(Now + almost));
        Assert.False(token.RecordUse(Now + almost));
        Assert.True(token.RecordUse(Now + AccessToken.UseRecordResolution));
        Assert.Equal(Now + AccessToken.UseRecordResolution, token.LastUsedAt);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("line\nbreak")]
    public void A_name_must_be_printable_and_not_blank(string? name)
    {
        Assert.IsType<InvalidValueError>(AccessTokenName.Create(name).Error);
    }

    [Fact]
    public void A_name_is_trimmed_and_bounded()
    {
        Assert.Equal("ui", AccessTokenName.Create("  ui  ").Value.Value);
        Assert.True(AccessTokenName.Create(new string('a', AccessTokenConsts.MaxNameLength)).IsSuccess);
        Assert.True(AccessTokenName.Create(new string('a', AccessTokenConsts.MaxNameLength + 1)).IsFailure);
    }
}
