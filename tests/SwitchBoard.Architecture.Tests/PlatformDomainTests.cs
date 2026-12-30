using SwitchBoard.Kernel;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Domain.Access;
using SwitchBoard.Platform.Domain.Audit;
using SwitchBoard.Platform.Domain.Preferences;

namespace SwitchBoard.Architecture.Tests;

public sealed class PlatformDomainTests
{
    private static readonly DateTimeOffset BaseUtc = new(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);
    private static readonly string ValidHexHash = new('a', AccessLimits.TokenHashHexLength);

    [Fact]
    public void AccessToken_Issue_CreatesUuidV7FromTimeProviderAndEmitsIssuedEvent()
    {
        var clock = new FixedTimeProvider(BaseUtc);
        var label = AccessTokenLabel.Create("  ci-observer  ").Value;
        var hash = AccessTokenHash.Create(ValidHexHash).Value;
        var expiresAt = BaseUtc.AddHours(2);

        var firstResult = AccessToken.Issue(label, hash, AccessPermission.Observe, expiresAt, clock);
        Assert.True(firstResult.IsSuccess);

        var (token, issuedEvent) = firstResult.Value;
        Assert.NotEqual(Guid.Empty, token.Id.Value);
        Assert.Equal(7, token.Id.Value.Version);
        Assert.Equal("ci-observer", token.Label.Value);
        Assert.Equal(hash, token.TokenHash);
        Assert.Equal(AccessPermission.Observe, token.Permission);
        Assert.Equal(BaseUtc, token.CreatedAtUtc);
        Assert.Equal(expiresAt, token.ExpiresAtUtc);
        Assert.Null(token.RevokedAtUtc);

        Assert.Equal(token.Id, issuedEvent.TokenId);
        Assert.Equal(token.Label, issuedEvent.Label);
        Assert.Equal(AccessPermission.Observe, issuedEvent.Permission);
        Assert.Equal(BaseUtc, issuedEvent.OccurredAtUtc);

        clock.Advance(TimeSpan.FromSeconds(1));
        var secondResult = AccessToken.Issue(label, hash, AccessPermission.Operate, expiresAtUtc: null, clock);
        Assert.True(secondResult.IsSuccess);
        var secondToken = secondResult.Value.Token;
        Assert.Equal(7, secondToken.Id.Value.Version);
        Assert.NotEqual(token.Id, secondToken.Id);
        Assert.True(string.CompareOrdinal(token.Id.ToString(), secondToken.Id.ToString()) < 0);
    }

    [Fact]
    public void AccessToken_Issue_RejectsExpirationAtOrBeforeNow()
    {
        var clock = new FixedTimeProvider(BaseUtc);
        var label = AccessTokenLabel.Create("short-lived").Value;
        var hash = AccessTokenHash.Create(ValidHexHash).Value;

        var atNow = AccessToken.Issue(label, hash, AccessPermission.Observe, BaseUtc, clock);
        Assert.True(atNow.IsFailure);
        Assert.IsType<InvalidValueError>(atNow.Error);

        var inPast = AccessToken.Issue(label, hash, AccessPermission.Observe, BaseUtc.AddSeconds(-1), clock);
        Assert.True(inPast.IsFailure);
        Assert.IsType<InvalidValueError>(inPast.Error);

        var unknownPermission = AccessToken.Issue(label, hash, (AccessPermission)999, BaseUtc.AddHours(1), clock);
        Assert.True(unknownPermission.IsFailure);
        Assert.IsType<InvalidValueError>(unknownPermission.Error);
    }

    [Fact]
    public void AccessToken_IsActiveAt_HonorsExpirationAndRevocation()
    {
        var clock = new FixedTimeProvider(BaseUtc);
        var label = AccessTokenLabel.Create("expiring-token").Value;
        var hash = AccessTokenHash.Create(ValidHexHash).Value;
        var expiresAt = BaseUtc.AddHours(1);

        var expiring = AccessToken.Issue(label, hash, AccessPermission.Operate, expiresAt, clock).Value.Token;
        Assert.True(expiring.IsActiveAt(BaseUtc));
        Assert.True(expiring.IsActiveAt(expiresAt.AddTicks(-1)));
        Assert.False(expiring.IsActiveAt(expiresAt));
        Assert.False(expiring.IsActiveAt(expiresAt.AddMinutes(5)));

        var nonExpiring = AccessToken.Issue(label, hash, AccessPermission.Administer, expiresAtUtc: null, clock).Value.Token;
        Assert.True(nonExpiring.IsActiveAt(BaseUtc.AddYears(10)));

        clock.Advance(TimeSpan.FromMinutes(10));
        Assert.True(nonExpiring.Revoke(clock).IsSuccess);
        Assert.False(nonExpiring.IsActiveAt(BaseUtc));
        Assert.False(nonExpiring.IsActiveAt(clock.GetUtcNow()));
    }

    [Fact]
    public void AccessToken_Revoke_SucceedsOnceAndRejectsDoubleRevokeWithConflict()
    {
        var clock = new FixedTimeProvider(BaseUtc);
        var label = AccessTokenLabel.Create("revoke-target").Value;
        var hash = AccessTokenHash.Create(ValidHexHash).Value;
        var token = AccessToken.Issue(label, hash, AccessPermission.Operate, BaseUtc.AddHours(1), clock).Value.Token;

        clock.Advance(TimeSpan.FromMinutes(5));
        var revokedAt = clock.GetUtcNow();
        var firstRevoke = token.Revoke(clock);
        Assert.True(firstRevoke.IsSuccess);
        Assert.Equal(token.Id, firstRevoke.Value.TokenId);
        Assert.Equal(revokedAt, firstRevoke.Value.OccurredAtUtc);
        Assert.Equal(revokedAt, token.RevokedAtUtc);

        clock.Advance(TimeSpan.FromMinutes(1));
        var secondRevoke = token.Revoke(clock);
        Assert.True(secondRevoke.IsFailure);
        var alreadyRevoked = Assert.IsType<TokenAlreadyRevokedError>(secondRevoke.Error);
        Assert.Equal(ErrorCode.Conflict, alreadyRevoked.Code);
        Assert.Equal(token.Id, alreadyRevoked.TokenId);
        Assert.Equal(revokedAt, token.RevokedAtUtc);
    }

    [Fact]
    public void AccessTokenHash_RedactsToStringAndRejectsMalformedDigests()
    {
        var created = AccessTokenHash.Create(ValidHexHash);
        Assert.True(created.IsSuccess);
        Assert.Equal(ValidHexHash, created.Value.Value);
        Assert.Equal("[REDACTED-TOKEN-HASH]", created.Value.ToString());
        Assert.DoesNotContain(ValidHexHash, created.Value.ToString(), StringComparison.Ordinal);

        string?[] invalidHashes =
        [
            null,
            string.Empty,
            "   ",
            new string('a', AccessLimits.TokenHashHexLength - 1),
            new string('a', AccessLimits.TokenHashHexLength + 1),
            new string('A', AccessLimits.TokenHashHexLength),
            new string('g', AccessLimits.TokenHashHexLength),
        ];

        foreach (var raw in invalidHashes)
        {
            var result = AccessTokenHash.Create(raw);
            Assert.True(result.IsFailure);
            Assert.IsType<InvalidValueError>(result.Error);
        }
    }

    [Fact]
    public void AccessTokenValueObjects_RejectInvalidIdsAndLabels()
    {
        Assert.True(AccessTokenId.Create(Guid.Empty).IsFailure);

        string?[] invalidLabels =
        [
            null,
            string.Empty,
            "   ",
            new string('x', AccessLimits.MaxLabelLength + 1),
            "bad\nlabel",
            "bad\tlabel",
        ];

        foreach (var raw in invalidLabels)
        {
            var result = AccessTokenLabel.Create(raw);
            Assert.True(result.IsFailure);
            Assert.IsType<InvalidValueError>(result.Error);
        }

        var maxValid = AccessTokenLabel.Create(new string('x', AccessLimits.MaxLabelLength));
        Assert.True(maxValid.IsSuccess);
    }

    [Fact]
    public void ControlAuditEntry_Record_CreatesUuidV7IdChainsDigestsAndVerifies()
    {
        var clock = new FixedTimeProvider(BaseUtc);

        var firstResult = ControlAuditEntry.Record(
            sequence: 1,
            actor: "local-operator",
            actionKind: ControlActionKind.AccessTokenIssued,
            target: "token:ci-observer",
            succeeded: true,
            previousDigest: AuditDigest.Genesis,
            clock: clock,
            detail: "Issued read-only observer token");
        Assert.True(firstResult.IsSuccess);

        var first = firstResult.Value;
        Assert.NotEqual(Guid.Empty, first.Id.Value);
        Assert.Equal(7, first.Id.Value.Version);
        Assert.Equal(1, first.Sequence);
        Assert.Equal(BaseUtc, first.OccurredAtUtc);
        Assert.Equal("local-operator", first.Actor);
        Assert.Equal(ControlActionKind.AccessTokenIssued, first.ActionKind);
        Assert.Equal("token:ci-observer", first.Target);
        Assert.True(first.Succeeded);
        Assert.Equal("Issued read-only observer token", first.Detail);
        Assert.Equal(AuditDigest.Genesis, first.PreviousDigest);
        Assert.NotEqual(AuditDigest.Genesis, first.EntryDigest);
        Assert.Equal(AuditLimits.DigestHexLength, first.EntryDigest.Value.Length);
        Assert.True(first.VerifyDigest());

        clock.Advance(TimeSpan.FromSeconds(5));
        var secondResult = ControlAuditEntry.Record(
            sequence: 2,
            actor: "token:admin",
            actionKind: ControlActionKind.EngineRestarted,
            target: "engine",
            succeeded: false,
            previousDigest: first.EntryDigest,
            clock: clock);
        Assert.True(secondResult.IsSuccess);

        var second = secondResult.Value;
        Assert.Equal(7, second.Id.Value.Version);
        Assert.True(string.CompareOrdinal(first.Id.ToString(), second.Id.ToString()) < 0);
        Assert.Equal(first.EntryDigest, second.PreviousDigest);
        Assert.NotEqual(first.EntryDigest, second.EntryDigest);
        Assert.Null(second.Detail);
        Assert.True(second.VerifyDigest());
    }

    [Theory]
    [InlineData(0L)]
    [InlineData(-1L)]
    public void ControlAuditEntry_Record_RejectsNonPositiveSequence(long sequence)
    {
        var clock = new FixedTimeProvider(BaseUtc);

        var result = ControlAuditEntry.Record(
            sequence,
            actor: "local-operator",
            actionKind: ControlActionKind.GuardUnsealed,
            target: "guard",
            succeeded: true,
            previousDigest: AuditDigest.Genesis,
            clock: clock);

        Assert.True(result.IsFailure);
        Assert.IsType<InvalidValueError>(result.Error);
    }

    [Fact]
    public void ControlAuditEntry_Record_EnforcesActorTargetDetailAndActionKindBounds()
    {
        var clock = new FixedTimeProvider(BaseUtc);

        Assert.True(ControlAuditEntry.Record(1, string.Empty, ControlActionKind.EngineStarted, "engine", true, AuditDigest.Genesis, clock).IsFailure);
        Assert.True(ControlAuditEntry.Record(1, "   ", ControlActionKind.EngineStarted, "engine", true, AuditDigest.Genesis, clock).IsFailure);
        Assert.True(ControlAuditEntry.Record(1, new string('a', AuditLimits.MaxActorLength + 1), ControlActionKind.EngineStarted, "engine", true, AuditDigest.Genesis, clock).IsFailure);

        Assert.True(ControlAuditEntry.Record(1, "local-operator", ControlActionKind.EngineStarted, string.Empty, true, AuditDigest.Genesis, clock).IsFailure);
        Assert.True(ControlAuditEntry.Record(1, "local-operator", ControlActionKind.EngineStarted, "   ", true, AuditDigest.Genesis, clock).IsFailure);
        Assert.True(ControlAuditEntry.Record(1, "local-operator", ControlActionKind.EngineStarted, new string('t', AuditLimits.MaxTargetLength + 1), true, AuditDigest.Genesis, clock).IsFailure);

        Assert.True(ControlAuditEntry.Record(1, "local-operator", ControlActionKind.EngineStarted, "engine", true, AuditDigest.Genesis, clock, new string('d', AuditLimits.MaxDetailLength + 1)).IsFailure);
        Assert.True(ControlAuditEntry.Record(1, "local-operator", (ControlActionKind)999, "engine", true, AuditDigest.Genesis, clock).IsFailure);

        Assert.True(ControlAuditEntryId.Create(Guid.Empty).IsFailure);
        Assert.True(AuditDigest.Create(new string('A', AuditLimits.DigestHexLength)).IsFailure);
        Assert.True(AuditDigest.Create(new string('0', AuditLimits.DigestHexLength - 1)).IsFailure);

        var boundaryResult = ControlAuditEntry.Record(
            sequence: 1,
            actor: new string('a', AuditLimits.MaxActorLength),
            actionKind: ControlActionKind.BaselineApproved,
            target: new string('t', AuditLimits.MaxTargetLength),
            succeeded: true,
            previousDigest: AuditDigest.Genesis,
            clock: clock,
            detail: new string('d', AuditLimits.MaxDetailLength));
        Assert.True(boundaryResult.IsSuccess);
        Assert.True(boundaryResult.Value.VerifyDigest());

        // M3: reject control characters, distinguish null vs empty detail, and detect sub-millisecond tick tampering.
        Assert.True(ControlAuditEntry.Record(1, "op\nforged", ControlActionKind.EngineStarted, "engine", true, AuditDigest.Genesis, clock).IsFailure);
        Assert.True(ControlAuditEntry.Record(1, "operator", ControlActionKind.EngineStarted, "eng\rine", true, AuditDigest.Genesis, clock).IsFailure);
        Assert.True(ControlAuditEntry.Record(1, "operator", ControlActionKind.EngineStarted, "engine", true, AuditDigest.Genesis, clock, "bad\0detail").IsFailure);

        var withNull = ControlAuditEntry.Record(1, "operator", ControlActionKind.EngineStarted, "engine", true, AuditDigest.Genesis, clock, detail: null).Value;
        var withEmpty = ControlAuditEntry.Rehydrate(withNull.Id, withNull.Sequence, withNull.OccurredAtUtc,
            withNull.Actor, withNull.ActionKind, withNull.Target, withNull.Succeeded, detail: string.Empty,
            withNull.PreviousDigest, withNull.EntryDigest).Value;
        Assert.False(withEmpty.VerifyDigest());

        var subMsTampered = ControlAuditEntry.Rehydrate(withNull.Id, withNull.Sequence, withNull.OccurredAtUtc.AddTicks(1),
            withNull.Actor, withNull.ActionKind, withNull.Target, withNull.Succeeded, withNull.Detail,
            withNull.PreviousDigest, withNull.EntryDigest).Value;
        Assert.False(subMsTampered.VerifyDigest());
    }

    [Theory]
    [InlineData("Local")]
    [InlineData("UTC")]
    [InlineData("Asia/Taipei")]
    [InlineData("America/Los_Angeles")]
    [InlineData("America/Argentina/Buenos_Aires")]
    [InlineData("Asia/Calcutta")]
    [InlineData("Europe/Kiev")]
    [InlineData("Etc/UTC")]
    public void DisplayTimeZone_AcceptsCanonicalValuesAndCldrLinks(string raw)
    {
        var result = DisplayTimeZone.Create(raw);
        Assert.True(result.IsSuccess, result.IsFailure ? result.Error.Message : null);
        Assert.Equal(raw, result.Value.Value);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("../UTC")]
    [InlineData("/etc/passwd")]
    [InlineData("Asia/../Taipei")]
    [InlineData("Pacific Standard Time")]
    [InlineData("local")]
    [InlineData("utc")]
    [InlineData("asia/taipei")]
    [InlineData("Asia/TAIPEI")]
    [InlineData("Mars/Olympus")]
    [InlineData("Asia/Taipei\n")]
    [InlineData("Asia/CAlcutta")]
    [InlineData("Europe/kIeV")]
    [InlineData("Etc/uTc")]
    [InlineData("US/eAsTeRn")]
    public void DisplayTimeZone_RejectsInvalidTraversalAndNonCanonicalValues(string? raw)
    {
        var result = DisplayTimeZone.Create(raw);
        Assert.True(result.IsFailure);
        var error = Assert.IsType<InvalidValueError>(result.Error);
        Assert.Equal("timeZone", error.Detail);
    }

    [Fact]
    public void DisplayTimeZone_RejectsOverlongValues()
    {
        var overlong = "America/" + new string('A', 60);
        var result = DisplayTimeZone.Create(overlong);
        Assert.True(result.IsFailure);
        Assert.IsType<InvalidValueError>(result.Error);
    }

    [Fact]
    public void UserPreferences_DefaultsToLocalAndUpdatesWithUtcTimestampAndEvent()
    {
        var clock = new FixedTimeProvider(BaseUtc);
        var preferences = UserPreferences.CreateDefault();
        Assert.Equal(DisplayTimeZone.Local, preferences.TimeZone);
        Assert.Null(preferences.UpdatedAtUtc);

        var offsetUpdated = UserPreferences.Rehydrate(DisplayTimeZone.Utc, BaseUtc.ToOffset(TimeSpan.FromHours(8)));
        Assert.True(offsetUpdated.IsFailure);
        Assert.IsType<InvalidValueError>(offsetUpdated.Error);

        var updated = preferences.UpdateTimeZone(DisplayTimeZone.Create("Asia/Taipei").Value, clock);
        Assert.True(updated.IsSuccess);
        Assert.Equal(DisplayTimeZone.Local, updated.Value.PreviousTimeZone);
        Assert.Equal("Asia/Taipei", updated.Value.CurrentTimeZone.Value);
        Assert.Equal(BaseUtc, updated.Value.OccurredAtUtc);
        Assert.Equal("Asia/Taipei", preferences.TimeZone.Value);
        Assert.Equal(BaseUtc, preferences.UpdatedAtUtc);
    }

    private sealed class FixedTimeProvider(DateTimeOffset utcNow) : TimeProvider
    {
        private DateTimeOffset _utcNow = utcNow;

        public override DateTimeOffset GetUtcNow() => _utcNow;

        public void Advance(TimeSpan delta) => _utcNow = _utcNow.Add(delta);
    }
}
