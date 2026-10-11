using CSharpFunctionalExtensions;
using Microsoft.Extensions.Time.Testing;
using SwitchBoard.Platform.Tests.Fakes;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Platform.Application.Access;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Domain.Access;
using Wolverine;

namespace SwitchBoard.Platform.Tests.Access;

public sealed class AccessHandlerTests
{
    private static readonly ActorDto Operator = new(ActorKind.LocalOperator, null, "operator");

    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 10, 10, 8, 0, 0, TimeSpan.Zero));
    private readonly InMemoryAccessTokenRepository _tokens = new();
    private readonly InMemoryControlAuditRepository _audit = new();
    private readonly ControlPipeline _pipeline;

    public AccessHandlerTests() => _pipeline = new ControlPipeline(_audit, _time);

    private Task<(Result<IssuedAccessTokenDto, Error> Result, OutgoingMessages Events)> IssueAsync(
        AccessPermissions permissions = AccessPermissions.Observe,
        TimeSpan? lifetime = null,
        string name = "dashboard")
    {
        var command = new IssueAccessToken(name, permissions, lifetime, Operator);
        return _pipeline.RunAsync(command, trace => IssueAccessTokenHandler.Handle(command, trace, _tokens, _time, CancellationToken.None));
    }

    private Task<(Result<AccessTokenDto, Error> Result, OutgoingMessages Events)> RevokeAsync(Guid tokenId)
    {
        var command = new RevokeAccessToken(tokenId, Operator);
        return _pipeline.RunAsync(command, trace => RevokeAccessTokenHandler.Handle(command, trace, _tokens, _time, CancellationToken.None));
    }

    private Task<(Result<AccessGrantDto, Error> Result, OutgoingMessages Events)> AuthenticateAsync(string? bearerToken) =>
        AuthenticateAccessTokenHandler.Handle(new AuthenticateAccessToken(bearerToken), _tokens, _time, CancellationToken.None);

    [Fact]
    public async Task An_issued_token_authenticates_with_its_permissions()
    {
        var (issued, _) = await IssueAsync(AccessPermissions.Observe | AccessPermissions.Control);

        var (grant, _) = await AuthenticateAsync(issued.Value.BearerToken);

        Assert.Equal(issued.Value.Token.Id, grant.Value.TokenId);
        Assert.Equal("dashboard", grant.Value.Name);
        Assert.Equal(AccessPermissions.Observe | AccessPermissions.Control, grant.Value.Permissions);
    }

    // The handler makes the token's identity from the clock it is handed, and so does the audit of it: neither
    // is left for the store to give, and both carry the instant to the millisecond.
    [Fact]
    public async Task The_token_and_its_audit_entry_are_identified_from_the_clock_the_handlers_are_handed()
    {
        _time.Advance(TimeSpan.FromMilliseconds(4_321));
        var now = _time.GetUtcNow().ToUnixTimeMilliseconds();

        var (issued, _) = await IssueAsync();

        var entry = Assert.Single(_audit.Entries);
        Assert.Equal((7, 7), (issued.Value.Token.Id.Version, entry.Id.Value.Version));
        Assert.Equal(now, Convert.ToInt64(issued.Value.Token.Id.ToString("N")[..12], 16));
        Assert.Equal(now, Convert.ToInt64(entry.Id.ToString()[..12], 16));
        Assert.NotEqual(issued.Value.Token.Id, entry.Id.Value);
    }

    [Fact]
    public async Task Issuing_announces_the_token_and_is_audited_without_the_secret()
    {
        var (issued, events) = await IssueAsync(AccessPermissions.Control, TimeSpan.FromDays(90));

        var announced = Assert.IsType<AccessTokenIssued>(Assert.Single(events));
        Assert.Equal(issued.Value.Token.Id, announced.TokenId);
        Assert.Equal(AccessPermissions.Control, announced.Permissions);
        Assert.Equal(_time.GetUtcNow().AddDays(90), announced.ExpiresAt);

        var entry = Assert.Single(_audit.Entries);
        Assert.Equal(ControlActionKind.IssueAccessToken, entry.Action);
        Assert.Equal(ControlOutcome.Succeeded, entry.Outcome);
        Assert.Equal(ActorKind.LocalOperator, entry.ActorKind);
        Assert.Equal("operator", entry.ActorName);
        Assert.Equal("dashboard", entry.Target);
        Assert.Equal("Control", entry.RequestedValue);

        var secret = issued.Value.BearerToken[36..];
        Assert.DoesNotContain(secret, $"{entry.Target}{entry.RequestedValue}{entry.PreviousValue}{entry.Reason}{announced}", StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_refused_issue_is_a_failure_that_stores_and_announces_nothing_but_is_audited()
    {
        var (blankName, blankNameEvents) = await IssueAsync(name: "   ");
        var (noPermission, noPermissionEvents) = await IssueAsync(AccessPermissions.None);

        Assert.IsType<InvalidValueError>(blankName.Error);
        Assert.IsType<InvalidValueError>(noPermission.Error);
        Assert.Empty(blankNameEvents);
        Assert.Empty(noPermissionEvents);
        Assert.Empty(_tokens.Tokens);
        Assert.Equal(2, _audit.Entries.Count);
        Assert.All(_audit.Entries, entry =>
        {
            Assert.Equal(ControlOutcome.Rejected, entry.Outcome);
            Assert.False(string.IsNullOrWhiteSpace(entry.Reason));
        });
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("Bearer something")]
    [InlineData("sb_00000000000000000000000000000000_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    [InlineData("sb_0192f0c1a2b37c4d8e5f60718293a4b5_!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!")]
    public async Task Text_that_is_not_a_token_is_unauthenticated(string? presented)
    {
        await IssueAsync();

        var (grant, events) = await AuthenticateAsync(presented);

        Assert.Equal(new UnauthenticatedError(), grant.Error);
        Assert.Empty(events);
    }

    // SECURITY INVARIANT: every refusal is the same error, whatever the cause.
    [Fact]
    public async Task Every_way_of_being_refused_looks_the_same()
    {
        var first = (await IssueAsync()).Result.Value;
        var second = (await IssueAsync()).Result.Value;
        var expiring = (await IssueAsync(lifetime: TimeSpan.FromHours(1))).Result.Value;
        var revoked = (await IssueAsync()).Result.Value;
        await RevokeAsync(revoked.Token.Id);
        _time.Advance(TimeSpan.FromHours(1));

        string?[] refused =
        [
            "garbage",
            first.BearerToken[..36] + second.BearerToken[36..],
            expiring.BearerToken,
            revoked.BearerToken,
        ];

        foreach (var presented in refused)
        {
            var (grant, _) = await AuthenticateAsync(presented);
            Assert.Equal(new UnauthenticatedError(), grant.Error);
        }

        Assert.True((await AuthenticateAsync(first.BearerToken)).Result.IsSuccess);
    }

    [Fact]
    public async Task Authenticating_only_reads_and_announces_a_use_when_one_is_due()
    {
        var bearer = (await IssueAsync()).Result.Value.BearerToken;

        var (_, firstEvents) = await AuthenticateAsync(bearer);

        var used = Assert.IsType<AccessTokenUsed>(Assert.Single(firstEvents));
        Assert.Equal(_time.GetUtcNow(), used.UsedAt);
        Assert.Equal(0, _tokens.UpdateCount);

        // Handling the event is what stores the use; after that, nothing is due for a while.
        await AccessTokenUsedHandler.Handle(used, _tokens, CancellationToken.None);
        await AccessTokenUsedHandler.Handle(used, _tokens, CancellationToken.None);
        Assert.Equal(1, _tokens.UpdateCount);

        _time.Advance(AccessToken.UseRecordResolution - TimeSpan.FromSeconds(1));
        Assert.Empty((await AuthenticateAsync(bearer)).Events);

        _time.Advance(TimeSpan.FromSeconds(1));
        Assert.Single((await AuthenticateAsync(bearer)).Events);
    }

    [Fact]
    public async Task A_use_of_a_token_that_no_longer_exists_is_ignored()
    {
        await AccessTokenUsedHandler.Handle(new AccessTokenUsed(Guid.CreateVersion7(), _time.GetUtcNow()), _tokens, CancellationToken.None);

        Assert.Equal(0, _tokens.UpdateCount);
    }

    [Fact]
    public async Task Revoking_announces_it_and_is_audited_with_the_previous_status()
    {
        var issued = (await IssueAsync()).Result.Value;

        var (revoked, events) = await RevokeAsync(issued.Token.Id);

        Assert.Equal(AccessTokenStatus.Revoked, revoked.Value.Status);
        Assert.Equal(new AccessTokenRevoked(issued.Token.Id, "dashboard", _time.GetUtcNow()), Assert.Single(events));
        Assert.Equal(1, _tokens.UpdateCount);

        var entry = _audit.Entries[^1];
        Assert.Equal(ControlActionKind.RevokeAccessToken, entry.Action);
        Assert.Equal(ControlOutcome.Succeeded, entry.Outcome);
        Assert.Equal(issued.Token.Id.ToString("N"), entry.Target);
        Assert.Equal("Active", entry.PreviousValue);
    }

    [Fact]
    public async Task Revoking_again_succeeds_without_storing_or_announcing_anything_new()
    {
        var issued = (await IssueAsync()).Result.Value;
        await RevokeAsync(issued.Token.Id);

        var (again, events) = await RevokeAsync(issued.Token.Id);

        Assert.True(again.IsSuccess);
        Assert.Empty(events);
        Assert.Equal(1, _tokens.UpdateCount);
        Assert.Equal("Revoked", _audit.Entries[^1].PreviousValue);
    }

    [Fact]
    public async Task Revoking_an_unknown_token_is_refused_and_audited()
    {
        var (revoked, events) = await RevokeAsync(Guid.CreateVersion7());

        Assert.IsType<NotFoundError>(revoked.Error);
        Assert.Empty(events);
        Assert.Equal(ControlOutcome.Rejected, Assert.Single(_audit.Entries).Outcome);
    }

    [Fact]
    public async Task Listing_reports_each_token_with_its_current_status()
    {
        await IssueAsync(name: "first");
        _time.Advance(TimeSpan.FromSeconds(1));
        await IssueAsync(name: "second", lifetime: TimeSpan.FromMinutes(1));
        _time.Advance(TimeSpan.FromMinutes(1));

        var list = await ListAccessTokensHandler.Handle(new ListAccessTokens(), _tokens, _time, CancellationToken.None);

        Assert.Equal(["first", "second"], list.Value.Select(token => token.Name));
        Assert.Equal([AccessTokenStatus.Active, AccessTokenStatus.Expired], list.Value.Select(token => token.Status));
    }

    // SECURITY INVARIANT: messages that carry a secret never print it.
    [Fact]
    public async Task Messages_that_carry_a_secret_do_not_print_it()
    {
        var issued = (await IssueAsync()).Result.Value;
        var secret = issued.BearerToken[36..];

        Assert.DoesNotContain(secret, new AuthenticateAccessToken(issued.BearerToken).ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(secret, issued.ToString(), StringComparison.Ordinal);
        Assert.Contains("[redacted]", issued.ToString(), StringComparison.Ordinal);
    }
}
