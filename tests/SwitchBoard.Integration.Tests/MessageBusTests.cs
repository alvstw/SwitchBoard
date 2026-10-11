using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Contracts.Routing;
using SwitchBoard.Network.Domain.Routing;
using SwitchBoard.Platform.Abstractions.Audit;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Contracts.Audit;

namespace SwitchBoard.Integration.Tests;

/// <summary>
/// Sends real messages through the started bus, so what runs is the generated pipeline that ships: handler
/// discovery, the audit middleware woven around control commands, cascading events, and typed responses.
/// </summary>
public sealed class MessageBusTests
{
    private static readonly ActorDto Operator = new(ActorKind.LocalOperator, null, "operator");

    private static async Task<IReadOnlyList<ControlAuditEntryDto>> AuditAsync(TemporaryStore store) =>
        (await store.RequestAsync(new GetRecentControlAudit(50))).Value.Entries;

    [Fact]
    public async Task A_query_is_answered_with_a_typed_result()
    {
        await using var store = await TemporaryStore.CreateAsync();

        var status = await store.RequestAsync(new GetEngineStatus());
        var groups = await store.RequestAsync(new ListProxyGroups());

        Assert.Equal("1.19.31", status.Value.Version);
        Assert.Equal("Exit", Assert.Single(groups.Value).Name);
        Assert.Empty(await AuditAsync(store));
    }

    // SECURITY INVARIANT: every control attempt is audited, and the bus itself does it.
    [Fact]
    public async Task A_control_command_is_audited_by_the_pipeline_around_its_handler()
    {
        await using var store = await TemporaryStore.CreateAsync();

        var issued = await store.RequestAsync(new IssueAccessToken("dashboard", AccessPermissions.Observe, TimeSpan.FromDays(1), Operator));
        var selected = await store.RequestAsync(new SelectProxy("Exit", "seattle", Operator));

        Assert.True(issued.IsSuccess);
        Assert.Equal("seattle", selected.Value.Selected);
        Assert.Equal("seattle", Assert.Single(store.Engine.Applied).Current.Value);

        var audit = await AuditAsync(store);
        Assert.Equal([ControlActionKind.SelectProxy, ControlActionKind.IssueAccessToken], audit.Select(entry => entry.Action));
        Assert.All(audit, entry =>
        {
            Assert.Equal(ControlOutcome.Succeeded, entry.Outcome);
            Assert.Equal(Operator, entry.Actor);
        });
        Assert.Equal(("Exit", "tokyo", "seattle"), (audit[0].Target, audit[0].PreviousValue, audit[0].RequestedValue));
    }

    // SECURITY INVARIANT: the audit entry is written without the caller's cancellation token. A caller that
    // goes away in the middle of its own command has still made the attempt, and the attempt is recorded.
    [Fact]
    public async Task A_control_command_is_audited_even_when_its_caller_goes_away_in_the_middle()
    {
        await using var store = await TemporaryStore.CreateAsync();
        using var caller = new CancellationTokenSource();
        store.Engine.WhileApplying = caller.Cancel;

        // Whether the bus still answers a caller that has gone is not the point, so either is accepted.
        await Record.ExceptionAsync(() => store.RequestAsync(new SelectProxy("Exit", "seattle", Operator), caller.Token));

        Assert.True(caller.IsCancellationRequested);
        Assert.Equal("seattle", Assert.Single(store.Engine.Applied).Current.Value);
        var entry = Assert.Single(await AuditAsync(store));
        Assert.Equal((ControlActionKind.SelectProxy, "Exit", "seattle"), (entry.Action, entry.Target, entry.RequestedValue));
    }

    [Fact]
    public async Task A_refused_control_command_answers_with_the_error_and_is_audited_as_rejected()
    {
        await using var store = await TemporaryStore.CreateAsync();

        var refused = await store.RequestAsync(new SelectProxy("Exit", "paris", Operator));

        Assert.IsType<ProxyNotInGroupError>(refused.Error);
        Assert.Empty(store.Engine.Applied);
        var entry = Assert.Single(await AuditAsync(store));
        Assert.Equal(ControlOutcome.Rejected, entry.Outcome);
        Assert.Equal(refused.Error.Message, entry.Reason);
    }

    // SECURITY INVARIANT: an attempt is audited even when its handler throws, and nothing of the exception
    // reaches the trail.
    [Fact]
    public async Task A_control_command_whose_handler_throws_is_still_audited_as_failed()
    {
        await using var store = await TemporaryStore.CreateAsync();
        store.Engine.Defect = new InvalidOperationException("/private/var/root/.config leaked");

        var thrown = await Assert.ThrowsAsync<InvalidOperationException>(
            () => store.RequestAsync(new SelectProxy("Exit", "seattle", Operator)));

        Assert.Same(store.Engine.Defect, thrown);
        var entry = Assert.Single(await AuditAsync(store));
        Assert.Equal(ControlOutcome.Failed, entry.Outcome);
        Assert.Equal(ControlActionTrace.UnexpectedFailureReason, entry.Reason);
        Assert.Equal("Exit", entry.Target);
        Assert.Equal("seattle", entry.RequestedValue);
    }

    [Fact]
    public async Task Authenticating_stores_the_use_off_the_request_path_through_a_cascaded_event()
    {
        await using var store = await TemporaryStore.CreateAsync();
        var issued = (await store.RequestAsync(new IssueAccessToken("dashboard", AccessPermissions.Observe, null, Operator))).Value;
        Assert.Null(issued.Token.LastUsedAt);

        var grant = await store.RequestAsync(new AuthenticateAccessToken(issued.BearerToken));
        Assert.Equal(issued.Token.Id, grant.Value.TokenId);

        // The write happens on a local queue after the query has answered, so it is awaited by observation. It
        // normally shows within a few milliseconds; the patience is for a machine busy running every test at once.
        DateTimeOffset? lastUsed = null;
        for (var attempt = 0; attempt < 400 && lastUsed is null; attempt++)
        {
            await Task.Delay(50);
            lastUsed = Assert.Single((await store.RequestAsync(new ListAccessTokens())).Value).LastUsedAt;
        }

        Assert.NotNull(lastUsed);
    }

    [Fact]
    public async Task A_bad_credential_is_an_error_value_not_an_exception()
    {
        await using var store = await TemporaryStore.CreateAsync();

        var refused = await store.RequestAsync(new AuthenticateAccessToken("sb_garbage"));

        Assert.Equal(new UnauthenticatedError(), refused.Error);
    }
}
