using CSharpFunctionalExtensions;
using Microsoft.Extensions.Time.Testing;
using SwitchBoard.Application.Contracts.Audit;
using SwitchBoard.Application.Contracts.Routing;
using SwitchBoard.Application.Routing;
using SwitchBoard.Application.Tests.Fakes;
using SwitchBoard.Domain.Engine;
using SwitchBoard.Domain.Routing;
using SwitchBoard.Domain.Shared.Audit;
using SwitchBoard.Domain.Shared.Routing;
using SwitchBoard.Shared.Results;
using Wolverine;

namespace SwitchBoard.Application.Tests.Routing;

public sealed class RoutingHandlerTests
{
    private static readonly Guid TokenId = Guid.CreateVersion7();
    private static readonly ActorDto Dashboard = new(ActorKind.AccessToken, TokenId, "dashboard");

    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 10, 10, 8, 0, 0, TimeSpan.Zero));
    private readonly InMemoryControlAuditRepository _audit = new();
    private readonly ControlPipeline _pipeline;

    private readonly FakeProxyGroupRepository _engine = new FakeProxyGroupRepository()
        .With("Exit", ProxyGroupKind.Selector, "tokyo", "tokyo", "seattle", "DIRECT")
        .With("Auto", ProxyGroupKind.Fallback, "tokyo", "tokyo", "seattle");

    public RoutingHandlerTests() => _pipeline = new ControlPipeline(_audit, _time);

    private Task<(Result<ProxyGroupDto, Error> Result, OutgoingMessages Events)> SelectAsync(
        string group,
        string proxy,
        CancellationToken cancellation = default)
    {
        var command = new SelectProxy(group, proxy, Dashboard);
        return _pipeline.RunAsync(command, trace => SelectProxyHandler.Handle(command, trace, _engine, _time, cancellation));
    }

    [Fact]
    public async Task Listing_returns_groups_in_the_engines_order()
    {
        var groups = (await ListProxyGroupsHandler.Handle(new ListProxyGroups(), _engine, CancellationToken.None)).Value;

        Assert.Equal(["Exit", "Auto"], groups.Select(group => group.Name));
        Assert.True(groups[0].AcceptsManualSelection);
        Assert.False(groups[1].AcceptsManualSelection);
        Assert.Equal(["tokyo", "seattle", "DIRECT"], groups[0].Members);
    }

    [Fact]
    public async Task Listing_passes_an_unavailable_engine_through_as_a_failure()
    {
        _engine.ReadFailure = FakeProxyGroupRepository.Unreachable;

        var groups = await ListProxyGroupsHandler.Handle(new ListProxyGroups(), _engine, CancellationToken.None);

        Assert.Equal(FakeProxyGroupRepository.Unreachable, groups.Error);
    }

    [Fact]
    public async Task A_valid_selection_reaches_the_engine_is_announced_and_is_audited_with_the_actor()
    {
        var (group, events) = await SelectAsync("Exit", "seattle");

        Assert.Equal("seattle", group.Value.Selected);
        var applied = Assert.Single(_engine.Applied);
        Assert.Equal(("Exit", "tokyo", "seattle"), (applied.Group.Value, applied.Previous!.Value, applied.Current.Value));
        Assert.Equal(new ProxySelected("Exit", "tokyo", "seattle", _time.GetUtcNow()), Assert.Single(events));

        var entry = Assert.Single(_audit.Entries);
        Assert.Equal(ControlActionKind.SelectProxy, entry.Action);
        Assert.Equal(ControlOutcome.Succeeded, entry.Outcome);
        Assert.Equal(ActorKind.AccessToken, entry.ActorKind);
        Assert.Equal(TokenId, entry.ActorTokenId!.Value.Value);
        Assert.Equal("dashboard", entry.ActorName);
        Assert.Equal("Exit", entry.Target);
        Assert.Equal("tokyo", entry.PreviousValue);
        Assert.Equal("seattle", entry.RequestedValue);
        Assert.Null(entry.Reason);
    }

    [Fact]
    public async Task Selecting_the_current_member_touches_nothing_and_announces_nothing_but_is_still_audited()
    {
        var (group, events) = await SelectAsync("Exit", "tokyo");

        Assert.Equal("tokyo", group.Value.Selected);
        Assert.Empty(_engine.Applied);
        Assert.Empty(events);
        Assert.Equal(ControlOutcome.Succeeded, Assert.Single(_audit.Entries).Outcome);
    }

    // SECURITY INVARIANT: a selection reaches the engine only after the engine itself listed both the group and
    // the member.
    [Theory]
    [InlineData("Missing", "tokyo", typeof(NotFoundError))]
    [InlineData("Exit", "paris", typeof(ProxyNotInGroupError))]
    [InlineData("Auto", "seattle", typeof(ProxyGroupNotSelectableError))]
    [InlineData("Exit", "", typeof(InvalidValueError))]
    [InlineData("bad\nname", "tokyo", typeof(InvalidValueError))]
    public async Task A_selection_the_model_refuses_never_reaches_the_engine(string group, string proxy, Type expected)
    {
        var (result, events) = await SelectAsync(group, proxy);

        Assert.IsType(expected, result.Error);
        Assert.Empty(_engine.Applied);
        Assert.Empty(_engine.ApplyTokens);
        Assert.Empty(events);

        var entry = Assert.Single(_audit.Entries);
        Assert.Equal(ControlOutcome.Rejected, entry.Outcome);
        Assert.Equal(result.Error.Message, entry.Reason);
        Assert.DoesNotContain(entry.Target, char.IsControl);
    }

    [Fact]
    public async Task An_engine_that_cannot_be_read_is_audited_as_failed()
    {
        _engine.ReadFailure = FakeProxyGroupRepository.Unreachable;

        var (result, events) = await SelectAsync("Exit", "seattle");

        Assert.IsType<EngineUnavailableError>(result.Error);
        Assert.Empty(events);
        var entry = Assert.Single(_audit.Entries);
        Assert.Equal(ControlOutcome.Failed, entry.Outcome);
        Assert.Equal("The engine's controller could not be reached.", entry.Reason);
        Assert.Null(entry.PreviousValue);
    }

    [Fact]
    public async Task An_engine_that_fails_while_applying_is_audited_as_failed_with_what_was_in_effect()
    {
        _engine.ApplyFailure = FakeProxyGroupRepository.Unreachable;

        var (result, events) = await SelectAsync("Exit", "seattle");

        Assert.IsType<EngineUnavailableError>(result.Error);
        Assert.Empty(events);
        var entry = Assert.Single(_audit.Entries);
        Assert.Equal(ControlOutcome.Failed, entry.Outcome);
        Assert.Equal("tokyo", entry.PreviousValue);
    }

    [Fact]
    public async Task A_selection_the_engine_itself_refuses_is_audited_as_rejected()
    {
        _engine.ApplyFailure = new ProxySelectionRefusedError(ProxyName.Create("Exit").Value, ProxyName.Create("seattle").Value);

        var (result, events) = await SelectAsync("Exit", "seattle");

        Assert.IsType<ProxySelectionRefusedError>(result.Error);
        Assert.Empty(events);
        Assert.Equal(ControlOutcome.Rejected, Assert.Single(_audit.Entries).Outcome);
    }

    [Fact]
    public async Task A_change_that_was_applied_is_a_success_even_if_the_engine_cannot_be_read_back()
    {
        _engine.FailReadsAfterApply = true;

        var (group, events) = await SelectAsync("Exit", "seattle");

        Assert.Equal("seattle", group.Value.Selected);
        Assert.Single(events);
        Assert.Equal(ControlOutcome.Succeeded, Assert.Single(_audit.Entries).Outcome);
    }

    [Fact]
    public async Task Once_decided_a_change_is_applied_without_the_callers_cancellation_token()
    {
        using var cancellation = new CancellationTokenSource();

        await SelectAsync("Exit", "seattle", cancellation.Token);

        Assert.False(Assert.Single(_engine.ApplyTokens).CanBeCanceled);
        Assert.All(_audit.AppendTokens, token => Assert.False(token.CanBeCanceled));
    }
}
