using CSharpFunctionalExtensions;
using Microsoft.Extensions.Time.Testing;
using SwitchBoard.Network.Tests.Fakes;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Application.Routing;
using SwitchBoard.Network.Contracts.Routing;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Domain.Routing;
using SwitchBoard.Platform.Abstractions.Audit;
using SwitchBoard.Platform.Contracts.Audit;
using Wolverine;

namespace SwitchBoard.Network.Tests.Routing;

public sealed class RoutingHandlerTests
{
    private static readonly Guid TokenId = Guid.CreateVersion7();
    private static readonly ActorDto Dashboard = new(ActorKind.AccessToken, TokenId, "dashboard");

    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 10, 10, 8, 0, 0, TimeSpan.Zero));

    private readonly FakeProxyGroupRepository _engine = new FakeProxyGroupRepository()
        .With("Exit", ProxyGroupKind.Selector, "tokyo", "tokyo", "seattle", "DIRECT")
        .With("Auto", ProxyGroupKind.Fallback, "tokyo", "tokyo", "seattle");

    private ControlActionTrace? _trace;

    /// <summary>
    /// What the audit trail is told about the last selection. The bus hands every control handler a trace and
    /// records it afterwards; the trail itself is the platform's and is tested there.
    /// </summary>
    private ControlActionTrace Audited => _trace ?? throw new InvalidOperationException("Nothing has been selected yet.");

    private Task<(Result<ProxyGroupDto, Error> Result, OutgoingMessages Events)> SelectAsync(
        string group,
        string proxy,
        CancellationToken cancellation = default)
    {
        var command = new SelectProxy(group, proxy, Dashboard);
        _trace = new ControlActionTrace(command);
        return SelectProxyHandler.Handle(command, _trace, _engine, _time, cancellation);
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

        Assert.Equal(ControlActionKind.SelectProxy, Audited.Kind);
        Assert.Equal(ControlOutcome.Succeeded, Audited.Outcome);
        Assert.Equal(Dashboard, Audited.Actor);
        Assert.Equal("Exit", Audited.Target);
        Assert.Equal("tokyo", Audited.PreviousValue);
        Assert.Equal("seattle", Audited.RequestedValue);
        Assert.Null(Audited.Reason);
    }

    [Fact]
    public async Task Selecting_the_current_member_touches_nothing_and_announces_nothing_but_is_still_audited()
    {
        var (group, events) = await SelectAsync("Exit", "tokyo");

        Assert.Equal("tokyo", group.Value.Selected);
        Assert.Empty(_engine.Applied);
        Assert.Empty(events);
        Assert.Equal(ControlOutcome.Succeeded, Audited.Outcome);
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

        Assert.Equal(ControlOutcome.Rejected, Audited.Outcome);
        Assert.Equal(result.Error.Message, Audited.Reason);
    }

    [Fact]
    public async Task An_engine_that_cannot_be_read_is_audited_as_failed()
    {
        _engine.ReadFailure = FakeProxyGroupRepository.Unreachable;

        var (result, events) = await SelectAsync("Exit", "seattle");

        Assert.IsType<EngineUnavailableError>(result.Error);
        Assert.Empty(events);
        Assert.Equal(ControlOutcome.Failed, Audited.Outcome);
        Assert.Equal("The engine's controller could not be reached.", Audited.Reason);
        Assert.Null(Audited.PreviousValue);
    }

    [Fact]
    public async Task An_engine_that_fails_while_applying_is_audited_as_failed_with_what_was_in_effect()
    {
        _engine.ApplyFailure = FakeProxyGroupRepository.Unreachable;

        var (result, events) = await SelectAsync("Exit", "seattle");

        Assert.IsType<EngineUnavailableError>(result.Error);
        Assert.Empty(events);
        Assert.Equal(ControlOutcome.Failed, Audited.Outcome);
        Assert.Equal("tokyo", Audited.PreviousValue);
    }

    [Fact]
    public async Task A_selection_the_engine_itself_refuses_is_audited_as_rejected()
    {
        _engine.ApplyFailure = new ProxySelectionRefusedError(ProxyName.Create("Exit").Value, ProxyName.Create("seattle").Value);

        var (result, events) = await SelectAsync("Exit", "seattle");

        Assert.IsType<ProxySelectionRefusedError>(result.Error);
        Assert.Empty(events);
        Assert.Equal(ControlOutcome.Rejected, Audited.Outcome);
    }

    [Fact]
    public async Task A_change_that_was_applied_is_a_success_even_if_the_engine_cannot_be_read_back()
    {
        _engine.FailReadsAfterApply = true;

        var (group, events) = await SelectAsync("Exit", "seattle");

        Assert.Equal("seattle", group.Value.Selected);
        Assert.Single(events);
        Assert.Equal(ControlOutcome.Succeeded, Audited.Outcome);
    }

    [Fact]
    public async Task Once_decided_a_change_is_applied_without_the_callers_cancellation_token()
    {
        using var cancellation = new CancellationTokenSource();

        await SelectAsync("Exit", "seattle", cancellation.Token);

        Assert.False(Assert.Single(_engine.ApplyTokens).CanBeCanceled);
    }
}
