using CSharpFunctionalExtensions;
using Microsoft.Extensions.Time.Testing;
using SwitchBoard.Application.Audit;
using SwitchBoard.Application.Contracts.Audit;
using SwitchBoard.Application.Contracts.Routing;
using SwitchBoard.Application.Tests.Fakes;
using SwitchBoard.Domain.Engine;
using SwitchBoard.Domain.Routing;
using SwitchBoard.Domain.Shared.Audit;
using SwitchBoard.Shared.Results;

namespace SwitchBoard.Application.Tests.Audit;

public sealed class AuditTests
{
    private static readonly ActorDto Dashboard = new(ActorKind.AccessToken, Guid.CreateVersion7(), "dashboard");

    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 10, 10, 8, 0, 0, TimeSpan.Zero));
    private readonly InMemoryControlAuditRepository _audit = new();

    private static ControlActionTrace Trace() => ControlAuditMiddleware.Before(new SelectProxy("Exit", "seattle", Dashboard));

    public static TheoryData<Error, ControlOutcome> Classifications => new()
    {
        { new InvalidValueError("bad"), ControlOutcome.Rejected },
        { new NotFoundError("Proxy group", "Exit"), ControlOutcome.Rejected },
        { new ProxySelectionRefusedError(ProxyName.Create("Exit").Value, ProxyName.Create("x").Value), ControlOutcome.Rejected },
        { new EngineUnavailableError("down"), ControlOutcome.Failed },
        { new UnauthenticatedError(), ControlOutcome.Failed },
    };

    [Fact]
    public void A_trace_describes_the_command_as_the_caller_sent_it()
    {
        var trace = Trace();

        Assert.Equal(Dashboard, trace.Actor);
        Assert.Equal(ControlActionKind.SelectProxy, trace.Action.Kind);
        Assert.Equal("Exit", trace.Action.Target);
        Assert.Equal("seattle", trace.Action.RequestedValue);
        Assert.Null(trace.Outcome);
    }

    [Fact]
    public void Completing_a_trace_with_a_success_hands_the_result_back_unchanged()
    {
        var trace = Trace();
        trace.ObservePreviousValue("tokyo");

        var result = trace.Complete(Result.Success<string, Error>("done"));

        Assert.Equal("done", result.Value);
        Assert.Equal(ControlOutcome.Succeeded, trace.Outcome);
        Assert.Null(trace.Reason);
        Assert.Equal("tokyo", trace.ToRecordCommand().PreviousValue);
    }

    [Theory]
    [MemberData(nameof(Classifications))]
    public void A_refusal_by_the_model_is_rejected_and_anything_else_is_failed(Error error, ControlOutcome expected)
    {
        var trace = Trace();

        var result = trace.Complete(Result.Failure<string, Error>(error));

        Assert.Equal(error, result.Error);
        Assert.Equal(expected, trace.Outcome);
        Assert.Equal(error.Message, trace.Reason);
    }

    // SECURITY INVARIANT: an attempt is recorded even when its handler ended without reporting an outcome.
    [Fact]
    public void A_trace_that_was_never_completed_records_an_unexpected_failure()
    {
        var record = Trace().ToRecordCommand();

        Assert.Equal(ControlOutcome.Failed, record.Outcome);
        Assert.Equal(ControlActionTrace.UnexpectedFailureReason, record.Reason);
    }

    [Fact]
    public async Task Recording_writes_one_entry_for_the_actor_that_cannot_be_cancelled_by_the_caller()
    {
        var record = new RecordControlAction(Dashboard, ControlActionKind.SelectProxy, "Exit", "tokyo", "seattle", ControlOutcome.Succeeded, null);

        await RecordControlActionHandler.Handle(record, _audit, _time, CancellationToken.None);

        var entry = Assert.Single(_audit.Entries);
        Assert.Equal(_time.GetUtcNow(), entry.OccurredAt);
        Assert.Equal(Dashboard.TokenId, entry.ActorTokenId!.Value.Value);
        Assert.Equal(("Exit", "tokyo", "seattle"), (entry.Target, entry.PreviousValue, entry.RequestedValue));
    }

    // Recording must not be able to refuse: a badly described caller is recorded as unidentified, not dropped.
    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("\n")]
    public async Task An_actor_without_a_usable_name_is_recorded_as_unidentified(string name)
    {
        var actor = new ActorDto(ActorKind.LocalOperator, null, name);
        var record = new RecordControlAction(actor, ControlActionKind.IssueAccessToken, "x", null, null, ControlOutcome.Rejected, "why");

        await RecordControlActionHandler.Handle(record, _audit, _time, CancellationToken.None);

        Assert.Equal("unidentified", Assert.Single(_audit.Entries).ActorName);
    }

    [Fact]
    public async Task An_actor_name_is_cleaned_and_bounded_rather_than_refused()
    {
        var actor = new ActorDto(ActorKind.LocalOperator, null, "admin\nforged line" + new string('x', 300));
        var record = new RecordControlAction(actor, ControlActionKind.IssueAccessToken, "x", null, null, ControlOutcome.Succeeded, null);

        await RecordControlActionHandler.Handle(record, _audit, _time, CancellationToken.None);

        var name = Assert.Single(_audit.Entries).ActorName;
        Assert.Equal(ControlAuditConsts.MaxActorNameLength, name.Length);
        Assert.DoesNotContain(name, char.IsControl);
    }

    [Theory]
    [InlineData(ActorKind.AccessToken, false)]
    [InlineData(ActorKind.LocalOperator, true)]
    public async Task An_actor_whose_kind_contradicts_its_data_is_a_host_defect(ActorKind kind, bool withToken)
    {
        var actor = new ActorDto(kind, withToken ? Guid.CreateVersion7() : null, "x");
        var record = new RecordControlAction(actor, ControlActionKind.SelectProxy, "Exit", null, "x", ControlOutcome.Succeeded, null);

        await Assert.ThrowsAsync<ArgumentException>(() => RecordControlActionHandler.Handle(record, _audit, _time, CancellationToken.None));
    }

    [Theory]
    [InlineData(-5, 1)]
    [InlineData(3, 3)]
    [InlineData(100_000, 5)]
    public async Task The_recent_trail_is_newest_first_and_its_size_is_clamped(int limit, int expectedCount)
    {
        for (var index = 1; index <= 5; index++)
        {
            var record = new RecordControlAction(Dashboard, ControlActionKind.SelectProxy, "Exit", null, $"proxy-{index}", ControlOutcome.Succeeded, null);
            await RecordControlActionHandler.Handle(record, _audit, _time, CancellationToken.None);
        }

        var recent = (await GetRecentControlAuditHandler.Handle(new GetRecentControlAudit(limit), _audit, CancellationToken.None)).Value;

        Assert.Equal(expectedCount, recent.Count);
        Assert.Equal("proxy-5", recent[0].RequestedValue);
    }
}
