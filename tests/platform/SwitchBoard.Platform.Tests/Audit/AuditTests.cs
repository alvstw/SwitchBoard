using CSharpFunctionalExtensions;
using Microsoft.Extensions.Time.Testing;
using SwitchBoard.Platform.Tests.Fakes;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Platform.Abstractions.Audit;
using SwitchBoard.Platform.Application.Audit;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Contracts.Messaging;

namespace SwitchBoard.Platform.Tests.Audit;

public sealed class AuditTests
{
    private static readonly ActorDto Dashboard = new(ActorKind.AccessToken, Guid.CreateVersion7(), "dashboard");

    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 10, 10, 8, 0, 0, TimeSpan.Zero));
    private readonly InMemoryControlAuditRepository _audit = new();

    /// <summary>A control command of some other module, as the platform sees every one of them: through the interface.</summary>
    private sealed record Command(string Target, string? Value, ActorDto Actor) : IControlCommand
    {
        public ControlActionKind ActionKind => ControlActionKind.SelectProxy;

        public string AuditTarget => Target;

        public string? AuditRequestedValue => Value;
    }

    private sealed record RuleError(string Message) : BusinessRuleError(Message);

    private sealed record DependencyError(string Message) : UnavailableError(Message);

    private static ControlActionTrace Trace() => ControlAuditMiddleware.Before(new Command("Exit", "seattle", Dashboard));

    public static TheoryData<Error, ControlOutcome> Classifications => new()
    {
        { new InvalidValueError("bad"), ControlOutcome.Rejected },
        { new NotFoundError("Proxy group", "Exit"), ControlOutcome.Rejected },
        { new RuleError("refused"), ControlOutcome.Rejected },
        { new DependencyError("down"), ControlOutcome.Failed },
        { new UnauthenticatedError(), ControlOutcome.Failed },
    };

    [Fact]
    public void A_trace_describes_the_command_as_the_caller_sent_it()
    {
        var trace = Trace();

        Assert.Equal(Dashboard, trace.Actor);
        Assert.Equal(ControlActionKind.SelectProxy, trace.Kind);
        Assert.Equal("Exit", trace.Target);
        Assert.Equal("seattle", trace.RequestedValue);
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
        Assert.Equal("tokyo", ControlAuditMiddleware.ToRecordCommand(trace).PreviousValue);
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
        var record = ControlAuditMiddleware.ToRecordCommand(Trace());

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

    // SECURITY INVARIANT: the trace carries text as a caller supplied it, from whichever module the command
    // came. It is cleaned and bounded on its way into the trail, so stored text cannot forge a line there.
    [Fact]
    public async Task Text_a_caller_supplied_is_cleaned_and_bounded_on_its_way_into_the_trail()
    {
        var pipeline = new ControlPipeline(_audit, _time);
        var command = new Command("Exit\n2026-10-10 forged entry", "sea\rttle" + new string('x', 2_000), Dashboard);

        await pipeline.RunAsync(command, trace =>
        {
            trace.ObservePreviousValue("to\tkyo");
            return Task.FromResult(trace.Complete(Result.Failure<string, Error>(new InvalidValueError("bad"))));
        });

        var entry = Assert.Single(_audit.Entries);
        Assert.DoesNotContain(entry.Target, char.IsControl);
        Assert.DoesNotContain(entry.RequestedValue!, char.IsControl);
        Assert.DoesNotContain(entry.PreviousValue!, char.IsControl);
        Assert.Equal(ControlAuditConsts.MaxValueLength, entry.RequestedValue!.Length);
        Assert.Equal(ControlOutcome.Rejected, entry.Outcome);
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

        var recent = (await GetRecentControlAuditHandler.Handle(new GetRecentControlAudit(limit), _audit, new AuditIntegrityRecord(), CancellationToken.None)).Value.Entries;

        Assert.Equal(expectedCount, recent.Count);
        Assert.Equal("proxy-5", recent[0].RequestedValue);
    }
}
