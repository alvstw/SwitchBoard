using CSharpFunctionalExtensions;
using Microsoft.Extensions.Time.Testing;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Platform.Abstractions.Audit;
using SwitchBoard.Platform.Application.Audit;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Contracts.Messaging;
using SwitchBoard.Platform.Domain.Audit;
using SwitchBoard.Platform.Tests.Fakes;

namespace SwitchBoard.Platform.Tests.Audit;

public sealed class OperationAuditTests
{
    private static readonly Guid RequestId = Guid.Parse("0192f0c1-a2b3-7c4d-8e5f-60718293a4b5");
    private static readonly Guid OperationId = Guid.Parse("0192f0c1-a2b3-7c4d-8e5f-60718293a4b6");
    private static readonly ActorDto Operator = new(ActorKind.LocalOperator, null, "operator");

    private sealed record Command : IOperationControlCommand
    {
        public ActorDto Actor => Operator;
        public ControlActionKind ActionKind => ControlActionKind.RestartEngine;
        public string AuditTarget => "engine";
        public string? AuditRequestedValue => "restart";
    }

    private sealed record DependencyError(string Message) : UnavailableError(Message);

    private static ControlActionTrace Trace() => ControlAuditMiddleware.Before(new Command());

    // SECURITY INVARIANT: acceptance is not completion, and a Result cannot overwrite explicit evidence.
    [Theory]
    [InlineData(ControlOutcome.Accepted, false)]
    [InlineData(ControlOutcome.Accepted, true)]
    [InlineData(ControlOutcome.Uncertain, false)]
    [InlineData(ControlOutcome.Uncertain, true)]
    [InlineData(ControlOutcome.Succeeded, false)]
    [InlineData(ControlOutcome.Failed, true)]
    public void Explicit_operation_evidence_survives_generic_result_classification(ControlOutcome disposition, bool failedResult)
    {
        var trace = Trace();
        trace.ObserveOperation(RequestId, OperationId);
        switch (disposition)
        {
            case ControlOutcome.Accepted: trace.ObserveOperationAccepted(); break;
            case ControlOutcome.Uncertain: trace.ObserveOperationUncertain(); break;
            case ControlOutcome.Succeeded: trace.ObserveOperationSucceeded(); break;
            case ControlOutcome.Failed: trace.ObserveOperationFailed("The authority conclusively settled the operation."); break;
            default: throw new InvalidOperationException("Unexpected test disposition.");
        }

        var result = failedResult
            ? Result.Failure<string, Error>(new DependencyError("The observation could not be returned."))
            : Result.Success<string, Error>("observation");
        var returned = trace.Complete(result);
        var record = ControlAuditMiddleware.ToRecordCommand(trace);

        Assert.Equal(result, returned);
        Assert.Equal(disposition, record.Outcome);
        Assert.Equal(RequestId, record.RequestId);
        Assert.Equal(OperationId, record.OperationId);
        Assert.Equal(disposition == ControlOutcome.Succeeded, record.Reason is null);
    }

    [Fact]
    public void A_lost_reservation_reply_stays_uncertain_without_invented_identifiers()
    {
        var trace = Trace();
        trace.ObserveOperationUncertain();
        var failure = new DependencyError("The reservation response was lost.");

        Assert.Equal(failure, trace.Complete(Result.Failure<string, Error>(failure)).Error);
        var record = ControlAuditMiddleware.ToRecordCommand(trace);
        Assert.Equal(ControlOutcome.Uncertain, record.Outcome);
        Assert.Equal(ControlActionTrace.OperationUncertainReason, record.Reason);
        Assert.Null(record.RequestId);
        Assert.Null(record.OperationId);
    }

    // SECURITY INVARIANT: no reported disposition, including cancellation or a defect, means uncertain.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_throw_records_uncertainty_before_returning_without_raw_exception_text(bool cancelled)
    {
        var audit = new InMemoryControlAuditRepository();
        var pipeline = new ControlPipeline(audit, new FakeTimeProvider());
        Exception defect = cancelled ? new OperationCanceledException("private detail") : new InvalidOperationException("private detail");

        var thrown = await Assert.ThrowsAnyAsync<Exception>(() => pipeline.RunAsync<string>(new Command(), trace =>
        {
            trace.ObserveOperation(RequestId, OperationId);
            return Task.FromException<string>(defect);
        }));

        Assert.Same(defect, thrown);
        var entry = Assert.Single(audit.Entries);
        Assert.Equal(ControlOutcome.Uncertain, entry.Outcome);
        Assert.Equal(ControlActionTrace.OperationUncertainReason, entry.Reason);
        Assert.Equal(RequestId, entry.RequestId);
        Assert.Equal(CancellationToken.None, Assert.Single(audit.AppendTokens));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_success_without_an_operation_observation_is_a_defect_with_conservative_finally(bool correlationKnown)
    {
        var audit = new InMemoryControlAuditRepository();
        var pipeline = new ControlPipeline(audit, new FakeTimeProvider());

        await Assert.ThrowsAsync<InvalidOperationException>(() => pipeline.RunAsync(new Command(), trace =>
        {
            if (correlationKnown)
            {
                trace.ObserveOperation(RequestId, OperationId);
            }

            return Task.FromResult(trace.Complete(Result.Success<string, Error>("not proof")));
        }));

        var entry = Assert.Single(audit.Entries);
        Assert.Equal(ControlOutcome.Uncertain, entry.Outcome);
        Assert.Equal(correlationKnown ? RequestId : (Guid?)null, entry.RequestId);
        Assert.Equal(correlationKnown ? OperationId : (Guid?)null, entry.OperationId);
    }

    [Theory]
    [InlineData(true, ControlOutcome.Rejected)]
    [InlineData(false, ControlOutcome.Failed)]
    public void Known_pre_send_errors_keep_the_existing_classification(bool invalid, ControlOutcome expected)
    {
        var trace = Trace();
        Error error = invalid ? new InvalidValueError("Invalid intent.") : new DependencyError("No operation gateway is available.");

        Assert.Equal(error, trace.Complete(Result.Failure<string, Error>(error)).Error);
        Assert.Equal(expected, ControlAuditMiddleware.ToRecordCommand(trace).Outcome);
    }

    // SECURITY INVARIANT: correlation is validated and immutable; a rejected rebind leaves the original pair.
    [Fact]
    public void Correlation_cannot_be_rebound_to_another_attempt()
    {
        var trace = Trace();
        trace.ObserveOperation(RequestId, OperationId);
        trace.ObserveOperation(RequestId, OperationId);

        Assert.Throws<InvalidOperationException>(() => trace.ObserveOperation(OperationId, RequestId));
        Assert.Equal(RequestId, trace.RequestId);
        Assert.Equal(OperationId, trace.OperationId);
    }

    [Theory]
    [InlineData("00000000-0000-0000-0000-000000000000")]
    [InlineData("0192f0c1-a2b3-4c4d-8e5f-60718293a4b5")]
    [InlineData("0192f0c1-a2b3-7c4d-ce5f-60718293a4b5")]
    public void Invalid_correlation_is_not_associated_with_the_attempt(string malformed)
    {
        var trace = Trace();
        Assert.Throws<ArgumentException>(() => trace.ObserveOperation(Guid.Parse(malformed), OperationId));
        Assert.Throws<ArgumentException>(() => trace.ObserveOperation(RequestId, Guid.Parse(malformed)));
        Assert.Null(trace.RequestId);
        Assert.Null(trace.OperationId);
    }

    [Fact]
    public void A_positive_or_conclusive_disposition_requires_known_correlation()
    {
        var trace = Trace();
        Assert.Throws<InvalidOperationException>(trace.ObserveOperationAccepted);
        Assert.Throws<InvalidOperationException>(trace.ObserveOperationSucceeded);
        Assert.Throws<InvalidOperationException>(() => trace.ObserveOperationFailed("Conclusive settlement."));
        Assert.Equal(ControlOutcome.Uncertain, ControlAuditMiddleware.ToRecordCommand(trace).Outcome);
    }

    [Fact]
    public async Task The_handler_and_dto_preserve_correlation_and_new_entry_encoding()
    {
        var audit = new InMemoryControlAuditRepository();
        var trace = Trace();
        trace.ObserveOperation(RequestId, OperationId);
        trace.ObserveOperationAccepted();
        await RecordControlActionHandler.Handle(ControlAuditMiddleware.ToRecordCommand(trace), audit, new FakeTimeProvider(), CancellationToken.None);
        var dto = Assert.Single((await GetRecentControlAuditHandler.Handle(new GetRecentControlAudit(1), audit, new AuditIntegrityRecord(), CancellationToken.None)).Value.Entries);
        Assert.Equal((RequestId, OperationId, 2), (dto.RequestId, dto.OperationId, dto.EncodingVersion));
        Assert.Equal(ControlOutcome.Accepted, dto.Outcome);
    }

    [Fact]
    public void Recording_malformed_correlation_keeps_the_attempt_without_associating_identifiers()
    {
        var entry = ControlAuditEntry.Record(ControlAuditEntryId.New(DateTimeOffset.UnixEpoch), DateTimeOffset.UnixEpoch,
            Actor.ForLocalOperator("operator").Value, new ControlAction(ControlActionKind.RestartEngine, "engine", "restart"),
            ControlOutcome.Uncertain, "reply lost\n" + new string('x', 600), RequestId, Guid.Empty);

        Assert.Null(entry.RequestId);
        Assert.Null(entry.OperationId);
        Assert.Equal(2, entry.EncodingVersion);
        Assert.Equal(ControlAuditConsts.MaxReasonLength, entry.Reason!.Length);
        Assert.DoesNotContain(entry.Reason, char.IsControl);
    }

    [Fact]
    public void Persisted_enum_numbers_and_old_dto_construction_remain_compatible()
    {
        Assert.Equal(new[] { 1, 2, 3, 4, 5 }, Enum.GetValues<ControlOutcome>().Select(value => (int)value));
        Assert.Equal(8, (int)ControlActionKind.RestartEngine);
        Assert.Equal(9, (int)ControlActionKind.ReserveEngineRestart);
        var dto = new ControlAuditEntryDto(RequestId, DateTimeOffset.UnixEpoch, Operator, ControlActionKind.SelectProxy,
            "Exit", null, "x", ControlOutcome.Succeeded, null);
        Assert.Equal(1, dto.EncodingVersion);
        Assert.Null(dto.RequestId);
        Assert.Null(dto.OperationId);
    }
}
