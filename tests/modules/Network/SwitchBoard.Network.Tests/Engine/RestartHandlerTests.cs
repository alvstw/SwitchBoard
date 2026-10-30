using Microsoft.Extensions.DependencyInjection;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Application;
using SwitchBoard.Network.Application.Engine;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Internal.Engine;
using SwitchBoard.Platform.Abstractions.Audit;
using SwitchBoard.Platform.Contracts.Audit;

namespace SwitchBoard.Network.Tests.Engine;

public sealed class RestartHandlerTests
{
    private static readonly DateTimeOffset At = new(2026, 10, 30, 0, 0, 0, TimeSpan.Zero);
    private static readonly Guid Request = Guid.CreateVersion7(At);
    private static readonly Guid Operation = Guid.CreateVersion7(At);
    private static readonly ActorDto Actor = new(ActorKind.LocalOperator, null, "operator");
    private static readonly RestartIntentDto Intent = new(VerifiedNetworkState.Running, 8, 3);
    private static readonly TimeProvider Clock = new FixedClock();

    [Fact]
    public void Gateway_reply_variants_are_closed_and_do_not_supply_invalid_received_defaults()
    {
        foreach (var type in new[] { typeof(RestartReservationReply), typeof(RestartSubmissionReply) })
        {
            Assert.Empty(type.GetConstructors());
            Assert.All(type.GetConstructors(System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic),
                constructor => Assert.True(constructor.IsPrivate));
            Assert.All(type.GetNestedTypes(), variant => Assert.True(variant.IsSealed));
        }

        Assert.Throws<ArgumentNullException>(() => new RestartReservationReply.Received(null!));
        Assert.Throws<ArgumentNullException>(() => new RestartSubmissionReply.Received(null!));
        Assert.Throws<ArgumentOutOfRangeException>(() => new RestartSubmissionReply.Uncertain((RestartOperationReason)99));
        Assert.Throws<ArgumentOutOfRangeException>(() => new RestartSubmissionReply.Uncertain(RestartOperationReason.ExecutionFailed));
    }

    [Theory]
    [InlineData(RestartOperationState.Accepted, ControlOutcome.Accepted)]
    [InlineData(RestartOperationState.Completed, ControlOutcome.Succeeded)]
    [InlineData(RestartOperationState.Uncertain, ControlOutcome.Uncertain)]
    [InlineData(RestartOperationState.Failed, ControlOutcome.Failed)]
    public async Task Only_observed_completion_is_success(RestartOperationState state, ControlOutcome outcome)
    {
        var command = Command();
        var trace = new ControlActionTrace(command);
        var gateway = new Gateway { Submission = (_, _, _, _) => Task.FromResult<RestartSubmissionReply>(new RestartSubmissionReply.Received(Observation(state))) };

        var result = await RestartEngineHandler.Handle(command, trace, gateway, Clock, CancellationToken.None);

        Assert.True(result.IsSuccess);
        Assert.Equal(state, result.Value.State);
        Assert.Equal(outcome, trace.Outcome);
        Assert.Equal(Request, trace.RequestId);
        Assert.Equal(Operation, trace.OperationId);
        Assert.Equal(1, gateway.Submissions);
        Assert.Equal(0, gateway.Reservations);
        Assert.Equal(state is RestartOperationState.Uncertain or RestartOperationState.Failed, result.Value.Reason is not null);
    }

    [Fact]
    public async Task Reservation_succeeds_for_its_distinct_action_and_never_submits()
    {
        var command = new ReserveEngineRestart(Intent, Actor);
        var trace = new ControlActionTrace(command);
        var gateway = new Gateway();

        var result = await ReserveEngineRestartHandler.Handle(command, trace, gateway, CancellationToken.None);

        Assert.True(result.IsSuccess);
        Assert.Equal((Request, Operation, Intent, At, At.AddMinutes(1)),
            (result.Value.RequestId, result.Value.OperationId, result.Value.Intent, result.Value.ReservedAt, result.Value.ExpiresAt));
        Assert.Equal(ControlOutcome.Succeeded, trace.Outcome);
        Assert.Equal(ControlActionKind.ReserveEngineRestart, trace.Kind);
        Assert.Equal(("engine", "reserve restart"), (trace.Target, trace.RequestedValue));
        Assert.Equal((Request, Operation), (trace.RequestId, trace.OperationId));
        Assert.Equal(1, gateway.Reservations);
        Assert.Equal(0, gateway.Submissions);
    }

    [Theory]
    [InlineData("request")]
    [InlineData("operation")]
    [InlineData("intent")]
    public async Task Mismatched_reply_is_uncertain_with_original_ids(string changed)
    {
        var command = Command();
        var trace = new ControlActionTrace(command);
        var observation = RestartOperationObservation.Create(
            RestartRequestId.Create(changed == "request" ? Guid.CreateVersion7(At) : Request).Value,
            RestartOperationId.Create(changed == "operation" ? Guid.CreateVersion7(At) : Operation).Value,
            RestartIntent.Create(VerifiedNetworkState.Running, changed == "intent" ? 9 : 8, 3).Value,
            RestartOperationState.Completed, At).Value;
        var gateway = new Gateway { Submission = (_, _, _, _) => Task.FromResult<RestartSubmissionReply>(new RestartSubmissionReply.Received(observation)) };

        var result = await RestartEngineHandler.Handle(command, trace, gateway, Clock, CancellationToken.None);

        Assert.True(result.IsSuccess);
        Assert.Equal((Request, Operation, Intent, RestartOperationState.Uncertain),
            (result.Value.RequestId, result.Value.OperationId, result.Value.Intent, result.Value.State));
        Assert.Equal(RestartOperationObservation.Describe(RestartOperationReason.ReplyMismatch), result.Value.Reason);
        Assert.Equal(ControlOutcome.Uncertain, trace.Outcome);
        Assert.Equal((Request, Operation), (trace.RequestId, trace.OperationId));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Lost_reservation_reply_has_no_fabricated_partial_ids_or_engine_submission(bool mismatch)
    {
        var command = new ReserveEngineRestart(Intent, Actor);
        var trace = new ControlActionTrace(command);
        var gateway = new Gateway
        {
            Reservation = _ => Task.FromResult<RestartReservationReply>(mismatch
                ? new RestartReservationReply.Received(Reservation(RestartIntent.Create(VerifiedNetworkState.Sealed, 8, 3).Value))
                : new RestartReservationReply.Uncertain()),
        };

        var result = await ReserveEngineRestartHandler.Handle(command, trace, gateway, CancellationToken.None);

        Assert.IsAssignableFrom<UnavailableError>(result.Error);
        Assert.Equal(ControlOutcome.Uncertain, trace.Outcome);
        Assert.Null(trace.RequestId);
        Assert.Null(trace.OperationId);
        Assert.Equal(0, gateway.Submissions);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Timeout_or_cancellation_after_boundary_is_uncertain_never_failed(bool cancelled)
    {
        var command = Command();
        var trace = new ControlActionTrace(command);
        var gateway = new Gateway { Submission = (_, _, _, _) => throw (cancelled ? new OperationCanceledException("private wire text") : new TimeoutException("private wire text")) };

        var result = await RestartEngineHandler.Handle(command, trace, gateway, Clock, CancellationToken.None);

        Assert.True(result.IsSuccess);
        Assert.Equal(RestartOperationState.Uncertain, result.Value.State);
        Assert.Equal(ControlOutcome.Uncertain, trace.Outcome);
        Assert.Equal((Request, Operation), (result.Value.RequestId, result.Value.OperationId));
        Assert.Equal(At, result.Value.ObservedAt);
        Assert.DoesNotContain("private wire text", result.Value.Reason!, StringComparison.Ordinal);
        Assert.DoesNotContain("private wire text", trace.Reason!, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Lost_reservation_wait_is_uncertain_without_correlations(bool cancelled)
    {
        var command = new ReserveEngineRestart(Intent, Actor);
        var trace = new ControlActionTrace(command);
        var gateway = new Gateway { Reservation = _ => throw (cancelled ? new OperationCanceledException() : new TimeoutException()) };

        var result = await ReserveEngineRestartHandler.Handle(command, trace, gateway, CancellationToken.None);

        Assert.IsAssignableFrom<UnavailableError>(result.Error);
        Assert.Equal(ControlOutcome.Uncertain, trace.Outcome);
        Assert.Null(trace.RequestId);
        Assert.Null(trace.OperationId);
        Assert.Equal(0, gateway.Submissions);
    }

    [Fact]
    public async Task Explicit_gateway_uncertainty_is_not_a_transport_failure_or_success()
    {
        var command = Command();
        var trace = new ControlActionTrace(command);
        var gateway = new Gateway { Submission = (_, _, _, _) => Task.FromResult<RestartSubmissionReply>(new RestartSubmissionReply.Uncertain(RestartOperationReason.ObservationUnavailable)) };

        var result = await RestartEngineHandler.Handle(command, trace, gateway, Clock, CancellationToken.None);

        Assert.True(result.IsSuccess);
        Assert.Equal(RestartOperationState.Uncertain, result.Value.State);
        Assert.Equal(ControlOutcome.Uncertain, trace.Outcome);
    }

    [Fact]
    public async Task Unexpected_defects_propagate_and_leave_conservative_trace()
    {
        var command = Command();
        var trace = new ControlActionTrace(command);
        var defect = new InvalidOperationException("private defect detail");
        var gateway = new Gateway { Submission = (_, _, _, _) => throw defect };

        Assert.Same(defect, await Assert.ThrowsAsync<InvalidOperationException>(() =>
            RestartEngineHandler.Handle(command, trace, gateway, Clock, CancellationToken.None)));
        Assert.Equal(ControlOutcome.Uncertain, trace.Outcome);
        Assert.Equal((Request, Operation), (trace.RequestId, trace.OperationId));
        Assert.DoesNotContain("private defect detail", trace.Reason!, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Default_gateway_is_known_unavailable_with_no_positive_receipt()
    {
        var services = new ServiceCollection();
        services.AddNetworkModule();
        using var provider = services.BuildServiceProvider();
        var gateway = provider.GetRequiredService<IRestartOperationGateway>();
        var command = Command();
        var trace = new ControlActionTrace(command);

        var submission = await RestartEngineHandler.Handle(command, trace, gateway, Clock, CancellationToken.None);
        var reservationCommand = new ReserveEngineRestart(Intent, Actor);
        var reservationTrace = new ControlActionTrace(reservationCommand);
        var reservation = await ReserveEngineRestartHandler.Handle(reservationCommand, reservationTrace, gateway, CancellationToken.None);

        Assert.IsAssignableFrom<UnavailableError>(submission.Error);
        Assert.IsAssignableFrom<UnavailableError>(reservation.Error);
        Assert.Equal(ControlOutcome.Failed, trace.Outcome);
        Assert.Equal(ControlOutcome.Failed, reservationTrace.Outcome);
        Assert.Null(reservationTrace.RequestId);
    }

    [Fact]
    public void Explicit_gateway_registration_is_preserved()
    {
        var gateway = new Gateway();
        var services = new ServiceCollection();
        services.AddSingleton<IRestartOperationGateway>(gateway);
        services.AddNetworkModule();
        using var provider = services.BuildServiceProvider();
        Assert.Same(gateway, provider.GetRequiredService<IRestartOperationGateway>());
    }

    [Fact]
    public async Task Conclusive_refusal_uses_typed_error_without_acceptance()
    {
        var command = Command();
        var trace = new ControlActionTrace(command);
        var error = new UnknownReservationError();
        var gateway = new Gateway { Submission = (_, _, _, _) => Task.FromResult<RestartSubmissionReply>(new RestartSubmissionReply.KnownNotSubmitted(error)) };

        var result = await RestartEngineHandler.Handle(command, trace, gateway, Clock, CancellationToken.None);

        Assert.Equal(error, result.Error);
        Assert.Equal(ControlOutcome.Rejected, trace.Outcome);
    }

    [Fact]
    public async Task Invalid_input_is_refused_before_gateway_or_correlation()
    {
        var invalid = new[]
        {
            Command() with { RequestId = Guid.Empty },
            Command() with { OperationId = Guid.NewGuid() },
            Command() with { Intent = Intent with { ExpectedState = VerifiedNetworkState.Stopped } },
            Command() with { Intent = Intent with { ExpectedGeneration = 0 } },
            Command() with { Intent = null! },
            Command() with { Actor = null! },
            Command() with { Actor = Actor with { Kind = (ActorKind)99 } },
            Command() with { Actor = Actor with { Name = new string('a', ControlAuditConsts.MaxActorNameLength + 1) } },
            Command() with { Actor = Actor with { Name = "line\nbreak" } },
            Command() with { Actor = Actor with { Kind = ActorKind.AccessToken } },
            Command() with { Actor = Actor with { TokenId = Guid.NewGuid() } },
        };
        var gateway = new Gateway();
        foreach (var command in invalid)
        {
            var trace = new ControlActionTrace(command);
            var result = await RestartEngineHandler.Handle(command, trace, gateway, Clock, CancellationToken.None);
            Assert.IsType<InvalidValueError>(result.Error);
            Assert.Equal(ControlOutcome.Rejected, trace.Outcome);
            Assert.Null(trace.RequestId);
            Assert.Null(trace.OperationId);
        }

        Assert.Equal(0, gateway.Submissions);
        Assert.Equal(0, gateway.Reservations);
    }

    [Fact]
    public async Task Invalid_reservation_intent_and_actor_never_reach_the_gateway()
    {
        var gateway = new Gateway();
        foreach (var command in new[]
        {
            new ReserveEngineRestart(null!, Actor),
            new ReserveEngineRestart(Intent with { ExpectedFencingEpoch = -1 }, Actor),
            new ReserveEngineRestart(Intent, Actor with { Kind = (ActorKind)0 }),
        })
        {
            var trace = new ControlActionTrace(command);
            var result = await ReserveEngineRestartHandler.Handle(command, trace, gateway, CancellationToken.None);
            Assert.IsType<InvalidValueError>(result.Error);
            Assert.Null(trace.RequestId);
        }

        Assert.Equal(0, gateway.Reservations);
    }

    [Fact]
    public async Task Already_cancelled_wait_never_reaches_gateway()
    {
        using var caller = new CancellationTokenSource();
        caller.Cancel();
        var command = Command();
        var trace = new ControlActionTrace(command);
        var gateway = new Gateway();

        var result = await RestartEngineHandler.Handle(command, trace, gateway, Clock, caller.Token);
        var reserve = new ReserveEngineRestart(Intent, Actor);
        var reservationTrace = new ControlActionTrace(reserve);
        var reservation = await ReserveEngineRestartHandler.Handle(reserve, reservationTrace, gateway, caller.Token);

        Assert.IsAssignableFrom<UnavailableError>(result.Error);
        Assert.IsAssignableFrom<UnavailableError>(reservation.Error);
        Assert.Equal(ControlOutcome.Failed, trace.Outcome);
        Assert.Equal(ControlOutcome.Failed, reservationTrace.Outcome);
        Assert.Equal(0, gateway.Submissions);
        Assert.Equal(0, gateway.Reservations);
    }

    private static RestartEngine Command() => new(Request, Operation, Intent, Actor);

    private static RestartReservation Reservation(RestartIntent? intent = null) => RestartReservation.Create(
        RestartRequestId.Create(Request).Value, RestartOperationId.Create(Operation).Value,
        intent ?? RestartIntent.Create(VerifiedNetworkState.Running, 8, 3).Value, At, At.AddMinutes(1)).Value;

    private static RestartOperationObservation Observation(RestartOperationState state) => RestartOperationObservation.Create(
        RestartRequestId.Create(Request).Value, RestartOperationId.Create(Operation).Value,
        RestartIntent.Create(VerifiedNetworkState.Running, 8, 3).Value, state, At,
        state == RestartOperationState.Failed ? RestartOperationReason.ExecutionFailed
            : state == RestartOperationState.Uncertain ? RestartOperationReason.ObservationUnavailable : null).Value;

    private sealed class FixedClock : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => At;
    }

    private sealed record UnknownReservationError() : BusinessRuleError("The reserved operation is unknown or retired.");

    private sealed class Gateway : IRestartOperationGateway
    {
        public Func<CancellationToken, Task<RestartReservationReply>> Reservation { get; init; } = _ =>
            Task.FromResult<RestartReservationReply>(new RestartReservationReply.Received(RestartHandlerTests.Reservation()));

        public Func<RestartRequestId, RestartOperationId, RestartIntent, CancellationToken, Task<RestartSubmissionReply>> Submission { get; init; } =
            (_, _, _, _) => Task.FromResult<RestartSubmissionReply>(new RestartSubmissionReply.Received(Observation(RestartOperationState.Accepted)));

        public int Reservations { get; private set; }

        public int Submissions { get; private set; }

        public Task<RestartReservationReply> ReserveAsync(RestartIntent intent, CancellationToken cancellationToken)
        {
            Reservations++;
            return Reservation(cancellationToken);
        }

        public Task<RestartSubmissionReply> SubmitOrReadAsync(RestartRequestId requestId, RestartOperationId operationId,
            RestartIntent intent, CancellationToken cancellationToken)
        {
            Submissions++;
            return Submission(requestId, operationId, intent, cancellationToken);
        }
    }
}
