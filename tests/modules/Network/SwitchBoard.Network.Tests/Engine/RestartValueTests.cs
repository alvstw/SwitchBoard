using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Domain.Engine;

namespace SwitchBoard.Network.Tests.Engine;

public sealed class RestartValueTests
{
    private static readonly DateTimeOffset At = new(2026, 10, 30, 0, 0, 0, TimeSpan.Zero);
    private static readonly RestartRequestId Request = RestartRequestId.Create(Guid.CreateVersion7(At)).Value;
    private static readonly RestartOperationId Operation = RestartOperationId.Create(Guid.CreateVersion7(At)).Value;
    private static readonly RestartIntent Intent = RestartIntent.Create(VerifiedNetworkState.Running, 8, 3).Value;

    [Theory]
    [InlineData(VerifiedNetworkState.Running)]
    [InlineData(VerifiedNetworkState.Sealed)]
    public void Restart_preserves_explicit_preconditions(VerifiedNetworkState state)
    {
        var value = RestartIntent.Create(state, 8, 3).Value;
        Assert.Equal((state, 8L, 3L), (value.ExpectedState, value.ExpectedGeneration, value.ExpectedFencingEpoch));
    }

    [Theory]
    [InlineData(VerifiedNetworkState.Stopped, 8, 3)]
    [InlineData((VerifiedNetworkState)99, 8, 3)]
    [InlineData(VerifiedNetworkState.Running, 0, 3)]
    [InlineData(VerifiedNetworkState.Running, -1, 3)]
    [InlineData(VerifiedNetworkState.Running, 8, 0)]
    [InlineData(VerifiedNetworkState.Sealed, 8, -1)]
    public void Stopped_unknown_or_missing_preconditions_are_refused(VerifiedNetworkState state, long generation, long epoch) =>
        Assert.True(RestartIntent.Create(state, generation, epoch).IsFailure);

    [Theory]
    [InlineData("00000000-0000-0000-0000-000000000000")]
    [InlineData("019a3000-0000-4000-8000-000000000001")]
    [InlineData("019a3000-0000-7000-0000-000000000001")]
    [InlineData("019a3000-0000-7000-c000-000000000001")]
    public void Received_identifiers_require_UUIDv7_and_RFC_variant(string text)
    {
        Assert.True(RestartRequestId.Create(Guid.Parse(text)).IsFailure);
        Assert.True(RestartOperationId.Create(Guid.Parse(text)).IsFailure);
    }

    [Fact]
    public void Received_UUIDv7_identifiers_are_preserved_without_minting_replacements()
    {
        var id = Guid.Parse("019a3000-0000-7000-8000-000000000001");
        Assert.Equal(id, RestartRequestId.Create(id).Value.Value);
        Assert.Equal(id, RestartOperationId.Create(id).Value.Value);
    }

    [Fact]
    public void A_reservation_requires_both_ids_exact_intent_and_ordered_UTC_times()
    {
        var reservation = RestartReservation.Create(Request, Operation, Intent, At, At.AddMinutes(1)).Value;
        Assert.Equal((Request, Operation, Intent, At, At.AddMinutes(1)),
            (reservation.RequestId, reservation.OperationId, reservation.Intent, reservation.ReservedAt, reservation.ExpiresAt));

        Assert.True(RestartReservation.Create(default, Operation, Intent, At, At.AddMinutes(1)).IsFailure);
        Assert.True(RestartReservation.Create(Request, default, Intent, At, At.AddMinutes(1)).IsFailure);
        Assert.True(RestartReservation.Create(Request, Operation, null, At, At.AddMinutes(1)).IsFailure);
        Assert.True(RestartReservation.Create(Request, Operation, Intent, default, At.AddMinutes(1)).IsFailure);
        Assert.True(RestartReservation.Create(Request, Operation, Intent, At, At).IsFailure);
        Assert.True(RestartReservation.Create(Request, Operation, Intent, At, At.AddTicks(-1)).IsFailure);
        Assert.True(RestartReservation.Create(Request, Operation, Intent, At.ToOffset(TimeSpan.FromHours(1)), At.AddMinutes(1)).IsFailure);
        Assert.True(RestartReservation.Create(Request, Operation, Intent, At, At.AddMinutes(1).ToOffset(TimeSpan.FromHours(1))).IsFailure);
    }

    [Theory]
    [InlineData(RestartOperationState.Accepted, null)]
    [InlineData(RestartOperationState.Completed, null)]
    [InlineData(RestartOperationState.Uncertain, RestartOperationReason.ObservationUnavailable)]
    [InlineData(RestartOperationState.Failed, RestartOperationReason.ExecutionFailed)]
    public void Observations_keep_complete_correspondence_and_state_reason(RestartOperationState state, RestartOperationReason? reason)
    {
        var observation = RestartOperationObservation.Create(Request, Operation, Intent, state, At, reason).Value;
        Assert.Equal((Request, Operation, Intent, state, At, reason),
            (observation.RequestId, observation.OperationId, observation.Intent, observation.State, observation.ObservedAt, observation.Reason));
    }

    [Theory]
    [InlineData(RestartOperationState.Accepted, RestartOperationReason.ExecutionFailed)]
    [InlineData(RestartOperationState.Completed, RestartOperationReason.ObservationUnavailable)]
    [InlineData(RestartOperationState.Uncertain, null)]
    [InlineData(RestartOperationState.Failed, null)]
    [InlineData(RestartOperationState.Failed, RestartOperationReason.WaitEnded)]
    [InlineData(RestartOperationState.Uncertain, RestartOperationReason.ExecutionFailed)]
    [InlineData((RestartOperationState)99, null)]
    [InlineData(RestartOperationState.Failed, (RestartOperationReason)99)]
    public void Unknown_states_and_incoherent_reasons_are_refused(RestartOperationState state, RestartOperationReason? reason) =>
        Assert.True(RestartOperationObservation.Create(Request, Operation, Intent, state, At, reason).IsFailure);

    [Fact]
    public void Observations_refuse_default_identity_missing_intent_and_invalid_time()
    {
        Assert.True(RestartOperationObservation.Create(default, Operation, Intent, RestartOperationState.Accepted, At).IsFailure);
        Assert.True(RestartOperationObservation.Create(Request, default, Intent, RestartOperationState.Accepted, At).IsFailure);
        Assert.True(RestartOperationObservation.Create(Request, Operation, null, RestartOperationState.Accepted, At).IsFailure);
        Assert.True(RestartOperationObservation.Create(Request, Operation, Intent, RestartOperationState.Accepted, default).IsFailure);
        Assert.True(RestartOperationObservation.Create(Request, Operation, Intent, RestartOperationState.Accepted, At.ToOffset(TimeSpan.FromHours(1))).IsFailure);
    }

    [Fact]
    public void Received_values_and_intent_have_no_public_constructor_or_writable_state()
    {
        foreach (var type in new[] { typeof(RestartIntent), typeof(RestartReservation), typeof(RestartOperationObservation) })
        {
            Assert.Empty(type.GetConstructors());
            Assert.All(type.GetProperties(), property => Assert.Null(property.SetMethod));
        }
    }

    [Fact]
    public void Reasons_are_authored_closed_text_not_raw_provider_text()
    {
        Assert.All(Enum.GetValues<RestartOperationReason>(), reason => Assert.NotEmpty(RestartOperationObservation.Describe(reason)));
        Assert.Throws<ArgumentOutOfRangeException>(() => RestartOperationObservation.Describe((RestartOperationReason)99));
    }
}
