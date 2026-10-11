using CSharpFunctionalExtensions;
using Microsoft.Extensions.Time.Testing;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Application.Connectivity;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Tests.Fakes;
using SwitchBoard.Platform.Abstractions.Audit;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Contracts.Messaging;
using Wolverine;

namespace SwitchBoard.Network.Tests.Connectivity;

public sealed class RecoveryModeHandlerTests
{
    private static readonly ActorDto Dashboard = new(ActorKind.AccessToken, Guid.CreateVersion7(), "dashboard");
    private static readonly DateTimeOffset Earlier = new(2026, 10, 11, 8, 0, 0, TimeSpan.Zero);

    private readonly FakeTimeProvider _time = new(Earlier.AddHours(1));
    private readonly FakeRecoveryPolicyRepository _store = new();
    private ControlActionTrace? _trace;

    /// <summary>What the audit trail is told about the last change. The trail itself is the platform's and is tested there.</summary>
    private ControlActionTrace Audited => _trace ?? throw new InvalidOperationException("Nothing has been set yet.");

    private Task<(Result<RecoveryModeDto, Error> Result, OutgoingMessages Events)> SetAsync(RecoveryMode mode, CancellationToken cancellation = default)
    {
        var command = new SetRecoveryMode(mode, Dashboard);
        _trace = new ControlActionTrace(command);
        return SetRecoveryModeHandler.Handle(command, _trace, _store, _time, cancellation);
    }

    private async Task<RecoveryModeDto> GetAsync() =>
        (await GetRecoveryModeHandler.Handle(new GetRecoveryMode(), _store, CancellationToken.None)).Value;

    // ---- reading -------------------------------------------------------------------------------------------------

    [Fact]
    public async Task Where_nobody_has_set_it_the_mode_reads_as_off_and_never_changed()
    {
        Assert.Equal(new RecoveryModeDto(RecoveryMode.Off, null), await GetAsync());
        Assert.Equal(0, _store.Writes);
    }

    [Fact]
    public async Task What_is_read_is_the_mode_that_is_acted_on()
    {
        _store.Holding(7, Earlier);

        Assert.Equal(new RecoveryModeDto(RecoveryMode.Off, Earlier), await GetAsync());
    }

    // ---- setting -------------------------------------------------------------------------------------------------

    [Fact]
    public async Task Setting_another_mode_stores_it_announces_it_and_is_audited_with_the_actor()
    {
        var (set, events) = await SetAsync(RecoveryMode.Watch);

        Assert.Equal(new RecoveryModeDto(RecoveryMode.Watch, _time.GetUtcNow()), set.Value);
        Assert.Equal(1, _store.Writes);
        Assert.Equal(RecoveryMode.Watch, _store.Stored.Mode);
        Assert.Equal(new RecoveryModeChanged(RecoveryMode.Off, RecoveryMode.Watch, _time.GetUtcNow()), Assert.Single(events));
        Assert.Equal(await GetAsync(), set.Value);
        Assert.True(Audited.Outcome == ControlOutcome.Succeeded);

        Assert.Equal(Dashboard, Audited.Actor);
        Assert.Equal(ControlActionKind.SetRecoveryMode, Audited.Kind);
        Assert.Equal("recovery mode", Audited.Target);
        Assert.Equal("Watch", Audited.RequestedValue);
        Assert.Equal("Off", Audited.PreviousValue);
        Assert.Equal(ControlOutcome.Succeeded, Audited.Outcome);
    }

    [Fact]
    public async Task Setting_the_mode_it_has_announces_nothing_and_is_still_recorded_as_asked()
    {
        _store.Holding((int)RecoveryMode.Watch, Earlier);

        var (set, events) = await SetAsync(RecoveryMode.Watch);

        Assert.Equal(new RecoveryModeDto(RecoveryMode.Watch, Earlier), set.Value);
        Assert.Empty(events);
        Assert.Equal(0, _store.Writes);
        Assert.Equal("Watch", Audited.PreviousValue);
        Assert.Equal("Watch", Audited.RequestedValue);
        Assert.Equal(ControlOutcome.Succeeded, Audited.Outcome);
    }

    [Fact]
    public async Task A_mode_that_does_not_exist_is_refused_before_anything_is_stored()
    {
        _store.Holding((int)RecoveryMode.Watch, Earlier);

        var (set, events) = await SetAsync((RecoveryMode)7);

        Assert.IsType<InvalidValueError>(set.Error);
        Assert.Empty(events);
        Assert.Equal(0, _store.Writes);
        Assert.Equal(RecoveryMode.Watch, _store.Stored.Mode);
        Assert.Equal(ControlOutcome.Rejected, Audited.Outcome);
        Assert.Equal("7", Audited.RequestedValue);
        Assert.Contains("Off, Watch", Audited.Reason, StringComparison.Ordinal);
    }

    // SECURITY INVARIANT: after a mode was set, the store says that mode. A number that is no mode today could
    // be one in a later version, so it does not stay because the mode acted on was already the one asked for.
    [Fact]
    public async Task Setting_off_over_a_stored_number_that_is_no_mode_writes_off_and_announces_nothing()
    {
        _store.Holding(2, Earlier);

        var (set, events) = await SetAsync(RecoveryMode.Off);

        Assert.Equal(new RecoveryModeDto(RecoveryMode.Off, _time.GetUtcNow()), set.Value);
        Assert.Empty(events);
        Assert.Equal(1, _store.Writes);
        Assert.Equal(RecoveryMode.Off, _store.Stored.Mode);
        Assert.Equal("Off", Audited.PreviousValue);
    }

    // What the store held was not a number at all. It can still be set right, by the same command as anything else.
    [Fact]
    public async Task What_was_stored_and_is_not_a_number_does_not_stand_in_the_way_of_setting_a_mode()
    {
        _store.Holding(mode: null, Earlier);
        Assert.Equal(new RecoveryModeDto(RecoveryMode.Off, Earlier), await GetAsync());

        var (set, events) = await SetAsync(RecoveryMode.Watch);

        Assert.Equal(RecoveryMode.Watch, set.Value.Mode);
        Assert.Equal(new RecoveryModeChanged(RecoveryMode.Off, RecoveryMode.Watch, _time.GetUtcNow()), Assert.Single(events));
        Assert.Equal(RecoveryMode.Watch, _store.Stored.Mode);
        Assert.Equal("Off", Audited.PreviousValue);
    }

    // The mode before, the decision, and the write are one step of the store's. What the trail is told was the
    // mode before is what that step read, not something read earlier.
    [Fact]
    public async Task The_mode_before_is_the_one_the_step_that_changed_it_read()
    {
        _store.Holding((int)RecoveryMode.Watch, Earlier);
        var readBefore = _store.Reads;

        await SetAsync(RecoveryMode.Off);

        Assert.Equal(readBefore, _store.Reads);
        Assert.Equal("Watch", Audited.PreviousValue);
    }

    // SECURITY INVARIANT: a change is announced only once it is stored. A store that fails leaves nothing
    // announced, and no outcome that says it was done: the audit trail then records that it ended unexpectedly.
    [Fact]
    public async Task A_store_that_fails_to_write_announces_nothing_and_is_not_recorded_as_done()
    {
        var failure = new InvalidOperationException("the store is held by another program");
        _store.WriteFailure = failure;

        var thrown = await Assert.ThrowsAsync<InvalidOperationException>(() => SetAsync(RecoveryMode.Watch));

        Assert.Same(failure, thrown);
        Assert.Null(Audited.Outcome);
        Assert.Equal("Off", Audited.PreviousValue);
        Assert.Equal(RecoveryMode.Off, _store.Stored.Effective);
    }

    [Fact]
    public async Task A_caller_that_has_gone_before_anything_was_decided_changes_nothing()
    {
        using var caller = new CancellationTokenSource();
        await caller.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => SetAsync(RecoveryMode.Watch, caller.Token));

        Assert.Equal(0, _store.Writes);
    }

    // The answer is what the next reading says: the store keeps an instant to the millisecond, and so does the answer.
    [Fact]
    public async Task The_answer_is_what_the_next_reading_says()
    {
        _time.Advance(TimeSpan.FromTicks(4567));

        var (set, _) = await SetAsync(RecoveryMode.Watch);

        Assert.Equal(await GetAsync(), set.Value);
        Assert.Equal(0, set.Value.ChangedAt!.Value.Ticks % TimeSpan.TicksPerMillisecond);
    }

    [Fact]
    public void The_command_says_what_it_is_to_the_audit_trail_and_carries_no_secret()
    {
        IControlCommand command = new SetRecoveryMode(RecoveryMode.Off, Dashboard);

        Assert.Equal(ControlActionKind.SetRecoveryMode, command.ActionKind);
        Assert.Equal(6, (int)ControlActionKind.SetRecoveryMode);
        Assert.Equal(SetRecoveryMode.Target, command.AuditTarget);
        Assert.Equal("Off", command.AuditRequestedValue);
    }

    // ---- telling the monitor -------------------------------------------------------------------------------------

    [Fact]
    public void A_change_made_in_this_program_raises_the_signal_the_monitor_sleeps_on()
    {
        var signal = new RecoveryModeSignal();
        var sleepingOn = signal.Raised;
        Assert.False(sleepingOn.IsCompleted);
        Assert.False(signal.Take());

        RecoveryModeChangedHandler.Handle(new RecoveryModeChanged(RecoveryMode.Off, RecoveryMode.Watch, Earlier), signal);

        Assert.True(sleepingOn.IsCompleted);
        Assert.True(signal.Take());
    }

    [Fact]
    public void A_signal_that_was_taken_is_lowered_until_the_mode_changes_again()
    {
        var signal = new RecoveryModeSignal();

        signal.Changed();
        signal.Changed();

        Assert.True(signal.Take());
        Assert.False(signal.Take());
        Assert.False(signal.Raised.IsCompleted);

        signal.Changed();

        Assert.True(signal.Raised.IsCompleted);
        Assert.True(signal.Take());
    }
}
