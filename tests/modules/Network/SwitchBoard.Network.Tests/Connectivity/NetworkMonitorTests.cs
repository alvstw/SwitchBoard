using System.Collections.Concurrent;
using System.Diagnostics;
using System.Reflection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Time.Testing;
using SwitchBoard.Network.Application.Connectivity;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Connectivity;
using SwitchBoard.Network.Tests.Fakes;

namespace SwitchBoard.Network.Tests.Connectivity;

/// <summary>
/// The part that waits: the monitor against probes that are made up and a clock the test moves. What the
/// answers come to is the watch's business and is tested there; here it is that the monitor asks, hands on,
/// announces, records, and survives its probes, and that it asks nothing unless the stored mode says it may.
/// </summary>
public sealed class NetworkMonitorTests : IDisposable
{
    // The monitor never sleeps longer than this, so moving the clock by it always wakes it.
    private static readonly TimeSpan Step = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(30);

    private readonly Clock _time = new();
    private readonly NetworkWatchRecord _record = new();
    private readonly ConcurrentQueue<NetworkDiagnosed> _announced = new();
    private readonly RecordingLogger<NetworkMonitor> _log = new();
    private readonly CancellationTokenSource _stopping = new();
    private readonly RecoveryModeSignal _modeChanged = new();
    private volatile Func<CancellationToken, Task<RecoveryMode>> _stored = _ => Task.FromResult(RecoveryMode.Off);
    private int _modeReads;
    private int? _turnsFrom;

    public void Dispose()
    {
        _stopping.Cancel();
        _stopping.Dispose();
    }

    // ---- off -----------------------------------------------------------------------------------------------------

    [Fact]
    public async Task Switched_off_it_asks_nothing_and_waits_to_be_switched_on()
    {
        var probe = Probe.Answering(ProbeKind.EngineController, () => ProbeReply.Yes);
        var running = Start(RecoveryMode.Off, [probe]);

        await Until(running, () => ModeReads >= 4, "it has read the mode a few times", NetworkMonitor.ModeReadEvery);

        Assert.False(running.IsCompleted);
        Assert.Equal(0, probe.Asked);
        Assert.Empty(_announced);
        Assert.Same(NetworkWatchRecord.SwitchedOff, _record.Read());
        Assert.Equal(RecoveryMode.Off, _record.Read().RecoveryMode);
        Assert.Null(_record.Read().Diagnosis);
        Assert.Equal(["The recovery mode is Off."], _log.Entries.Select(entry => entry.Message));
    }

    [Fact]
    public void It_is_off_until_someone_switches_it_on()
    {
        Assert.Equal(RecoveryMode.Off, RecoveryPolicy.NeverSet().Effective);
        Assert.Equal(RecoveryMode.Off, default(RecoveryMode));
        Assert.Equal(0, (int)RecoveryMode.Off);
    }

    // SECURITY INVARIANT: the monitor asks nothing until it has read that it may. While the mode is being read
    // for the first time, however long that takes, it is off.
    [Fact]
    public async Task It_asks_nothing_until_it_has_read_that_it_may()
    {
        var read = new TaskCompletionSource<RecoveryMode>(TaskCreationOptions.RunContinuationsAsynchronously);
        var probe = Probe.Answering(ProbeKind.EngineController, () => ProbeReply.Yes);
        _stored = _ => read.Task;
        var running = Run(probe);

        await Soon(() => ModeReads == 1 && _time.Sleeps >= 1, "the mode is being read");
        Assert.Equal(0, probe.Asked);
        Assert.Same(NetworkWatchRecord.SwitchedOff, _record.Read());

        // The reading comes back, and that alone wakes it.
        read.SetResult(RecoveryMode.Watch);
        await Until(running, () => _record.Read().Evidence[ProbeKind.EngineController].IsUp, "it is watching");

        Assert.True(probe.Asked >= Signal.SuccessesToRise);
    }

    // SECURITY INVARIANT: watch before acting. The monitor is handed its probes, a way to read the mode, the
    // signal that the mode changed, somewhere to write what it knows, a way to announce a diagnosis, a clock,
    // and a log. It has nothing to restart an engine with, nothing to reset one with, no way to send a
    // command, and no way to write the mode it reads: what a diagnosis would call for is recorded and not done.
    [Fact]
    public void It_is_given_nothing_it_could_act_with()
    {
        var given = typeof(NetworkMonitor)
            .GetConstructors(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance)
            .Single()
            .GetParameters()
            .Select(parameter => parameter.ParameterType);

        Assert.Equal(
            [typeof(IEnumerable<INetworkProbe>), typeof(RecoveryModeReader), typeof(RecoveryModeSignal), typeof(NetworkWatchRecord), typeof(DiagnosisAnnouncer), typeof(TimeProvider), typeof(ILogger<NetworkMonitor>)],
            given);
        Assert.Equal([nameof(INetworkProbe.AskAsync), nameof(INetworkProbe.Kind)], typeof(INetworkProbe).GetMembers().Where(member => member is not MethodInfo { IsSpecialName: true }).Select(member => member.Name).Order());

        // Of the mode it has a reading and nothing else: the way to read it takes nothing that says what the
        // mode should be, and the signal carries no mode.
        var reading = typeof(RecoveryModeReader).GetMethod(nameof(RecoveryModeReader.Invoke))!;
        Assert.Equal(typeof(Task<RecoveryMode>), reading.ReturnType);
        Assert.Equal([typeof(CancellationToken)], reading.GetParameters().Select(parameter => parameter.ParameterType));
        Assert.Empty(typeof(IRecoveryModeSignal).GetMethod(nameof(IRecoveryModeSignal.Changed))!.GetParameters());
        Assert.DoesNotContain(given, type => type == typeof(IRecoveryPolicyRepository));
    }

    // ---- the mode ------------------------------------------------------------------------------------------------

    // The command changes the mode in another program, so nothing tells the daemon. It finds out by reading.
    [Fact]
    public async Task Switched_on_from_another_program_it_starts_when_it_next_reads_the_mode()
    {
        var probe = Probe.Answering(ProbeKind.EngineController, () => ProbeReply.Yes);
        var running = Start(RecoveryMode.Off, [probe]);
        await Until(running, () => ModeReads >= 2, "it has read the mode", NetworkMonitor.ModeReadEvery);
        var readBefore = ModeReads;

        Store(RecoveryMode.Watch);
        await Until(running, () => _record.Read().RecoveryMode == RecoveryMode.Watch, "it reads the mode again", NetworkMonitor.ModeReadEvery);

        // Found by a reading, on the interval: the next one, or the one after when the clock was moved between
        // that reading coming back and its being taken in.
        Assert.InRange(ModeReads - readBefore, 1, 2);
        await Until(running, () => _record.Read().Evidence[ProbeKind.EngineController].IsUp, "it is watching");
        Assert.Equal(
            ["The recovery mode is Off.", "The recovery mode is now Watch; it was Off."],
            _log.Entries.Select(entry => entry.Message).Where(message => message.StartsWith("The recovery mode", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task A_change_made_in_this_program_takes_effect_at_once()
    {
        var probe = Probe.Answering(ProbeKind.EngineController, () => ProbeReply.Yes);
        var running = Start(RecoveryMode.Off, [probe]);
        await Soon(() => ModeReads == 1 && _time.Sleeps >= 1, "it has read the mode and gone to sleep");

        // The clock does not move: it is the signal that wakes it, and it reads the store for itself.
        Store(RecoveryMode.Watch);
        _modeChanged.Changed();
        await Soon(() => _record.Read().RecoveryMode == RecoveryMode.Watch, "it watches");

        Assert.Equal(2, ModeReads);
        Assert.False(running.IsCompleted);
    }

    [Fact]
    public async Task Switched_off_it_lets_go_of_what_it_was_asking_and_drops_what_it_knew()
    {
        var given = new ConcurrentQueue<CancellationToken>();
        var stuck = new Probe(ProbeKind.ExitSelected, async token =>
        {
            given.Enqueue(token);
            await Task.Delay(Timeout.InfiniteTimeSpan, token);
            return ProbeReply.Yes;
        });
        var running = Start(RecoveryMode.Watch, [stuck, .. Working(ProbeKind.EngineController)]);
        await Until(running, () => stuck.Asked == 1 && _record.Read().Evidence[ProbeKind.EngineController].IsUp, "it is watching");
        Assert.NotEmpty(_record.Read().Recent);
        var announcedBefore = _announced.Count;

        Store(RecoveryMode.Off);
        _modeChanged.Changed();
        await Soon(() => ReferenceEquals(_record.Read(), NetworkWatchRecord.SwitchedOff) && given.Single().IsCancellationRequested, "it is off");

        Assert.False(running.IsCompleted);
        Assert.Contains(_log.Entries, entry => entry.Message == "The recovery mode is now Off; it was Watch.");
        Assert.Contains(_log.Entries, entry => entry.Message.StartsWith("The network monitor is off.", StringComparison.Ordinal));
        Assert.DoesNotContain(_log.Entries, entry => entry.Level >= LogLevel.Warning);

        // Switched on again, it begins as one that was just started: nothing of before is in what it knows.
        Store(RecoveryMode.Watch);
        _modeChanged.Changed();
        await Soon(() => _record.Read().RecoveryMode == RecoveryMode.Watch, "it watches again");
        await Until(running, () => stuck.Asked == 2 && _record.Read().Evidence[ProbeKind.EngineController].IsUp, "it is watching again");

        Assert.Null(_record.Read().Recent[0].Change.Previous);
        Assert.Null(_announced.ElementAt(announcedBefore).Change.Previous);
    }

    // SECURITY INVARIANT: a mode that cannot be read is off. The monitor does not go on asking on the strength
    // of what it read a while ago.
    [Fact]
    public async Task A_mode_that_cannot_be_read_is_off_and_that_is_said_once()
    {
        var unreadable = new InvalidOperationException("the store is not there");
        var probe = Probe.Answering(ProbeKind.EngineController, () => ProbeReply.Yes);
        var running = Start(RecoveryMode.Watch, [probe]);
        await Until(running, () => _record.Read().Evidence[ProbeKind.EngineController].IsUp, "it is watching");

        _stored = _ => throw unreadable;
        await Until(running, () => ReferenceEquals(_record.Read(), NetworkWatchRecord.SwitchedOff), "it reads the mode again");
        var asked = probe.Asked;
        var readBefore = ModeReads;
        await Until(running, () => ModeReads >= readBefore + 3, "it has tried a few more times", NetworkMonitor.ModeReadEvery);

        Assert.Equal(asked, probe.Asked);
        var said = Assert.Single(_log.Entries, entry => entry.Level >= LogLevel.Warning);
        Assert.Equal(LogLevel.Error, said.Level);
        Assert.Same(unreadable, said.Exception);
        Assert.Contains("taken to be Off", said.Message, StringComparison.Ordinal);

        // Read again, it watches again; and unreadable again, that is said again.
        Store(RecoveryMode.Watch);
        await Until(running, () => _record.Read().RecoveryMode == RecoveryMode.Watch, "it can be read again", NetworkMonitor.ModeReadEvery);
        _stored = _ => Task.FromException<RecoveryMode>(unreadable);
        await Until(running, () => ReferenceEquals(_record.Read(), NetworkWatchRecord.SwitchedOff), "it cannot be read again");

        Assert.Equal(2, _log.Entries.Count(entry => entry.Level == LogLevel.Error));
    }

    // SECURITY INVARIANT: what is stored is input. A number that is no mode is leave to do nothing.
    [Theory]
    [InlineData(2)]
    [InlineData(7)]
    [InlineData(-1)]
    [InlineData(int.MaxValue)]
    public async Task A_number_that_is_no_mode_is_off(int stored)
    {
        Assert.False(Enum.IsDefined((RecoveryMode)stored), "This number has become a mode; the test needs another.");
        var probe = Probe.Answering(ProbeKind.EngineController, () => ProbeReply.Yes);
        var running = Start((RecoveryMode)stored, [probe]);

        await Until(running, () => ModeReads >= 3, "it has read the mode a few times", NetworkMonitor.ModeReadEvery);

        Assert.Equal(0, probe.Asked);
        Assert.Same(NetworkWatchRecord.SwitchedOff, _record.Read());
        Assert.Equal(["The recovery mode is Off."], _log.Entries.Select(entry => entry.Message));
    }

    // A reading that never comes back, and does not even stop when it is told to, is a reading that failed.
    [Fact]
    public async Task A_reading_of_the_mode_that_never_comes_back_is_one_that_failed()
    {
        var probe = Probe.Answering(ProbeKind.EngineController, () => ProbeReply.Yes);
        var running = Start(RecoveryMode.Watch, [probe]);
        await Until(running, () => _record.Read().Evidence[ProbeKind.EngineController].IsUp, "it is watching");
        var neverBack = 0;

        _stored = _ =>
        {
            Interlocked.Increment(ref neverBack);
            return new TaskCompletionSource<RecoveryMode>().Task;
        };
        await Until(running, () => ReferenceEquals(_record.Read(), NetworkWatchRecord.SwitchedOff), "the reading is given up on", whileAReadingIsOut: true);
        await Until(running, () => Volatile.Read(ref neverBack) >= 3, "it has tried again, and again", NetworkMonitor.ModeReadEvery, whileAReadingIsOut: true);

        // One reading is out at a time: the next is begun only when the one before has been given up on, and
        // never on top of it. Each has its deadline on the clock for as long as the monitor waits for it.
        Assert.Equal(1, _time.MostReadingsOut);
        // Said once, however often it happens, until the mode is read again.
        var said = Assert.Single(_log.Entries, entry => entry.Level == LogLevel.Error);
        Assert.IsAssignableFrom<OperationCanceledException>(said.Exception);
    }

    // A change that is announced while a reading is out is read for again as soon as that reading is back: it
    // may have been taken before the change. Nothing here waits for the clock.
    [Fact]
    public async Task A_change_announced_while_the_mode_is_being_read_is_read_for_again_at_once()
    {
        var first = new TaskCompletionSource<RecoveryMode>(TaskCreationOptions.RunContinuationsAsynchronously);
        var probe = Probe.Answering(ProbeKind.EngineController, () => ProbeReply.Yes);
        _stored = _ => first.Task;
        var running = Run(probe);
        await Soon(() => ModeReads == 1 && _time.Sleeps >= 1, "the first reading is out");

        var sleeps = _time.Sleeps;
        _modeChanged.Changed();
        await Soon(() => _time.Sleeps > sleeps, "the announcement was taken in");
        Store(RecoveryMode.Watch);
        first.SetResult(RecoveryMode.Off);

        await Soon(() => _record.Read().RecoveryMode == RecoveryMode.Watch, "it reads again and watches");
        Assert.Equal(2, ModeReads);
        Assert.False(running.IsCompleted);
    }

    [Fact]
    public void The_stored_mode_is_read_again_every_five_seconds_and_a_reading_is_given_up_on_after_longer()
    {
        Assert.Equal(TimeSpan.FromSeconds(5), NetworkMonitor.ModeReadEvery);
        Assert.Equal(TimeSpan.FromSeconds(10), NetworkMonitor.ModeGivenUpAfter);
    }

    // A store answers on the thread that asked it, and stands still while another program holds it. That thread
    // is not the one the watch runs on: the watch goes on, and nothing says it was held up.
    [Fact]
    public async Task A_reading_of_the_mode_that_stands_still_does_not_hold_the_watch_up()
    {
        using var held = new ManualResetEventSlim();
        try
        {
            var probe = Probe.Answering(ProbeKind.EngineController, () => ProbeReply.Yes);
            var running = Start(RecoveryMode.Watch, [probe]);
            await Until(running, () => _record.Read().Evidence[ProbeKind.EngineController].IsUp, "it is watching");
            var standing = 0;

            // It does not even hand back something to wait for until the store lets go.
            _stored = _ =>
            {
                Interlocked.Increment(ref standing);
                held.Wait();
                return Task.FromResult(RecoveryMode.Watch);
            };

            // The clock is not moved while that reading is on its way to the store. A reading has a deadline
            // on this clock, and one that is given up before its thread has started never reaches the store
            // at all: moved freely, the clock would outrun a thread that a busy machine was slow to start.
            await Until(running, () => Volatile.Read(ref standing) == 1, "the reading that stands still is out");
            await Until(running, () => Turns(3), "three more turns", whileAReadingIsOut: true);

            Assert.Equal(RecoveryMode.Watch, _record.Read().RecoveryMode);
            Assert.DoesNotContain(_log.Entries, entry => entry.Level >= LogLevel.Warning);
        }
        finally
        {
            held.Set();
        }
    }

    // What is wrong with a probe is said once while the monitor watches. Switched off and on, it begins
    // afresh, and what is still wrong is said once more.
    [Fact]
    public async Task What_is_wrong_with_a_probe_is_said_again_after_the_monitor_was_switched_off_and_on()
    {
        var broken = new Probe(ProbeKind.ExitSelected, _ => throw new InvalidOperationException("a defect"));
        var running = Start(RecoveryMode.Watch, [broken, .. Working(ProbeKind.EngineController)]);
        await Until(running, () => broken.Asked >= 3, "it has been asked a few times");
        Assert.Single(_log.Entries, entry => entry.Level == LogLevel.Error);

        Store(RecoveryMode.Off);
        _modeChanged.Changed();
        await Soon(() => ReferenceEquals(_record.Read(), NetworkWatchRecord.SwitchedOff), "it is off");
        Store(RecoveryMode.Watch);
        _modeChanged.Changed();
        await Soon(() => _record.Read().RecoveryMode == RecoveryMode.Watch, "it watches again");
        var askedBefore = broken.Asked;
        await Until(running, () => broken.Asked >= askedBefore + 3, "it has been asked a few times again");

        Assert.Equal(2, _log.Entries.Count(entry => entry.Level == LogLevel.Error));
    }

    // A probe that was told to stop and has not is still out. Switched on again, the monitor does not ask it
    // on top of itself; it asks it again when it is back.
    [Fact]
    public async Task A_probe_that_would_not_stop_is_not_asked_on_top_of_itself_after_the_monitor_was_switched_off_and_on()
    {
        var back = new TaskCompletionSource<ProbeReply>(TaskCreationOptions.RunContinuationsAsynchronously);
        var deaf = new Probe(ProbeKind.ExitSelected, _ => back.Task);
        var running = Start(RecoveryMode.Watch, [deaf, .. Working(ProbeKind.EngineController)]);
        await Until(running, () => deaf.Asked == 1 && _record.Read().Evidence[ProbeKind.EngineController].IsUp, "it is watching");

        Store(RecoveryMode.Off);
        _modeChanged.Changed();
        await Soon(() => ReferenceEquals(_record.Read(), NetworkWatchRecord.SwitchedOff), "it is off");
        Store(RecoveryMode.Watch);
        _modeChanged.Changed();
        await Soon(() => _record.Read().RecoveryMode == RecoveryMode.Watch, "it watches again");
        await Until(running, () => _record.Read().Evidence[ProbeKind.EngineController].IsUp && Turns(8), "it has watched for a while again");

        Assert.Equal(1, deaf.Asked);
        Assert.Equal(SignalReading.Unknown, _record.Read().Evidence[ProbeKind.ExitSelected].Reading);

        back.SetResult(ProbeReply.Yes);
        await Until(running, () => deaf.Asked >= 2, "it is asked again, now that it is back");
    }

    // ---- watching ------------------------------------------------------------------------------------------------

    [Fact]
    public async Task Watching_it_asks_every_probe_and_announces_each_diagnosis_it_comes_to()
    {
        var probes = Working(ProbeKind.EngineController, ProbeKind.EngineTunnel, ProbeKind.ExitSelected, ProbeKind.ClientProxy);
        var running = Start(probes);

        await Until(running, () => _record.Read().Diagnosis == Diagnosis.Online, "everything that is asked is up");

        // Nothing is known; then the controller answers, which is what a fresh engine looks like, and failures
        // are not counted for a while; then all is well.
        var reading = _record.Read();
        var announced = _announced.ToArray();
        Assert.Equal([Diagnosis.Unclear, Diagnosis.Settling, Diagnosis.Online], announced.Select(diagnosed => diagnosed.Change.Current));
        Assert.Equal([null, Diagnosis.Unclear, Diagnosis.Settling], announced.Select(diagnosed => diagnosed.Change.Previous));
        Assert.Equal([FollowUp.Burst, FollowUp.Burst, FollowUp.Nothing], announced.Select(diagnosed => diagnosed.Change.Follows));
        Assert.All(probes, probe => Assert.True(probe.Asked >= Signal.SuccessesToRise, $"{probe.Kind} was asked {probe.Asked} times."));

        Assert.Equal(RecoveryMode.Watch, reading.RecoveryMode);
        Assert.Equal(announced[^1].At, reading.Since);
        Assert.Equal(announced.Select(diagnosed => (diagnosed.At, diagnosed.Change)), reading.Recent.Select(recorded => (recorded.At, recorded.Change)));
        Assert.All(probes, probe => Assert.True(reading.Evidence[probe.Kind].IsUp, $"{probe.Kind} is {reading.Evidence[probe.Kind].Reading}."));
        Assert.Equal(Evidence.Kinds, reading.SignalsSince.Keys.Order());

        // What a diagnosis was made from is kept beside it, and makes the same diagnosis again.
        Assert.All(reading.Recent, recorded => Assert.Equal(recorded.Change.Current, DiagnosisRules.Decide(recorded.Change.Evidence)));
    }

    [Fact]
    public async Task What_it_knows_can_be_read_while_it_watches()
    {
        var running = Start(Working(ProbeKind.EngineController, ProbeKind.ExitSelected));
        await Until(running, () => _record.Read().Diagnosis == Diagnosis.Online, "everything that is asked is up");

        var answer = GetNetworkWatchHandler.Handle(new GetNetworkWatch(), _record).Value;

        Assert.Equal(RecoveryMode.Watch, answer.RecoveryMode);
        Assert.Equal(Diagnosis.Online, answer.Diagnosis);
        Assert.Equal(FollowUp.Nothing, answer.WouldFollow);
        Assert.False(answer.Settling);
        Assert.Equal(NetworkState.NotAsked, answer.Network);
        Assert.Equal(Evidence.Kinds, answer.Signals.Select(signal => signal.Probe));
        Assert.All(answer.Signals, signal => Assert.Equal(
            signal.Probe is ProbeKind.EngineController or ProbeKind.ExitSelected ? SignalReading.Up : SignalReading.NotAsked,
            signal.Reading));
        Assert.All(answer.Signals, signal => Assert.NotNull(signal.Since));

        // Newest first, each with the signals it was made from.
        Assert.Equal([Diagnosis.Online, Diagnosis.Settling, Diagnosis.Unclear], answer.Recent.Select(change => change.Diagnosis));
        Assert.All(answer.Recent, change => Assert.Equal(Evidence.Kinds.Length, change.Signals.Count));
        Assert.True(answer.Recent[1].Settling);
    }

    [Fact]
    public void While_it_is_off_there_is_nothing_to_read_but_that()
    {
        var answer = GetNetworkWatchHandler.Handle(new GetNetworkWatch(), _record).Value;

        Assert.Equal(RecoveryMode.Off, answer.RecoveryMode);
        Assert.Null(answer.Diagnosis);
        Assert.Null(answer.WouldFollow);
        Assert.Null(answer.Since);
        Assert.False(answer.Bursting);
        Assert.Empty(answer.Recent);
        Assert.All(answer.Signals, signal => Assert.Equal((SignalReading.NotAsked, null, 0), (signal.Reading, signal.Since, signal.FailingForSeconds)));
    }

    [Fact]
    public async Task A_fault_is_announced_with_what_it_would_call_for_and_recovers_when_the_answers_do()
    {
        var engineAnswers = true;
        var controller = Probe.Answering(ProbeKind.EngineController, () => ProbeReply.From(Volatile.Read(ref engineAnswers)));
        var running = Start([controller, .. Working(ProbeKind.ExitSelected, ProbeKind.ClientProxy)]);
        await Until(running, () => _record.Read().Diagnosis == Diagnosis.Online, "everything that is asked is up");

        Volatile.Write(ref engineAnswers, false);
        await Until(running, () => _record.Read().Diagnosis == Diagnosis.EngineDown, "the controller has been silent long enough");

        var fault = _announced.Last(diagnosed => diagnosed.Change.Current == Diagnosis.EngineDown);
        Assert.Equal(FollowUp.Recovery, fault.Change.Follows);
        Assert.True(fault.Change.Evidence[ProbeKind.EngineController].IsDownFor(DiagnosisRules.Sustained));
        var answer = GetNetworkWatchHandler.Handle(new GetNetworkWatch(), _record).Value;
        Assert.Equal(FollowUp.Recovery, answer.WouldFollow);
        Assert.True(answer.Signals.Single(signal => signal.Probe == ProbeKind.EngineController).FailingForSeconds >= DiagnosisRules.Sustained.TotalSeconds);

        Volatile.Write(ref engineAnswers, true);
        await Until(running, () => _record.Read().Diagnosis == Diagnosis.Online, "the controller answers again");

        // One answer ends the silence without yet saying that the engine is up. The second does, and an engine
        // that answers again is a fresh engine, whose first requests are slow.
        var after = _announced.SkipWhile(diagnosed => diagnosed != fault).Skip(1).Select(diagnosed => diagnosed.Change.Current);
        Assert.Equal([Diagnosis.Unclear, Diagnosis.Settling, Diagnosis.Online], after);
    }

    // ---- time that went missing ----------------------------------------------------------------------------------

    // SECURITY INVARIANT: the clock the monitor counts by stops while the Mac sleeps, so a reading from before a
    // sleep would look fresh for ever. The monitor sees for itself that the wall clock ran ahead, and forgets
    // what it knew: nothing is diagnosed from before the sleep.
    [Fact]
    public async Task A_mac_that_slept_is_noticed_and_what_was_known_before_is_forgotten()
    {
        var probes = Working(ProbeKind.EngineController, ProbeKind.LinkPrimary, ProbeKind.ExitSelected);
        var running = Start(probes);
        await Until(running, () => _record.Read().Diagnosis == Diagnosis.Online, "everything that is asked is up");
        var before = _announced.Count;
        var askedBefore = probes.Sum(probe => probe.Asked);

        _time.Sleep(TimeSpan.FromHours(3));
        await Until(running, () => _announced.Count > before, "the sleep is noticed");

        var noticed = _announced.ElementAt(before).Change;
        Assert.Equal(Diagnosis.Settling, noticed.Current);
        Assert.All(noticed.Evidence.Signals.Where(signal => signal.Value.IsAsked), signal => Assert.Equal(SignalReading.Unknown, signal.Value.Reading));
        var said = Assert.Single(_log.Entries, entry => entry.Message.Contains("slept", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Information, said.Level);
        Assert.Contains("10800", said.Message, StringComparison.Ordinal);

        // Everything is asked again, and it says online again by itself.
        await Until(running, () => _record.Read().Diagnosis == Diagnosis.Online, "everything is up again");
        Assert.True(probes.Sum(probe => probe.Asked) >= askedBefore + (probes.Count * Signal.SuccessesToRise));
        Assert.DoesNotContain(_log.Entries, entry => entry.Level >= LogLevel.Warning);
    }

    [Fact]
    public async Task A_wall_clock_that_is_set_back_or_a_little_forward_is_not_a_sleep()
    {
        var running = Start(Working(ProbeKind.EngineController, ProbeKind.ExitSelected));
        await Until(running, () => _record.Read().Diagnosis == Diagnosis.Online, "everything that is asked is up");
        var before = _announced.Count;

        _time.Sleep(TimeSpan.FromHours(-2));
        await Until(running, () => _record.Read().Evidence[ProbeKind.EngineController].IsUp && _time.Slept == TimeSpan.FromHours(-2) && Turns(3), "three more turns");
        _time.Sleep(NetworkMonitor.Slept - TimeSpan.FromSeconds(1));
        await Until(running, () => Turns(3), "three more turns");

        Assert.Equal(before, _announced.Count);
        Assert.Equal(Diagnosis.Online, _record.Read().Diagnosis);
        Assert.DoesNotContain(_log.Entries, entry => entry.Message.Contains("slept", StringComparison.Ordinal));
    }

    // Deadlines run out while a process is stopped or starved, for no fault of what was asked. A loop that comes
    // round far later than it ever means to has been held up, and does not believe what it heard across the gap.
    [Fact]
    public async Task A_monitor_that_was_held_up_does_not_count_what_it_heard_across_the_gap()
    {
        // The engine's controller answers until the monitor is held up, and not in the moment it comes back:
        // which is what a deadline that ran out during the gap looks like.
        var heldUp = false;
        var controller = Probe.Answering(ProbeKind.EngineController, () => ProbeReply.From(!Volatile.Read(ref heldUp)));
        var running = Start([controller, .. Working(ProbeKind.LinkPrimary, ProbeKind.ExitSelected)]);
        await Until(running, () => _record.Read().Diagnosis == Diagnosis.Online, "everything that is asked is up");
        var before = _announced.Count;

        // More than ten seconds in one step: by the clock alone, long enough for "silent for ten seconds".
        Volatile.Write(ref heldUp, true);
        _time.Advance(NetworkMonitor.LongestSleep + NetworkMonitor.HeldUp + TimeSpan.FromSeconds(20));
        await Until(running, () => _announced.Count > before, "the gap is noticed");
        Volatile.Write(ref heldUp, false);
        await Until(running, () => _record.Read().Diagnosis == Diagnosis.Online, "everything is up again");

        Assert.Equal(Diagnosis.Settling, _announced.ElementAt(before).Change.Current);
        Assert.DoesNotContain(_announced.Skip(before), diagnosed => diagnosed.Change.Follows is FollowUp.Recovery or FollowUp.SoftResetThenRecovery);
        // The gap as the loop saw it: the step above, and whatever part of a second it had not yet come round for.
        var said = Assert.Single(_log.Entries, entry => entry.Level == LogLevel.Warning);
        var seconds = int.Parse(System.Text.RegularExpressions.Regex.Match(said.Message, @"did not run for (\d+) seconds").Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture);
        Assert.InRange(seconds, 26, 29);
    }

    // ---- its probes ----------------------------------------------------------------------------------------------

    // A probe answers; it does not throw for what it finds. One that throws has a defect, and that must not be
    // taken for an answer about the network, or stop the others.
    [Fact]
    public async Task A_probe_that_throws_says_nothing_and_does_not_stop_the_others()
    {
        var defect = new InvalidOperationException("a defect in the probe");
        var throws = true;
        var broken = new Probe(ProbeKind.EngineController, _ => Volatile.Read(ref throws) ? throw defect : Task.FromResult(ProbeReply.Yes));
        var working = Probe.Answering(ProbeKind.ExitSelected, () => ProbeReply.Yes);
        var running = Start([broken, working]);

        await Until(running, () => _record.Read().Evidence[ProbeKind.ExitSelected].IsUp && broken.Asked >= 3, "the other probe is up");

        Assert.False(running.IsCompleted);
        Assert.Equal(SignalReading.Unknown, _record.Read().Evidence[ProbeKind.EngineController].Reading);
        Assert.Equal(Diagnosis.Unclear, _record.Read().Diagnosis);

        // It is asked every few seconds for as long as the program runs, so the defect is said once.
        var logged = Assert.Single(_log.Entries, entry => entry.Level >= LogLevel.Warning);
        Assert.Equal((LogLevel.Error, defect), (logged.Level, logged.Exception));
        Assert.Contains("EngineController", logged.Message, StringComparison.Ordinal);

        // And said again when it comes back after the probe had answered in between.
        Volatile.Write(ref throws, false);
        await Until(running, () => _record.Read().Evidence[ProbeKind.EngineController].IsUp, "the probe answers");
        Volatile.Write(ref throws, true);
        var askedBefore = broken.Asked;
        await Until(running, () => broken.Asked >= askedBefore + 3, "the probe has thrown again");
        Assert.Equal(2, _log.Entries.Count(entry => entry.Level == LogLevel.Error));
    }

    [Fact]
    public async Task A_probe_that_has_not_come_back_is_not_asked_again_on_top_of_itself_and_is_given_up_on()
    {
        var began = _time.GetUtcNow();
        var given = new ConcurrentQueue<CancellationToken>();
        var stuck = new Probe(ProbeKind.ExitSelected, async token =>
        {
            given.Enqueue(token);
            await Task.Delay(Timeout.InfiniteTimeSpan, token);
            return ProbeReply.Yes;
        });
        var working = Probe.Answering(ProbeKind.EngineController, () => ProbeReply.Yes);
        var running = Start([stuck, working]);

        // Its time comes round again and again in these seconds, and it is still being asked.
        await Until(running, () => _time.GetUtcNow() - began >= TimeSpan.FromSeconds(25), "twenty-five seconds have gone by");
        Assert.Equal(1, stuck.Asked);
        Assert.True(working.Asked >= 3, $"The other probe was asked {working.Asked} times.");
        Assert.True(_record.Read().Evidence[ProbeKind.EngineController].IsUp);
        Assert.DoesNotContain(_log.Entries, entry => entry.Level >= LogLevel.Warning);

        await Until(running, () => stuck.Asked >= 2, "the probe is asked again");

        Assert.True(_time.GetUtcNow() - began >= NetworkMonitor.GivenUpAfter);
        Assert.True(given.First().IsCancellationRequested);
        Assert.Equal(SignalReading.Unknown, _record.Read().Evidence[ProbeKind.ExitSelected].Reading);
        var logged = Assert.Single(_log.Entries, entry => entry.Level == LogLevel.Warning);
        Assert.Contains("ExitSelected", logged.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Two_probes_for_one_question_is_a_mistake_in_how_the_program_is_put_together()
    {
        // Whatever the mode: it is how the program is put together that is wrong.
        var monitor = Monitor(RecoveryMode.Off, [.. Working(ProbeKind.EngineController, ProbeKind.EngineController)]);

        await Assert.ThrowsAsync<ArgumentException>(() => monitor.RunAsync(_stopping.Token));
    }

    [Fact]
    public async Task With_no_probes_it_watches_and_knows_nothing()
    {
        var running = Start([]);

        await Until(running, () => _record.Read().Diagnosis is not null, "it comes to a diagnosis");

        Assert.Equal(Diagnosis.Unclear, _record.Read().Diagnosis);
        Assert.All(_record.Read().Evidence.Signals, signal => Assert.Equal(SignalReading.NotAsked, signal.Value.Reading));
    }

    // ---- what it keeps -------------------------------------------------------------------------------------------

    [Fact]
    public async Task It_remembers_the_newest_changes_and_no_more_than_it_says()
    {
        // Two answers that bring the signal up and three that bring it down, round and round.
        var asked = 0;
        var link = Probe.Answering(ProbeKind.LinkPrimary, () => ProbeReply.From(Interlocked.Increment(ref asked) % 5 is 1 or 2));
        var running = Start([link]);

        await Until(running, () => _record.Read().Recent.Count == NetworkMonitor.Remembered && _announced.Count >= NetworkMonitor.Remembered + 4, "it has more changes than it keeps");

        var reading = _record.Read();
        var announced = _announced.Select(diagnosed => diagnosed.Change).ToList();
        var newest = announced.LastIndexOf(reading.Recent[^1].Change);
        Assert.True(newest >= NetworkMonitor.Remembered);
        Assert.Equal(announced[(newest - NetworkMonitor.Remembered + 1)..(newest + 1)], reading.Recent.Select(recorded => recorded.Change));
        Assert.Equal(NetworkMonitor.Remembered, GetNetworkWatchHandler.Handle(new GetNetworkWatch(), _record).Value.Recent.Count);
    }

    [Fact]
    public async Task A_diagnosis_that_cannot_be_announced_is_still_recorded_and_the_watch_goes_on()
    {
        var unannounced = new InvalidOperationException("nobody is listening");
        var monitor = new NetworkMonitor(
            Working(ProbeKind.EngineController, ProbeKind.ExitSelected),
            _ => Task.FromResult(RecoveryMode.Watch),
            _modeChanged,
            _record,
            (_, _) => throw unannounced,
            _time,
            _log);
        var running = Task.Run(() => monitor.RunAsync(_stopping.Token));

        await Until(running, () => _record.Read().Diagnosis == Diagnosis.Online, "everything that is asked is up");

        Assert.False(running.IsCompleted);
        Assert.Equal([Diagnosis.Unclear, Diagnosis.Settling, Diagnosis.Online], _record.Read().Recent.Select(recorded => recorded.Change.Current));
        var errors = _log.Entries.Where(entry => entry.Level == LogLevel.Error).ToList();
        Assert.Equal(3, errors.Count);
        Assert.All(errors, error => Assert.Same(unannounced, error.Exception));
        Assert.Contains("Online", errors[^1].Message, StringComparison.Ordinal);
    }

    // ---- stopping ------------------------------------------------------------------------------------------------

    [Fact]
    public async Task Stopped_it_lets_go_of_its_probes_and_what_there_is_to_read_says_off()
    {
        var given = new ConcurrentQueue<CancellationToken>();
        var stuck = new Probe(ProbeKind.ExitSelected, async token =>
        {
            given.Enqueue(token);
            await Task.Delay(Timeout.InfiniteTimeSpan, token);
            return ProbeReply.Yes;
        });
        var running = Start([stuck, .. Working(ProbeKind.EngineController)]);
        await Until(running, () => stuck.Asked == 1 && _record.Read().Evidence[ProbeKind.EngineController].IsUp, "it is watching");

        await _stopping.CancelAsync();
        await running.WaitAsync(Patience);

        Assert.True(running.IsCompletedSuccessfully);
        Assert.True(given.Single().IsCancellationRequested);
        Assert.Same(NetworkWatchRecord.SwitchedOff, _record.Read());
        Assert.DoesNotContain(_log.Entries, entry => entry.Level >= LogLevel.Warning);
    }

    // ---- the pieces ----------------------------------------------------------------------------------------------

    private int ModeReads => Volatile.Read(ref _modeReads);

    /// <summary>What the store says from now on. Nothing tells the monitor: it has to read it, or be signalled.</summary>
    private void Store(RecoveryMode mode) => _stored = _ => Task.FromResult(mode);

    private NetworkMonitor Monitor(RecoveryMode mode, params INetworkProbe[] probes)
    {
        Store(mode);
        return Monitor(probes);
    }

    // Reads whatever the store says at the time it is asked.
    private NetworkMonitor Monitor(params INetworkProbe[] probes) => new(
        probes,
        cancellation =>
        {
            Interlocked.Increment(ref _modeReads);
            return _stored(cancellation);
        },
        _modeChanged,
        _record,
        (diagnosed, _) =>
        {
            _announced.Enqueue(diagnosed);
            return ValueTask.CompletedTask;
        },
        _time,
        _log);

    private Task Start(IReadOnlyList<Probe> probes) => Start(RecoveryMode.Watch, probes);

    private Task Start(RecoveryMode mode, IReadOnlyList<Probe> probes)
    {
        var monitor = Monitor(mode, [.. probes]);
        return Task.Run(() => monitor.RunAsync(_stopping.Token));
    }

    private Task Run(params INetworkProbe[] probes)
    {
        var monitor = Monitor(probes);
        return Task.Run(() => monitor.RunAsync(_stopping.Token));
    }

    private static List<Probe> Working(params ProbeKind[] kinds) => [.. kinds.Select(kind => Probe.Answering(kind, () => ProbeReply.Yes))];

    /// <summary>
    /// Moves the clock a step at a time until something holds, letting the monitor get back to sleep between
    /// steps, so that it sees every second go by. Gives up, and says what was waited for, when it never holds.
    /// While it watches the monitor never sleeps longer than a second, which is the step; off, it sleeps until
    /// it reads the mode again, and a test that waits for that says so.
    /// </summary>
    private async Task Until(Task running, Func<bool> holds, string what, TimeSpan? step = null, bool whileAReadingIsOut = false)
    {
        var waited = Stopwatch.StartNew();
        while (!holds())
        {
            if (running.IsCompleted)
            {
                await running;
                Assert.Fail($"The monitor ended before {what}.");
            }

            Assert.True(waited.Elapsed < Patience, $"The monitor never got to where {what}.");

            // The mode is read on another thread, and a reading has a deadline of its own on this clock. The
            // clock is not moved under one that is on its way: a step that takes the test no time at all
            // would be seconds of that reading's. A test whose reading is meant to stay out says so.
            if (!whileAReadingIsOut && _time.ReadingsOut > 0)
            {
                await Task.Yield();
                continue;
            }

            var sleeps = _time.Sleeps;
            _time.Advance(step ?? Step);
            while (_time.Sleeps == sleeps && !running.IsCompleted && waited.Elapsed < Patience)
            {
                await Task.Yield();
            }
        }
    }

    /// <summary>Waits for something that happens without the clock moving. Gives up, and says what was waited for.</summary>
    private static async Task Soon(Func<bool> holds, string what)
    {
        var waited = Stopwatch.StartNew();
        while (!holds())
        {
            Assert.True(waited.Elapsed < Patience, $"It never came about that {what}.");
            await Task.Delay(TimeSpan.FromMilliseconds(5));
        }
    }

    // Lets the monitor come round a few more times, so that what it would have done by then is done.
    private bool Turns(int more)
    {
        _turnsFrom ??= _time.Sleeps;
        if (_time.Sleeps < _turnsFrom + more)
        {
            return false;
        }

        _turnsFrom = null;
        return true;
    }

    /// <summary>
    /// A clock the test moves, which also counts how often the monitor has gone to sleep on it. Its wall clock
    /// can be moved apart from the clock that timers run by, as a Mac's is by sleeping.
    /// </summary>
    private sealed class Clock : FakeTimeProvider
    {
        private int _sleeps;
        private int _readingsOut;
        private int _mostReadingsOut;
        private long _slept;

        public int Sleeps => Volatile.Read(ref _sleeps);

        /// <summary>The readings of the mode that are on their way: each has a deadline on this clock for as long as it is out.</summary>
        public int ReadingsOut => Volatile.Read(ref _readingsOut);

        /// <summary>The most readings that were ever out at once.</summary>
        public int MostReadingsOut => Volatile.Read(ref _mostReadingsOut);

        public TimeSpan Slept => TimeSpan.FromTicks(Interlocked.Read(ref _slept));

        /// <summary>The Mac sleeps: the wall clock moves on, and the clock that timers run by stands still.</summary>
        public void Sleep(TimeSpan duration) => Interlocked.Add(ref _slept, duration.Ticks);

        public override DateTimeOffset GetUtcNow() => base.GetUtcNow() + Slept;

        // The clock that timers run by, and that a sleep does not move. The one this is built on takes it from
        // its wall clock, which here is no longer the same thing.
        public override long GetTimestamp() => base.GetUtcNow().Ticks;

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            var timer = base.CreateTimer(callback, state, dueTime, period);

            // Counted once the timer is there to be woken. The monitor's own sleeps are the short ones: a
            // second while it watches, and until it reads the mode again while it is off. The long ones are
            // how long it waits before it gives up on a probe, or on a reading of the mode.
            if (dueTime <= NetworkMonitor.ModeReadEvery)
            {
                Interlocked.Increment(ref _sleeps);
            }

            if (dueTime == NetworkMonitor.ModeGivenUpAfter)
            {
                var nowOut = Interlocked.Increment(ref _readingsOut);
                int most;
                while (nowOut > (most = Volatile.Read(ref _mostReadingsOut)) && Interlocked.CompareExchange(ref _mostReadingsOut, nowOut, most) != most)
                {
                }

                return new UntilGone(timer, () => Interlocked.Decrement(ref _readingsOut));
            }

            return timer;
        }

        // A timer that says when it is done with.
        private sealed class UntilGone(ITimer timer, Action gone) : ITimer
        {
            private int _gone;

            public bool Change(TimeSpan dueTime, TimeSpan period) => timer.Change(dueTime, period);

            public void Dispose()
            {
                timer.Dispose();
                Gone();
            }

            public async ValueTask DisposeAsync()
            {
                await timer.DisposeAsync();
                Gone();
            }

            private void Gone()
            {
                if (Interlocked.Exchange(ref _gone, 1) == 0)
                {
                    gone();
                }
            }
        }
    }

    private sealed class Probe(ProbeKind kind, Func<CancellationToken, Task<ProbeReply>> ask) : INetworkProbe
    {
        private int _asked;

        public int Asked => Volatile.Read(ref _asked);

        public ProbeKind Kind => kind;

        public static Probe Answering(ProbeKind kind, Func<ProbeReply> reply) => new(kind, _ => Task.FromResult(reply()));

        public Task<ProbeReply> AskAsync(CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _asked);
            return ask(cancellationToken);
        }
    }
}
