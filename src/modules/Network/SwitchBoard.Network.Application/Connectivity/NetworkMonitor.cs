using System.Collections.Concurrent;
using System.Collections.Immutable;
using Microsoft.Extensions.Logging;
using SwitchBoard.Network.Abstractions.Connectivity;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Connectivity;

namespace SwitchBoard.Network.Application.Connectivity;

/// <summary>Tells whoever cares that the diagnosis changed. In the running program that is the message bus.</summary>
internal delegate ValueTask DiagnosisAnnouncer(NetworkDiagnosed diagnosed, CancellationToken cancellationToken);

/// <summary>Reads the recovery mode from where it is kept. In the running program that is the module's store.</summary>
internal delegate Task<RecoveryMode> RecoveryModeReader(CancellationToken cancellationToken);

/// <summary>
/// Drives the watch: asks each probe when its time has come, hands the watch what it answered, and announces
/// each change of diagnosis. All judgement is the watch's. This is only the part that waits, and the part that
/// knows whether it may ask at all: it reads the recovery mode, and under <see cref="RecoveryMode.Off"/> it
/// asks nothing.
/// </summary>
/// <remarks>
/// Watch before acting. It records what a diagnosis would call for and does none of it: it restarts nothing,
/// resets nothing, and asks nothing of the broker.
/// </remarks>
// SECURITY INVARIANT: the monitor is handed nothing it could act with. What it is given is listed here, and none
// of it reaches an engine except to ask a probe's question: no gateway to the engine, no bus to send a command
// on, no broker. Of the store it has one thing, a way to read the mode, and no way to write it. Acting on a
// diagnosis is another part, with its own switch, and is not built into this one.
internal sealed class NetworkMonitor(
    IEnumerable<INetworkProbe> probes,
    RecoveryModeReader readMode,
    RecoveryModeSignal modeChanged,
    NetworkWatchRecord record,
    DiagnosisAnnouncer announce,
    TimeProvider time,
    ILogger<NetworkMonitor> logger) : INetworkMonitor
{
    /// <summary>The changes of diagnosis kept in memory for whoever asks. The store that keeps them for good comes with telemetry.</summary>
    internal const int Remembered = 200;

    /// <summary>A probe has a deadline of its own. One that has not come back by this one is given up on.</summary>
    internal static readonly TimeSpan GivenUpAfter = TimeSpan.FromSeconds(30);

    /// <summary>
    /// How often the stored recovery mode is read again. A change made by another program, which is how the
    /// command changes it, takes effect within this. One made in this program takes effect at once.
    /// </summary>
    internal static readonly TimeSpan ModeReadEvery = TimeSpan.FromSeconds(5);

    /// <summary>A reading of the stored mode that has not come back by this is a reading that failed.</summary>
    internal static readonly TimeSpan ModeGivenUpAfter = TimeSpan.FromSeconds(10);

    /// <summary>
    /// How far the wall clock has to have run ahead of the clock that stops in sleep, between two turns of the
    /// loop, for the Mac to have slept.
    /// </summary>
    internal static readonly TimeSpan Slept = TimeSpan.FromSeconds(5);

    /// <summary>How much later than it meant to the loop has to come round for the monitor itself to have been held up.</summary>
    internal static readonly TimeSpan HeldUp = TimeSpan.FromSeconds(5);

    internal static readonly TimeSpan LongestSleep = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan ShortestSleep = TimeSpan.FromMilliseconds(25);

    // Whether it has been said that the mode cannot be read, and it has not been read since.
    private volatile bool _modeUnread;

    public async Task RunAsync(CancellationToken stopping)
    {
        // Two probes that answer the same question would be a mistake in how the program is put together.
        var asking = probes.ToDictionary(probe => probe.Kind);
        var started = time.GetTimestamp();

        // SECURITY INVARIANT: the monitor asks nothing until it has read that it may. It starts off, and it is
        // off again whenever the stored mode says so, is no mode, or cannot be read.
        var mode = RecoveryMode.Off;
        var modeWasRead = false;
        Task<RecoveryMode>? modeBeingRead = null;
        var readModeAgainAt = TimeSpan.Zero;
        Watching? watching = null;

        // What a stretch of watching that ended was still waiting for. All of it was told to stop; a probe that
        // has not stopped yet is not asked again on top of itself by the next stretch.
        IReadOnlyList<KeyValuePair<ProbeKind, Task<ProbeReply>>> stillOut = [];

        try
        {
            while (true)
            {
                stopping.ThrowIfCancellationRequested();
                var now = time.GetElapsedTime(started);

                // One reading of the mode is out at a time. A reading that is back is taken in first, so that
                // a change announced while it was out is read for again in this same turn: that reading may
                // have been taken before the change.
                if (modeBeingRead is { IsCompleted: true })
                {
                    var read = await modeBeingRead;
                    modeBeingRead = null;
                    SayWhatTheModeIs(read, mode, modeWasRead);
                    mode = read;
                    modeWasRead = true;
                }

                if (modeChanged.Take())
                {
                    readModeAgainAt = now;
                }

                if (modeBeingRead is null && now >= readModeAgainAt)
                {
                    modeBeingRead = ReadModeAsync(stopping);
                    readModeAgainAt = now + ModeReadEvery;
                }

                if (mode == RecoveryMode.Off)
                {
                    if (watching is not null)
                    {
                        // Switched off: what is being asked is let go of, and what was known is dropped. A
                        // monitor that is switched on again begins as one that was just started.
                        watching.Dispose();
                        stillOut = watching.StillOut();
                        watching = null;
                        record.Write(NetworkWatchRecord.SwitchedOff);
                        logger.LogInformation("The network monitor is off. It asks nothing, and what it knew is dropped.");
                    }

                    // Until the mode is to be read again, or the reading that is out is back, or a change is
                    // announced. Off, the monitor wakes for nothing else.
                    var untilRead = modeBeingRead is null ? readModeAgainAt - now : ModeReadEvery;
                    await SleepAsync(Within(untilRead, ModeReadEvery), [modeChanged.Raised, .. Out(modeBeingRead)], stopping);
                    continue;
                }

                if (watching is null)
                {
                    watching = new Watching(asking.Keys, time.GetTimestamp(), stopping, stillOut);
                    stillOut = [];
                    logger.LogInformation(
                        "The network monitor is watching with {Count} probes. It records what each diagnosis would call for and does none of it.",
                        asking.Count);
                }

                var untilDue = await WatchAsync(watching, asking, mode, stopping);
                await SleepAsync(Within(untilDue, LongestSleep), [modeChanged.Raised, .. Out(modeBeingRead), .. watching.BeingAsked.Values], stopping);
            }
        }
        catch (OperationCanceledException) when (stopping.IsCancellationRequested)
        {
            // Stopped, as asked.
        }
        finally
        {
            watching?.Dispose();
            record.Write(NetworkWatchRecord.SwitchedOff);
        }
    }

    // One turn of watching. Answers how long it is until the next probe is due.
    private async Task<TimeSpan> WatchAsync(Watching watching, Dictionary<ProbeKind, INetworkProbe> asking, RecoveryMode mode, CancellationToken stopping)
    {
        var watch = watching.Watch;
        var now = time.GetElapsedTime(watching.Started);

        // The loop comes round every second at the latest, so it can see for itself that time went missing, and
        // it says so before it takes in anything that was heard across the gap.
        if (watching.LastTurn is { } last && WhatHappenedSince(last, now) is { } happened)
        {
            watch.Triggered(happened, now);
        }

        watching.LastTurn = (now, time.GetUtcNow());

        foreach (var (kind, reply) in watching.BeingAsked.Where(asked => asked.Value.IsCompleted).ToList())
        {
            watching.BeingAsked.Remove(kind);
            watch.Heard(kind, await reply, now);
        }

        // The watch does not name a probe whose answer is still out, so none is asked on top of itself.
        foreach (var kind in watch.Due(now))
        {
            watch.Asked(kind, now);
            watching.BeingAsked[kind] = AskAsync(asking[kind], watching);
        }

        if (watch.Conclude(now) is { } change)
        {
            var diagnosed = new NetworkDiagnosed(time.GetUtcNow(), change);
            watching.DiagnosedAt = diagnosed.At;
            watching.Recent = watching.Recent.Add(new RecordedDiagnosis(diagnosed.At, change));
            if (watching.Recent.Count > Remembered)
            {
                watching.Recent = watching.Recent.RemoveAt(0);
            }

            await AnnounceAsync(diagnosed, stopping);
        }

        var evidence = watch.EvidenceAt(now);
        foreach (var (kind, signal) in evidence.Signals)
        {
            if (!watching.Readings.TryGetValue(kind, out var known) || known.Reading != signal.Reading)
            {
                watching.Readings[kind] = (signal.Reading, time.GetUtcNow());
            }
        }

        record.Write(new WatchReading(
            mode,
            watch.Diagnosis,
            watching.DiagnosedAt,
            watch.IsBursting(now),
            evidence,
            watching.Readings.ToImmutableDictionary(reading => reading.Key, reading => reading.Value.Since),
            watching.Recent));

        return watch.NextDue() - now;
    }

    // SECURITY INVARIANT: a mode that cannot be read is off, and so is one that is no mode. The monitor does not
    // go on asking on the strength of what it read a while ago, and it does not take a number it does not know
    // for leave to do anything. A reading that never comes back is one that failed, whatever it was waiting on.
    private async Task<RecoveryMode> ReadModeAsync(CancellationToken stopping)
    {
        using var givingUp = new CancellationTokenSource(ModeGivenUpAfter, time);
        using var either = CancellationTokenSource.CreateLinkedTokenSource(stopping, givingUp.Token);
        try
        {
            // On another thread, and waited for only so long. A store answers an asynchronous question on the
            // thread that asked it, and when another program holds the store that thread stands still: it
            // must not be the one the watch runs on.
            var mode = await Task.Run(() => readMode(either.Token), either.Token).WaitAsync(either.Token);
            _modeUnread = false;
            return Enum.IsDefined(mode) ? mode : RecoveryMode.Off;
        }
        catch (OperationCanceledException) when (stopping.IsCancellationRequested)
        {
            return RecoveryMode.Off;
        }
        catch (Exception unread)
        {
            if (!_modeUnread)
            {
                _modeUnread = true;
                logger.LogError(
                    unread,
                    "The recovery mode could not be read, so it is taken to be {Mode}: nothing is asked until it can be read. This is said once, until it is read again.",
                    RecoveryMode.Off);
            }

            return RecoveryMode.Off;
        }
    }

    // Every change of mode the monitor sees is said, whoever made it and however: through the API, by the
    // command, or by someone writing the store around both.
    private void SayWhatTheModeIs(RecoveryMode read, RecoveryMode before, bool wasRead)
    {
        if (!wasRead)
        {
            logger.LogInformation("The recovery mode is {Mode}.", read);
        }
        else if (read != before)
        {
            logger.LogInformation("The recovery mode is now {Mode}; it was {Previous}.", read, before);
        }
    }

    // The Mac slept when the wall clock ran well ahead of the clock that stops in sleep. The monitor was held up
    // when even that clock says the loop came round much later than it ever means to: its process was stopped
    // or starved, and deadlines ran out in that time for no fault of what was asked. Either way, what was
    // known before is not known now.
    private Trigger? WhatHappenedSince((TimeSpan Now, DateTimeOffset OnTheWall) last, TimeSpan now)
    {
        var passed = now - last.Now;
        var onTheWall = time.GetUtcNow() - last.OnTheWall;
        if (onTheWall - passed > Slept)
        {
            logger.LogInformation(
                "The Mac slept for about {Seconds} seconds. What the network monitor knew before is forgotten, and it asks again.",
                Math.Round((onTheWall - passed).TotalSeconds));
            return Trigger.MachineWoke;
        }

        if (passed > LongestSleep + HeldUp)
        {
            logger.LogWarning(
                "The network monitor did not run for {Seconds} seconds. What it heard across that gap is not counted, and it asks again.",
                Math.Round(passed.TotalSeconds));
            return Trigger.MonitorStalled;
        }

        return null;
    }

    // Until the time is up or any of what it is waiting for happens, whichever is first: a probe that is being
    // asked comes back, the mode that is being read is read, or a change of mode is announced.
    private async Task SleepAsync(TimeSpan sleep, IEnumerable<Task> orUntil, CancellationToken stopping)
    {
        using var waking = CancellationTokenSource.CreateLinkedTokenSource(stopping);
        try
        {
            await Task.WhenAny([Task.Delay(sleep, time, waking.Token), .. orUntil]);
        }
        finally
        {
            await waking.CancelAsync();
        }
    }

    // Never for long: while it watches, a trigger, when there are any, must not wait behind a long sleep.
    private static TimeSpan Within(TimeSpan sleep, TimeSpan longest) =>
        sleep < ShortestSleep ? ShortestSleep : sleep > longest ? longest : sleep;

    private static IEnumerable<Task> Out(Task? beingRead) => beingRead is null ? [] : [beingRead];

    // A diagnosis that cannot be announced is still the diagnosis, and it is in what the monitor remembers.
    // Whatever is the matter with announcing must not end the watch.
    private async Task AnnounceAsync(NetworkDiagnosed diagnosed, CancellationToken stopping)
    {
        try
        {
            await announce(diagnosed, stopping);
        }
        catch (Exception unannounced) when (unannounced is not OperationCanceledException || !stopping.IsCancellationRequested)
        {
            logger.LogError(unannounced, "The diagnosis {Diagnosis} could not be announced. It is kept in what the monitor remembers.", diagnosed.Change.Current);
        }
    }

    private async Task<ProbeReply> AskAsync(INetworkProbe probe, Watching watching)
    {
        var stopping = watching.Ending;
        var complainedAbout = watching.ComplainedAbout;
        using var givingUp = new CancellationTokenSource(GivenUpAfter, time);
        using var either = CancellationTokenSource.CreateLinkedTokenSource(stopping, givingUp.Token);
        try
        {
            var reply = await probe.AskAsync(either.Token);
            complainedAbout.TryRemove(probe.Kind, out _);
            return reply;
        }
        catch (OperationCanceledException) when (stopping.IsCancellationRequested)
        {
            return ProbeReply.CouldNotAsk;
        }
        catch (OperationCanceledException)
        {
            if (complainedAbout.TryAdd(probe.Kind, true))
            {
                logger.LogWarning(
                    "The probe {Probe} did not come back within {Seconds} seconds and was given up on. This is said once, until it answers again.",
                    probe.Kind,
                    GivenUpAfter.TotalSeconds);
            }

            return ProbeReply.CouldNotAsk;
        }
        catch (Exception defect)
        {
            // A probe answers; it does not throw for what it finds. One that throws has a defect, and a defect in
            // one probe must not stop the others or be taken for an answer about the network.
            if (complainedAbout.TryAdd(probe.Kind, true))
            {
                logger.LogError(
                    defect,
                    "The probe {Probe} failed in a way that is a defect in the probe, not an answer. This is said once, until it answers again.",
                    probe.Kind);
            }

            return ProbeReply.CouldNotAsk;
        }
    }

    /// <summary>Spreads the first round over a second and a half, so that the probes do not all leave at once.</summary>
    private static TimeSpan StartsAfter(ProbeKind kind) => TimeSpan.FromMilliseconds(125 * ((int)kind - 1));

    /// <summary>
    /// What one stretch of watching holds, from the mode becoming one under which the monitor asks until it is
    /// off again or the program stops. Time in it is counted from its own beginning.
    /// </summary>
    private sealed class Watching : IDisposable
    {
        private readonly CancellationTokenSource _ending;

        public Watching(IEnumerable<ProbeKind> asked, long started, CancellationToken stopping, IEnumerable<KeyValuePair<ProbeKind, Task<ProbeReply>>> stillOut)
        {
            _ending = CancellationTokenSource.CreateLinkedTokenSource(stopping);
            Ending = _ending.Token;
            Watch = new Watch(WatchRules.Default, asked, StartsAfter);
            Started = started;

            // A question the stretch before this one put, and that has not come back although it was told to.
            // It counts as asked, so that its probe is not asked on top of itself, and as nothing when it does
            // come back: whatever it says was asked before this stretch began.
            foreach (var (kind, question) in stillOut)
            {
                Watch.Asked(kind, TimeSpan.Zero);
                BeingAsked[kind] = AsNothing(question);
            }
        }

        public Watch Watch { get; }

        public long Started { get; }

        /// <summary>Cancelled when the watching ends, for whichever reason, so that a probe still out is let go of.</summary>
        public CancellationToken Ending { get; }

        public Dictionary<ProbeKind, Task<ProbeReply>> BeingAsked { get; } = [];

        // The probes that have been complained about and have not answered since. A probe is asked every few
        // seconds for as long as the monitor watches, so what is wrong with one is said once, not every time;
        // and once again after the monitor was switched off and on, which begins everything afresh.
        public ConcurrentDictionary<ProbeKind, bool> ComplainedAbout { get; } = new();

        public Dictionary<ProbeKind, (SignalReading Reading, DateTimeOffset Since)> Readings { get; } = [];

        public ImmutableList<RecordedDiagnosis> Recent { get; set; } = [];

        public DateTimeOffset? DiagnosedAt { get; set; }

        public (TimeSpan Now, DateTimeOffset OnTheWall)? LastTurn { get; set; }

        /// <summary>What was asked and has not come back. After the watching has ended, it is what would not stop.</summary>
        public IReadOnlyList<KeyValuePair<ProbeKind, Task<ProbeReply>>> StillOut() => [.. BeingAsked.Where(asked => !asked.Value.IsCompleted)];

        public void Dispose()
        {
            _ending.Cancel();
            _ending.Dispose();
        }

        private static async Task<ProbeReply> AsNothing(Task<ProbeReply> question)
        {
            await question;
            return ProbeReply.CouldNotAsk;
        }
    }
}
