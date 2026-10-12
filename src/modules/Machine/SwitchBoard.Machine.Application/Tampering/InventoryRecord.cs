using System.Collections.Concurrent;
using CSharpFunctionalExtensions;
using Microsoft.Extensions.Logging;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Domain.Tampering;
using SwitchBoard.Machine.Internal.Posture;
using SwitchBoard.Machine.Internal.Tampering;

namespace SwitchBoard.Machine.Application.Tampering;

/// <summary>
/// Keeps this Mac's watched sets in memory and reads them again when told to. A reading asks the version of macOS
/// and every source once, all together, against one deadline, and replaces what was kept whole: whoever asks gets
/// one inventory or the next, never a mixture. Each set is taken with the version of macOS it was read on, so that
/// the model can say whether it is verified.
/// </summary>
/// <remarks>
/// The inventory is an observation. It is not stored, nothing is done to this Mac because of it, and it never
/// approves anything. What it costs: a call or a folder of small files for each source, when the sets are read,
/// and nothing in between.
/// </remarks>
internal sealed class InventoryRecord : IInventoryRecord
{
    /// <summary>
    /// How long a reading may take: the version of macOS, and every source. Each asks only this Mac, and answers
    /// in milliseconds; one that has not come back by this is given up on. A source's set is then not read, and
    /// a version that was not told leaves every set unverified.
    /// </summary>
    internal static readonly TimeSpan GivenUpAfter = TimeSpan.FromSeconds(5);

    private readonly IReadOnlyList<KnownSource> _sources;
    private readonly IRunningSystem _system;
    private readonly TimeProvider _time;
    private readonly ILogger<InventoryRecord> _logger;
    private readonly Lock _gate = new();

    // What each source was last asked, for as long as it has not come back. A call into macOS cannot be taken
    // back once it is made, so a source that hangs keeps the one thread it hangs on, and never a second.
    private readonly ConcurrentDictionary<KnownSource, Task> _stillOut = new(ReferenceEqualityComparer.Instance);

    // The sources that have been complained about and have not answered since: said once, not every reading.
    private readonly ConcurrentDictionary<KnownSource, bool> _complainedAbout = new(ReferenceEqualityComparer.Instance);

    // The sources it has been said of that they are read on a version they were not verified on.
    private readonly ConcurrentDictionary<KnownSource, bool> _saidToBeUnverified = new(ReferenceEqualityComparer.Instance);

    private volatile Inventory? _latest;
    private Task<Inventory>? _reading;

    // What the version was last asked, for as long as it has not come back: it is asked as a source is, once at a
    // time. One reading is under way at a time, so only that one reads and writes this.
    private Task<Maybe<MacOSVersion>>? _versionStillOut;

    // Whether it has been complained of that the version could not be told, and it has not been told since.
    private int _complainedOfVersion;

    public InventoryRecord(IEnumerable<IWatchedSetSource> sources, IRunningSystem system, TimeProvider time, ILogger<InventoryRecord> logger)
    {
        // What a source says of itself is taken once, here, and never asked again: a reading asks it for its set
        // and for nothing else, and that under the deadline.
        _sources = [.. sources.Select(source => new KnownSource(source))];
        _system = system;
        _time = time;
        _logger = logger;

        // Two sources for one set would be a mistake in how the program is put together, and which of them a
        // person approved would be chance. So would a source for something that is no set. Both are said before
        // anything is read.
        var twice = _sources.GroupBy(source => source.Set).Where(group => group.Count() > 1).Select(group => group.Key).ToList();
        if (twice.Count > 0)
        {
            throw new InvalidOperationException($"More than one source reads: {string.Join(", ", twice)}. A watched set has one source.");
        }

        var unknown = _sources.Select(source => source.Set).Where(set => !Enum.IsDefined(set)).ToList();
        if (unknown.Count > 0)
        {
            throw new InvalidOperationException($"A source reads {string.Join(", ", unknown)}, which is no watched set.");
        }
    }

    public Task<Inventory> LatestAsync(CancellationToken cancellationToken) =>
        _latest is { } known ? Task.FromResult(known) : ReadNowAsync(cancellationToken);

    /// <summary>
    /// Reads every source again and keeps what they answer. It does not throw for a source that fails or hangs,
    /// and it is done within the sources' deadline whatever they do.
    /// </summary>
    public Task<Inventory> ReadNowAsync(CancellationToken cancellationToken)
    {
        Task<Inventory> reading;
        lock (_gate)
        {
            if (_reading is null || _reading.IsCompleted)
            {
                // Off the caller's thread from its first line: a source is a call that returns when macOS answers.
                _reading = Task.Run(ReadAsync, CancellationToken.None);
            }

            reading = _reading;
        }

        // Whoever asked may stop waiting. The reading itself goes on to its end, for the next who asks.
        return reading.WaitAsync(cancellationToken);
    }

    /// <summary>
    /// Reads every source in a reading that begins after it was asked for. A reading under way may have asked a
    /// source before then, so it is not joined: the fresh one begins when it ends, and is the one whoever asks
    /// next joins.
    /// </summary>
    public Task<Inventory> ReadAfreshAsync(CancellationToken cancellationToken)
    {
        Task<Inventory> reading;
        lock (_gate)
        {
            reading = _reading is { IsCompleted: false } underWay ? AfterAsync(underWay) : Task.Run(ReadAsync, CancellationToken.None);
            _reading = reading;
        }

        return reading.WaitAsync(cancellationToken);
    }

    // What the reading under way comes to is its own to answer for: the fresh one waits for its end, however it ends.
    private async Task<Inventory> AfterAsync(Task underWay)
    {
        await Task.WhenAny(underWay);
        return await Task.Run(ReadAsync, CancellationToken.None);
    }

    private async Task<Inventory> ReadAsync()
    {
        // SECURITY INVARIANT: a reading has one deadline, and it covers the version of macOS as well as every
        // source. They are all asked as the reading begins, and whatever has not come back by the deadline is
        // given up on: a reading is done within it, whatever any of them does.
        using var deadline = new CancellationTokenSource(GivenUpAfter, _time);
        var version = RunningVersionAsync(deadline.Token);
        var answers = _sources.Select(source => ReadingOfAsync(source, deadline.Token)).ToList();

        var running = await version;
        var readings = await Task.WhenAll(answers);
        var inventory = Inventory.From(_time.GetUtcNow(), running, _sources.Zip(readings, (source, reading) => TakenOn(source, reading, running)));
        _latest = inventory;
        return inventory;
    }

    // SECURITY INVARIANT: a source is asked on every version of macOS, and a set is verified only as read on a
    // version its source was verified on. Every reading a source answers with, and every one that stands in for
    // a source that failed or hung, is taken here with the version this Mac runs and the versions the source was
    // verified on, and the model then says whether it is verified: elsewhere it is not, and it never stands as
    // approved. This is done here, for every source there is and every one to come.
    private SetReading TakenOn(KnownSource source, SetReading reading, Maybe<MacOSVersion> running)
    {
        if (!source.VerifiedOn.Covers(running) && _saidToBeUnverified.TryAdd(source, true))
        {
            _logger.LogWarning(
                "The source of the watched set '{Source}' was verified on {Versions}, and this Mac runs another version or did not say which. It is asked all the same, and what it reads is marked unverified and never stands as approved.",
                source.Name,
                source.VerifiedOn);
        }

        return reading.TakenOn(running, source.VerifiedOn);
    }

    private async Task<SetReading> ReadingOfAsync(KnownSource source, CancellationToken deadline)
    {
        var at = _time.GetUtcNow();

        if (_stillOut.TryGetValue(source, out var before) && !before.IsCompleted)
        {
            return Unread(source, at, NotReadReason.NoAnswerInTime, "Its last reading has still not come back, so it is not asked again on top of that one.");
        }

        var asked = Task.Run(() => source.Port.Read(at));
        _stillOut[source] = asked;

        // A reading that is given up on may still fail afterwards. Its failure is looked at, so that it is not
        // left for the runtime to find.
        _ = asked.ContinueWith(static late => _ = late.Exception, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);

        try
        {
            // SECURITY INVARIANT: every source has a deadline. One that hangs costs this reading five seconds
            // and the program nothing more: its set is not read, and the rest are.
            var reading = await asked.WaitAsync(deadline);
            if (reading is null || reading.Set != source.Set)
            {
                Complain(source, () => _logger.LogError(
                    "The source of the watched set '{Source}' answered for another set than its own, which is a defect in the source. Its set is not read.",
                    source.Name));
                return Unread(source, at, NotReadReason.Failed, "Its source answered for another set than its own, which is a defect in SwitchBoard.");
            }

            _complainedAbout.TryRemove(source, out _);
            return reading;
        }
        catch (OperationCanceledException late) when (late.CancellationToken == deadline)
        {
            Complain(source, () => _logger.LogWarning(
                "The source of the watched set '{Source}' did not come back within {Seconds} seconds and was given up on. This is said once, until it answers again.",
                source.Name,
                GivenUpAfter.TotalSeconds));
            return Unread(source, at, NotReadReason.NoAnswerInTime, $"It did not answer within {GivenUpAfter.TotalSeconds:0} seconds.");
        }
        catch (Exception defect)
        {
            // A source answers; it does not throw for what it finds. One that throws has a defect, and a defect in
            // one source must not stop the others or be taken for an answer about this Mac. What it threw is not
            // logged as text: it may name what the source was reading.
            Complain(source, () => _logger.LogError(
                "The source of the watched set '{Source}' failed with {Failure}, which is a defect in the source, not an answer. This is said once, until it answers again.",
                source.Name,
                defect.GetType().Name));
            return Unread(source, at, NotReadReason.Failed, "Reading it failed in a way that is a defect in SwitchBoard.");
        }
    }

    // What macOS says of itself is asked through a port, and a port that fails or does not come back has told
    // nothing. It is asked as a source is: off the reading's thread, under its deadline, and not again while the
    // call before is still out.
    private async Task<Maybe<MacOSVersion>> RunningVersionAsync(CancellationToken deadline)
    {
        if (_versionStillOut is { IsCompleted: false })
        {
            return Maybe<MacOSVersion>.None;
        }

        var asked = Task.Run(() => _system.Version());
        _versionStillOut = asked;
        _ = asked.ContinueWith(static late => _ = late.Exception, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);

        try
        {
            var running = await asked.WaitAsync(deadline);
            Interlocked.Exchange(ref _complainedOfVersion, 0);
            return running;
        }
        catch (OperationCanceledException late) when (late.CancellationToken == deadline)
        {
            ComplainOfVersion(() => _logger.LogWarning(
                "Which macOS this Mac runs did not come back within {Seconds} seconds and was given up on, and it is not asked again until it has. Every watched set read meanwhile is marked unverified. This is said once, until it answers again.",
                GivenUpAfter.TotalSeconds));
            return Maybe<MacOSVersion>.None;
        }
        catch (Exception defect)
        {
            // What it threw is not logged as text, as what a source throws is not.
            ComplainOfVersion(() => _logger.LogError(
                "Which macOS this Mac runs could not be asked: it failed with {Failure}, which is a defect. Every watched set read meanwhile is marked unverified. This is said once, until it answers again.",
                defect.GetType().Name));
            return Maybe<MacOSVersion>.None;
        }
    }

    private void Complain(KnownSource source, Action say)
    {
        if (_complainedAbout.TryAdd(source, true))
        {
            say();
        }
    }

    private void ComplainOfVersion(Action say)
    {
        if (Interlocked.Exchange(ref _complainedOfVersion, 1) == 0)
        {
            say();
        }
    }

    // SECURITY INVARIANT: a source that was not asked, did not answer, or failed leaves its set not read, with the
    // reason. The set does not keep the members it had before.
    private static SetReading Unread(KnownSource source, DateTimeOffset at, NotReadReason why, string detail) =>
        SetReading.NotRead(source.Set, why, source.From, at, detail);

    /// <summary>A source, and what it said of itself as the program was put together.</summary>
    private sealed class KnownSource(IWatchedSetSource source)
    {
        public IWatchedSetSource Port { get; } = source;

        public string Name { get; } = source.Name;

        public WatchedSet Set { get; } = source.Set;

        public string From { get; } = source.Source;

        public VerifiedVersions VerifiedOn { get; } = source.VerifiedOn;
    }
}
