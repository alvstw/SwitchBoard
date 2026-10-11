using System.Collections.Concurrent;
using CSharpFunctionalExtensions;
using Microsoft.Extensions.Logging;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Internal.Posture;

namespace SwitchBoard.Machine.Application.Posture;

/// <summary>
/// Keeps this Mac's posture in memory and reads it again when told to. A reading of posture asks every source
/// once, all together, each against a deadline, on whichever macOS this Mac runs, and replaces what was kept
/// whole: whoever asks gets one reading of posture or the next, never a mixture. Each reading is taken with the
/// version it was read on, so that the model can say whether it is verified.
/// </summary>
/// <remarks>
/// Posture is an observation. Nothing is stored, and nothing is done to this Mac because of it. What it costs:
/// one call or a few small files for each source, when a reading is taken, and nothing in between.
/// </remarks>
internal sealed class PostureRecord : IPostureRecord
{
    /// <summary>
    /// How long a source may take. Each asks only this Mac, a call or a small file, and answers in milliseconds;
    /// one that has not come back by this is given up on, and its protections are not read.
    /// </summary>
    internal static readonly TimeSpan GivenUpAfter = TimeSpan.FromSeconds(5);

    private readonly IReadOnlyList<IProtectionSource> _sources;
    private readonly IRunningSystem _system;
    private readonly TimeProvider _time;
    private readonly ILogger<PostureRecord> _logger;
    private readonly Lock _gate = new();

    // What each source was last asked, for as long as it has not come back. A call into macOS cannot be taken
    // back once it is made, so a source that hangs keeps the one thread it hangs on, and never a second.
    private readonly ConcurrentDictionary<IProtectionSource, Task> _stillOut = new(ReferenceEqualityComparer.Instance);

    // The sources that have been complained about and have not answered since. What is wrong with one is said
    // once, not every fifteen minutes.
    private readonly ConcurrentDictionary<IProtectionSource, bool> _complainedAbout = new(ReferenceEqualityComparer.Instance);

    // The sources it has been said of that they are read on a version they were not verified on. The macOS a
    // program runs on does not change under it, so this is said once for as long as the program runs.
    private readonly ConcurrentDictionary<IProtectionSource, bool> _saidToBeUnverified = new(ReferenceEqualityComparer.Instance);

    private volatile MachinePosture? _latest;
    private Task<MachinePosture>? _reading;

    public PostureRecord(IEnumerable<IProtectionSource> sources, IRunningSystem system, TimeProvider time, ILogger<PostureRecord> logger)
    {
        _sources = [.. sources];
        _system = system;
        _time = time;
        _logger = logger;

        // Two sources for one protection would be a mistake in how the program is put together, and which of
        // them a person was shown would be chance. So would a source for something that is no protection. Both
        // are said before anything is read.
        var answered = _sources.SelectMany(source => source.Answers).Select(answer => answer.Protection).ToList();
        var twice = answered.GroupBy(protection => protection).Where(group => group.Count() > 1).Select(group => group.Key).ToList();
        if (twice.Count > 0)
        {
            throw new InvalidOperationException($"More than one source answers for: {string.Join(", ", twice)}. A protection has one source.");
        }

        var unknown = answered.Where(protection => !Enum.IsDefined(protection)).ToList();
        if (unknown.Count > 0)
        {
            throw new InvalidOperationException($"A source answers for {string.Join(", ", unknown)}, which is no protection.");
        }
    }

    public Task<MachinePosture> LatestAsync(CancellationToken cancellationToken) =>
        _latest is { } known ? Task.FromResult(known) : RefreshAsync(cancellationToken);

    /// <summary>
    /// Reads every source again and keeps what they answer. One reading of posture is under way at a time:
    /// whoever asks while one is, waits for that one. It does not throw for a source that fails or hangs, and
    /// it is done within the sources' deadline whatever they do.
    /// </summary>
    internal Task<MachinePosture> RefreshAsync(CancellationToken cancellationToken)
    {
        Task<MachinePosture> reading;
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

    private async Task<MachinePosture> ReadAsync()
    {
        var running = RunningVersion();

        // The sources are a fixed few, each on its own, so they are asked together: one that is slow does not
        // hold the others back, and one that fails does not stop them.
        var answers = await Task.WhenAll(_sources.Select(source => AskAsync(source, running)));
        var posture = MachinePosture.From(_time.GetUtcNow(), answers.SelectMany(readings => readings));
        _latest = posture;
        return posture;
    }

    // SECURITY INVARIANT: a source is asked on every version of macOS, and a reading is verified only on a version
    // its source was verified on. Every reading a source answers with, and every one that stands in for a source
    // that failed or hung, is taken here with the version this Mac runs and the versions the source was verified
    // on, and the model then says whether it is verified: on another version, and where the version could not
    // be told, it is not, and it never stands protected. This is done here, for every source there is and every
    // one to come, and not left to each to remember.
    private async Task<IReadOnlyList<Reading>> AskAsync(IProtectionSource source, Maybe<MacOSVersion> running)
    {
        if (!source.VerifiedOn.Covers(running) && _saidToBeUnverified.TryAdd(source, true))
        {
            _logger.LogWarning(
                "The source of posture '{Source}' was verified on {Versions}, and this Mac runs another version or did not say which. It is asked all the same, and what it answers is marked unverified and is never counted as protected.",
                source.Name,
                source.VerifiedOn);
        }

        var readings = await AnswersOfAsync(source);
        return [.. readings.Select(reading => reading.TakenOn(running, source.VerifiedOn))];
    }

    private async Task<IReadOnlyList<Reading>> AnswersOfAsync(IProtectionSource source)
    {
        var at = _time.GetUtcNow();

        if (_stillOut.TryGetValue(source, out var before) && !before.IsCompleted)
        {
            return Unread(source, at, NotReadReason.NoAnswerInTime, "Its last reading has still not come back, so it is not asked again on top of that one.");
        }

        var asked = Task.Run(() => source.Read(at));
        _stillOut[source] = asked;

        // A reading that is given up on may still fail afterwards. Its failure is looked at, so that it is not
        // left for the runtime to find.
        _ = asked.ContinueWith(static late => _ = late.Exception, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);

        try
        {
            // SECURITY INVARIANT: every source has a deadline. One that hangs costs this reading of posture
            // five seconds and the program nothing more: its protections are not read, and the rest are.
            var readings = await asked.WaitAsync(GivenUpAfter, _time);
            if (!IsWhatItAnswersFor(source, readings))
            {
                Complain(source, () => _logger.LogError(
                    "The source of posture '{Source}' answered for other protections than its own, which is a defect in the source. What it answers for is not read.",
                    source.Name));
                return Unread(source, at, NotReadReason.Failed, "Its source answered for other protections than its own, which is a defect in SwitchBoard.");
            }

            _complainedAbout.TryRemove(source, out _);
            return readings;
        }
        catch (TimeoutException)
        {
            Complain(source, () => _logger.LogWarning(
                "The source of posture '{Source}' did not come back within {Seconds} seconds and was given up on. This is said once, until it answers again.",
                source.Name,
                GivenUpAfter.TotalSeconds));
            return Unread(source, at, NotReadReason.NoAnswerInTime, $"It did not answer within {GivenUpAfter.TotalSeconds:0} seconds.");
        }
        catch (Exception defect)
        {
            // A source answers; it does not throw for what it finds. One that throws has a defect, and a defect
            // in one source must not stop the others or be taken for an answer about this Mac.
            Complain(source, () => _logger.LogError(
                defect,
                "The source of posture '{Source}' failed in a way that is a defect in the source, not an answer. This is said once, until it answers again.",
                source.Name));
            return Unread(source, at, NotReadReason.Failed, "Reading it failed in a way that is a defect in SwitchBoard.");
        }
    }

    // What macOS says of itself is asked through a port, and a port that fails has told nothing.
    private Maybe<MacOSVersion> RunningVersion()
    {
        try
        {
            return _system.Version();
        }
        catch (Exception defect)
        {
            _logger.LogError(defect, "Which macOS this Mac runs could not be asked, which is a defect. No source of posture is asked until it can be.");
            return Maybe<MacOSVersion>.None;
        }
    }

    private void Complain(IProtectionSource source, Action say)
    {
        if (_complainedAbout.TryAdd(source, true))
        {
            say();
        }
    }

    private static bool IsWhatItAnswersFor(IProtectionSource source, IReadOnlyList<Reading>? readings) =>
        readings is not null
        && readings.Count == source.Answers.Count
        && readings.Select(reading => reading.Protection).Order().SequenceEqual(source.Answers.Select(answer => answer.Protection).Order());

    // SECURITY INVARIANT: a source that was not asked, did not answer, or failed leaves every protection it
    // answers for not read, with the reason. None of them keeps the state it had before.
    private static List<Reading> Unread(IProtectionSource source, DateTimeOffset at, NotReadReason why, string detail) =>
        [.. source.Answers.Select(answer => Reading.NotRead(answer.Protection, why, answer.Source, at, detail))];
}
