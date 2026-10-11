using SwitchBoard.Network.Contracts.Connectivity;

namespace SwitchBoard.Network.Domain.Connectivity;

/// <summary>
/// One probe's answers, settled over time, so that no single answer decides anything. It falls after three
/// failures in a row and rises after two successes in a row; answers that have grown old are no answers; and a
/// probe that is not asked says nothing at all.
/// </summary>
/// <remarks>
/// Every moment here is a reading of the monitor's own clock, the one that does not jump when the wall clock is
/// set or the Mac sleeps, counted from when the monitor started. The signal itself never looks at a clock.
/// </remarks>
public sealed record Signal
{
    public const int FailuresToFall = 3;
    public const int SuccessesToRise = 2;

    /// <summary>An answer older than this many of the probe's intervals is no answer.</summary>
    public const int IntervalsUntilStale = 3;

    private Signal()
    {
    }

    /// <summary>A probe that has not said enough yet.</summary>
    public static Signal Unknown { get; } = new();

    /// <summary>A probe that is deliberately not asked.</summary>
    public static Signal NotAsked { get; } = new() { Reading = SignalReading.NotAsked };

    public SignalReading Reading { get; private init; } = SignalReading.Unknown;

    /// <summary>When it took its present reading.</summary>
    public TimeSpan Since { get; private init; }

    /// <summary>When the failures it is in the middle of began, if its last answer was a failure.</summary>
    public TimeSpan? FailingSince { get; private init; }

    /// <summary>When the latest of those failures was heard.</summary>
    public TimeSpan? FailedAt { get; private init; }

    /// <summary>When it last heard an answer that counted.</summary>
    public TimeSpan? HeardAt { get; private init; }

    private int Successes { get; init; }

    private int Failures { get; init; }

    /// <summary>How many of the failures in a row were something else answering.</summary>
    private int Others { get; init; }

    /// <summary>Whether its last answer that counted was a failure. A signal can be up and failing: on its way down.</summary>
    public bool IsFailing => FailingSince is not null;

    /// <summary>
    /// How long its failures have gone on, when it is down: from the first of them to the latest one heard. Zero
    /// otherwise. It is measured between answers and never against the clock, so that time in which nothing was
    /// asked, or nothing counted, is not time in which it was seen to fail.
    /// </summary>
    public TimeSpan FailingFor =>
        Reading is SignalReading.Down or SignalReading.Intercepted && FailingSince is { } began && FailedAt is { } latest && latest > began
            ? latest - began
            : TimeSpan.Zero;

    /// <summary>
    /// Takes one answer into account. While the monitor is settling, after a wake, a change of network, or a
    /// fresh engine, a failure does not count towards falling. It still ends a run of successes: up means two
    /// good answers with nothing but good answers between them.
    /// </summary>
    public Signal Hear(ProbeAnswer answer, TimeSpan at, bool settling)
    {
        var asked = AskAgain(at);

        if (answer == ProbeAnswer.Yes)
        {
            var successes = asked.Successes + 1;
            var rises = successes >= SuccessesToRise && asked.Reading != SignalReading.Up;
            return asked with
            {
                Successes = successes,
                Failures = 0,
                Others = 0,
                FailingSince = null,
                FailedAt = null,
                HeardAt = at,
                Reading = rises ? SignalReading.Up : asked.Reading,
                Since = rises ? at : asked.Since,
            };
        }

        if (settling)
        {
            return asked.Successes == 0 ? asked : asked with { Successes = 0 };
        }

        var failures = asked.Failures + 1;
        var others = answer == ProbeAnswer.Other ? asked.Others + 1 : 0;

        // Intercepted means every one of the failures that brought it down was something else answering.
        var reading = failures < FailuresToFall
            ? asked.Reading
            : others >= FailuresToFall ? SignalReading.Intercepted : SignalReading.Down;
        return asked with
        {
            Successes = 0,
            Failures = failures,
            Others = others,
            FailingSince = asked.FailingSince ?? at,
            FailedAt = at,
            HeardAt = at,
            Reading = reading,
            Since = reading == asked.Reading ? asked.Since : at,
        };
    }

    /// <summary>
    /// Forgets answers that have grown old. A signal that was up or down and has heard nothing for three of its
    /// probe's intervals is unknown, and unknown never counts as down.
    /// </summary>
    public Signal Age(TimeSpan now, TimeSpan interval)
    {
        if (Reading is SignalReading.NotAsked or SignalReading.Unknown && HeardAt is null)
        {
            return this;
        }

        return HeardAt is { } heard && now - heard <= interval * IntervalsUntilStale
            ? this
            : Unknown with { Since = Reading == SignalReading.Unknown ? Since : now };
    }

    /// <summary>Stops counting it: its question does not apply now, or someone switched it off.</summary>
    public Signal Withdraw(TimeSpan at) => Reading == SignalReading.NotAsked ? this : NotAsked with { Since = at };

    /// <summary>Starts counting it again, from nothing.</summary>
    public Signal AskAgain(TimeSpan at) => Reading == SignalReading.NotAsked ? Unknown with { Since = at } : this;

    /// <summary>
    /// Forgets what it had heard: the world changed under it, and what was true before says nothing about now.
    /// A probe that is not asked stays not asked.
    /// </summary>
    public Signal Forget(TimeSpan at) =>
        Reading == SignalReading.NotAsked || (Reading == SignalReading.Unknown && HeardAt is null && FailingSince is null && Successes == 0)
            ? this
            : Unknown with { Since = at };
}
