using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using SwitchBoard.Machine.Application.Posture;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Internal.Posture;
using SwitchBoard.Machine.MacOS.Posture;

namespace SwitchBoard.Machine.MacOS.Tests.Posture;

/// <summary>
/// Asks the real sources, on the Mac the tests run on, the way the module asks them and no other way: through
/// the module's own record of posture, which gives a source up at the module's deadline and takes what it
/// answers with the version of macOS it was read on, so that it is verified only where the source was. A test
/// never calls a real source's <c>Read</c> itself: a call that hung would hang the test run, and a reading
/// nobody took says nothing of whether it is verified.
/// </summary>
internal static class RealSources
{
    /// <summary>The instant every reading here is of. The deadline runs on the real clock all the same.</summary>
    public static readonly DateTimeOffset At = ReadingAssert.At;

    /// <summary>
    /// Asks them, and holds what comes back to what any real source is held to whatever this Mac says and
    /// whichever macOS it runs: each is asked; what it answers is verified only on a version it was verified on,
    /// and anywhere else says so and never stands protected; it answers within the deadline, for exactly what it
    /// says it answers for, with a reading of a kind its protection can have; and it does not throw. What this
    /// Mac's settings are is its own business and is not asserted here.
    /// </summary>
    /// <returns>A reading for each protection they answer for, in the order they say they answer.</returns>
    public static async Task<IReadOnlyList<Reading>> AskAsync(IRunningSystem system, params IProtectionSource[] sources)
    {
        var record = new PostureRecord(sources, system, new ClockAt(At), NullLogger<PostureRecord>.Instance);

        var posture = await record.RefreshAsync(CancellationToken.None);

        var answers = sources.SelectMany(source => source.Answers).ToList();
        var readings = answers.Select(answer => posture.Of(answer.Protection)).ToList();
        Assert.All(sources, source =>
        {
            var covered = source.VerifiedOn.Covers(system.Version());
            Assert.All(source.Answers.Select(answer => posture.Of(answer.Protection)), reading =>
            {
                // Asked on whichever macOS this is, and verified only where its source was: neither is left to
                // chance, and nothing says any more that it was not asked.
                Assert.Equal(covered, reading.Verified);
                Assert.Equal(source.VerifiedOn, reading.VerifiedOn);
                Assert.NotEqual(NotReadReason.OutsideVerifiedBuilds, reading.NotReadBecause);
                Assert.True(covered || reading.Standing != ReadingStanding.Protected, $"{reading.Protection} stands protected on a version of macOS its source was not verified on.");
                Assert.Equal(!covered && reading.State != ReadingState.NotRead, reading.Detail.StartsWith("Read on ", StringComparison.Ordinal));
            });
        });

        Assert.All(readings.Zip(answers), read =>
        {
            var (reading, answer) = read;
            var facts = ProtectionFacts.Of(reading.Protection);
            Assert.Contains(reading.State, facts.IsSwitch ? new[] { ReadingState.On, ReadingState.Off, ReadingState.NotRead } : [facts.Tells!.Value, ReadingState.NotRead]);
            Assert.Equal(reading.State == ReadingState.NotRead, reading.NotReadBecause is not null);
            Assert.Equal(answer.Source, reading.Source);
            Assert.NotEmpty(reading.Detail);
            Assert.Equal(At, reading.At);

            // Neither of these is something a Mac says: one is a source that hung, the other a source that threw
            // or answered for what is not its own.
            Assert.True(reading.NotReadBecause != NotReadReason.NoAnswerInTime, $"{reading.Protection} was not answered for within the {PostureRecord.GivenUpAfter.TotalSeconds:0} seconds the module gives a source.");
            Assert.False(reading.Detail.Contains("a defect in SwitchBoard", StringComparison.Ordinal), $"Reading {reading.Protection} failed in a way that is a defect.");
            Assert.NotEqual(NotReadReason.NoSource, reading.NotReadBecause);
        });

        return readings;
    }

    /// <summary>Asks them of the macOS this Mac says it runs.</summary>
    public static Task<IReadOnlyList<Reading>> AskAsync(params IProtectionSource[] sources) => AskAsync(ThisMac, sources);

    /// <summary>
    /// The macOS this Mac runs, asked of the kernel once for all the tests, against the same deadline. A kernel
    /// that does not answer in time has told no version, and what is then read is unverified.
    /// </summary>
    public static IRunningSystem ThisMac { get; } = new RunningSystem((name, most) =>
    {
        var asked = Task.Run(() => MacSystem.KernelValue(name, most));
        return asked.Wait(PostureRecord.GivenUpAfter) ? asked.GetAwaiter().GetResult() : new SystemAnswer<byte[]>([], -1);
    });

    /// <summary>Whether this Mac runs a version a source was verified on. What it reads is held to more only then.</summary>
    public static bool IsVerifiedHere(IProtectionSource source) => source.VerifiedOn.Covers(ThisMac.Version());

    /// <summary>
    /// The real source of one kind, as the adapter registers it: handed the real call or the real file. Making
    /// one asks macOS nothing.
    /// </summary>
    public static IProtectionSource Registered(Type kind)
    {
        using var provider = new ServiceCollection().AddMacOSPosture().BuildServiceProvider();
        return provider.GetServices<IProtectionSource>().Single(source => source.GetType() == kind);
    }

    /// <summary>
    /// One call into macOS, made by a test itself to see what it answers, and given up at the deadline the
    /// module gives a source: a call that hangs fails its test and does not hang the run.
    /// </summary>
    public static T WithinTheDeadline<T>(Func<T> call)
    {
        var asked = Task.Run(call);
        Assert.True(asked.Wait(PostureRecord.GivenUpAfter), $"The call did not answer within the {PostureRecord.GivenUpAfter.TotalSeconds:0} seconds the module gives a source.");
        return asked.GetAwaiter().GetResult();
    }

    /// <summary>A clock that says one instant, for what a reading is stamped with, and measures a wait as the system does.</summary>
    private sealed class ClockAt(DateTimeOffset at) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => at;
    }
}

/// <summary>
/// A test that makes a real source's own call itself, to hold what the adapter reads from the answer to another
/// way of asking. It runs only on a version of macOS that source was verified on: there a difference is a
/// number of the adapter's that is wrong, and on any other it may be macOS that moved. On any other the test is
/// reported as skipped, with the reason: a check that did not run is never reported as one that passed.
/// </summary>
[AttributeUsage(AttributeTargets.Method)]
internal sealed class AsksTheRealCallFactAttribute : FactAttribute
{
    public AsksTheRealCallFactAttribute(Type source)
    {
        var real = RealSources.Registered(source);
        if (!RealSources.IsVerifiedHere(real))
        {
            Skip = $"NOT HELD: {real.Name} was verified on {real.VerifiedOn}, and this Mac runs another version of macOS or did not say which. What the adapter reads from the real call's answer was not held to another way of asking.";
        }
    }
}
