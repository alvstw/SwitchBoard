using CSharpFunctionalExtensions;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Internal.Posture;

namespace SwitchBoard.Machine.Tests.Fakes;

/// <summary>
/// A source that answers what a test tells it to, and counts how often it was asked. By itself it says every
/// protection it answers for is on, or for one that is not a switch, what such a reading holds.
/// </summary>
internal sealed class FakeSource(string name, params Protection[] protections) : IProtectionSource
{
    private int _asked;

    public int Asked => Volatile.Read(ref _asked);

    public string Name => name;

    public IReadOnlyList<SourcedProtection> Answers { get; } = [.. protections.Select(protection => new SourcedProtection(protection, $"fake:{name}"))];

    public VerifiedVersions VerifiedOn { get; set; } = VerifiedVersions.Of("27.0.1", "27.0.1");

    /// <summary>What it does when it is asked. A test replaces it to fail, to hang, or to answer something else.</summary>
    public Func<DateTimeOffset, IReadOnlyList<Reading>>? Answer { get; set; }

    public IReadOnlyList<Reading> Read(DateTimeOffset at)
    {
        Interlocked.Increment(ref _asked);
        return Answer is { } answer ? answer(at) : [.. Answers.Select(answered => Good(answered, at))];
    }

    public static Reading Good(SourcedProtection answered, DateTimeOffset at) => ProtectionFacts.Of(answered.Protection).Tells switch
    {
        ReadingState.Version => Reading.Versioned(answered.Protection, DataVersion.Create("5300").Value, answered.Source, at, "A made-up version."),
        ReadingState.Members => Reading.OfMembers(answered.Protection, [AccountName.Create("avery").Value, AccountName.Create("blake").Value], answered.Source, at, "2 accounts are in the group."),
        _ => Reading.Switched(answered.Protection, on: true, answered.Source, at, "A made-up answer."),
    };
}

/// <summary>The macOS a test says this Mac runs, with a signal for when it was asked and when it answered.</summary>
internal sealed class FakeRunningSystem(string? version) : IRunningSystem
{
    private readonly Counted _asked = new();
    private readonly Counted _answered = new();

    public static FakeRunningSystem Verified { get; } = new("27.0.1");

    public int Asked => _asked.Count;

    /// <summary>What it does when it is asked. A test gives it one to fail or to hang.</summary>
    public Func<Maybe<MacOSVersion>>? Answer { get; init; }

    /// <summary>Done once it has been asked this many times in all.</summary>
    public Task AskedFor(int times) => _asked.Reached(times);

    /// <summary>Done once it has answered, or failed, this many times in all.</summary>
    public Task AnsweredFor(int times) => _answered.Reached(times);

    public Maybe<MacOSVersion> Version()
    {
        _asked.Step();
        try
        {
            return Answer is { } answer ? answer() : version is null ? Maybe<MacOSVersion>.None : MacOSVersion.Create(version).Value;
        }
        finally
        {
            _answered.Step();
        }
    }
}
