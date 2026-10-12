using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Domain.Tampering;
using SwitchBoard.Machine.Internal.Tampering;

namespace SwitchBoard.Machine.Tests.Fakes;

/// <summary>
/// A source of a watched set that answers what a test tells it to, and counts how often it was asked. By itself
/// it reads the members it was given, all made up.
/// </summary>
internal sealed class FakeSetSource(WatchedSet set, params Member[] members) : IWatchedSetSource
{
    private int _asked;

    public int Asked => Volatile.Read(ref _asked);

    public string Name => $"fake {set}";

    public WatchedSet Set => set;

    public string Source => $"fake:{set}";

    public VerifiedVersions VerifiedOn { get; set; } = VerifiedVersions.Of("27.0.1", "27.0.1");

    /// <summary>What it holds now. A test changes it to add, remove, or change a member.</summary>
    public IReadOnlyList<Member> Members { get; set; } = members;

    /// <summary>What it does when it is asked. A test replaces it to fail, to hang, or to answer something else.</summary>
    public Func<DateTimeOffset, SetReading>? Answer { get; set; }

    public SetReading Read(DateTimeOffset at)
    {
        Interlocked.Increment(ref _asked);
        return Answer is { } answer ? answer(at) : SetReading.Of(set, Members, Source, at, $"{Members.Count} made-up members.");
    }
}

/// <summary>Made-up members of a watched set, in the shape the real ones have.</summary>
internal static class MadeUp
{
    public static Member Member(string identity, string content = "first") =>
        new(MemberIdentity.Create(identity).Value, Fingerprint.Of(System.Text.Encoding.UTF8.GetBytes($"{identity}|{content}")));

    public static Member LaunchItem(string label, string content = "first") =>
        Member($"{label} /Library/Application Support/Example/{label} (Example Developer, ABCDE12345)", content);
}
