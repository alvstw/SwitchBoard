using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;

namespace SwitchBoard.Machine.Domain.Posture;

/// <summary>
/// The versions of macOS a source was verified on, as a range with both ends included. A version is what macOS
/// gives as its own: 27.0.1. A reading is verified only when it was taken on a version inside its source's
/// range, because macOS moves these sources between releases: a file, a key, or a call that meant one thing on
/// one release may be gone, or mean another, on the next. The range does not decide whether a source is asked.
/// It is asked on every version, and what it reads outside the range is marked unverified.
/// </summary>
/// <remarks>
/// <para>
/// The first end is exact, and what it leaves off is zero. The last end covers what it leaves off: 27.0 is every
/// 27.0.x, and 27 is every 27.x. So "27.0.1 to 27.0.1" is one version and no other, and whoever has looked at a
/// source on later versions says how far by writing a shorter or a later last end.
/// </para>
/// <para>
/// A version is not a build. What is compared is the version and nothing finer, so whatever macOS gives one
/// version to is one thing here: a seed and the release it became, or a release and a security response laid
/// over it. What a source verified on one of them reads on the other is verified.
/// </para>
/// </remarks>
public sealed record VerifiedVersions
{
    private VerifiedVersions(MacOSVersion first, MacOSVersion last)
    {
        First = first;
        Last = last;
    }

    public MacOSVersion First { get; }

    public MacOSVersion Last { get; }

    public static Result<VerifiedVersions, Error> Create(string? first, string? last) =>
        MacOSVersion.Create(first)
            .Bind(from => MacOSVersion.Create(last).Map(to => new VerifiedVersions(from, to)))
            .Ensure(
                versions => NotAfter(versions.First, versions.Last),
                versions => new InvalidValueError($"A range of versions begins no later than it ends: {versions.First} comes after {versions.Last}."));

    /// <summary>
    /// The range a source states for itself, in its own code. One that is no range is a defect in that source,
    /// and is said when the program is put together and not when the source is first asked.
    /// </summary>
    public static VerifiedVersions Of(string first, string last)
    {
        var versions = Create(first, last);
        return versions.IsSuccess
            ? versions.Value
            : throw new ArgumentException($"A source states versions it was verified on that are no range: {versions.Error.Message}");
    }

    // SECURITY INVARIANT: a reading is verified only on a version of macOS its source was verified on. A version
    // outside the range is not covered, and neither is one that could not be told: unknown is never taken for
    // inside. What is not covered is never taken for verified, and so never stands protected.
    public bool Covers(Maybe<MacOSVersion> running) =>
        running.TryGetValue(out var version) && NotBefore(version, First) && NotAfter(version, Last);

    public override string ToString() => First == Last ? $"macOS {First}" : $"macOS {First} to {Last}";

    // What the first end leaves off is zero, and so is what a running version leaves off.
    private static bool NotBefore(MacOSVersion running, MacOSVersion first) =>
        (running.Major, running.Minor ?? 0, running.Patch ?? 0).CompareTo((first.Major, first.Minor ?? 0, first.Patch ?? 0)) >= 0;

    // What the last end leaves off, it covers: a part is compared only where the last end states it.
    private static bool NotAfter(MacOSVersion running, MacOSVersion last)
    {
        if (running.Major != last.Major)
        {
            return running.Major < last.Major;
        }

        if (last.Minor is not { } minor)
        {
            return true;
        }

        if ((running.Minor ?? 0) != minor)
        {
            return (running.Minor ?? 0) < minor;
        }

        return last.Patch is not { } patch || (running.Patch ?? 0) <= patch;
    }
}
