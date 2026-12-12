using SwitchBoard.Kernel;

namespace SwitchBoard.Machine.Domain.Posture;

/// <summary>
/// Inclusive range of macOS versions a source was verified on.
/// </summary>
public sealed record VerifiedVersions
{
    private VerifiedVersions(MacOSVersion first, MacOSVersion last)
    {
        First = first;
        Last = last;
    }

    public MacOSVersion First { get; }

    public MacOSVersion Last { get; }

    public static Result<VerifiedVersions> Create(string? first, string? last) =>
        MacOSVersion.Create(first)
            .Bind(from => MacOSVersion.Create(last).Map(to => new VerifiedVersions(from, to)))
            .Ensure(
                static versions => NotAfter(versions.First, versions.Last),
                static versions => new InvalidValueError(
                    $"A range of versions begins no later than it ends: {versions.First} comes after {versions.Last}."));

    public static VerifiedVersions Of(string first, string last)
    {
        var versions = Create(first, last);
        return versions.IsSuccess
            ? versions.Value
            : throw new ArgumentException($"A source states versions it was verified on that are no range: {versions.Error.Message}");
    }

    // SECURITY INVARIANT: INV-POSTURE-CONSERVATIVE
    // A reading is verified only on a version of macOS its source was verified on. A version outside the
    // range is not covered, and neither is null/unknown: unknown is never taken for inside.
    public bool Covers(MacOSVersion? running) =>
        running is not null && NotBefore(running, First) && NotAfter(running, Last);

    public override string ToString() => First == Last ? $"macOS {First}" : $"macOS {First} to {Last}";

    private static bool NotBefore(MacOSVersion running, MacOSVersion first) =>
        (running.Major, running.Minor ?? 0, running.Patch ?? 0).CompareTo((first.Major, first.Minor ?? 0, first.Patch ?? 0)) >= 0;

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
