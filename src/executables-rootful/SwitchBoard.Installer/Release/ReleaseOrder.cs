using System.Globalization;
using System.Text.RegularExpressions;

namespace SwitchBoard.Installer.Release;

/// <summary>What a version is on its way to being released as, lowest first.</summary>
public enum ReleaseStage
{
    Alpha = 0,
    Beta = 1,
    Version = 2,
}

/// <summary>
/// Where a release stands among releases. Releases are ordered by their three numbers first. For one number,
/// each alpha comes before each beta, and each beta before the version itself. A dev build stands just below
/// what it is on the way to, and above everything below that; two dev builds of one version are ordered by
/// their time.
/// </summary>
public readonly record struct ReleasePlace(Version Number, ReleaseStage Stage, int StageNumber, string? DevTime) : IComparable<ReleasePlace>
{
    public int CompareTo(ReleasePlace other) =>
        Number.CompareTo(other.Number) is var byNumber and not 0 ? byNumber
        : Stage.CompareTo(other.Stage) is var byStage and not 0 ? byStage
        : StageNumber.CompareTo(other.StageNumber) is var byStageNumber and not 0 ? byStageNumber
        : (DevTime, other.DevTime) switch
        {
            (null, null) => 0,
            (null, _) => 1,
            (_, null) => -1,
            var (time, othersTime) => string.CompareOrdinal(time, othersTime),
        };
}

/// <summary>Which of two releases is the older, by their names.</summary>
public static partial class ReleaseOrder
{
    // The names the order can place, each written the one way it is written: a version, MAJOR.MINOR.PATCH; a
    // version on its way, with -alpha.N or -beta.N, N from 1; and a dev build of either, with -dev. and its
    // time of building in UTC, to the second. No number has a zero before it, so no two names are one place.
    // The name is matched to its very end, and not to the end of its first line: a name with a line's end after
    // it is another name, and is not placed.
    [GeneratedRegex(@"^(?<major>0|[1-9][0-9]{0,8})\.(?<minor>0|[1-9][0-9]{0,8})\.(?<patch>0|[1-9][0-9]{0,8})(?:-(?<stage>alpha|beta)\.(?<number>[1-9][0-9]{0,8}))?(?:-dev\.(?<time>[0-9]{8}T[0-9]{6}Z))?\z", RegexOptions.CultureInvariant)]
    private static partial Regex Placed();

    /// <summary>
    /// A release's place in the order of releases, or null when its name is none of the forms the order knows:
    /// "0.3.0", "0.3.0-alpha.2", "0.3.0-beta.1", and each of those with "-dev." and a time, as in
    /// "0.3.0-beta.2-dev.20261012T004502Z". Any other name, "nightly", "1.0", "0.3.0-check", is not in the order.
    /// </summary>
    public static ReleasePlace? Place(string version)
    {
        if (Placed().Match(version) is not { Success: true } name)
        {
            return null;
        }

        // A dev build's time is a moment that was, in UTC: read exactly, digit for digit, so that a thirteenth
        // month or a sixty-first minute is no time, and its name is not in the order.
        var time = name.Groups["time"].Success ? name.Groups["time"].Value : null;
        if (time is not null && !DateTime.TryParseExact(time, "yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out _))
        {
            return null;
        }

        var number = new Version(Of("major"), Of("minor"), Of("patch"));
        return name.Groups["stage"].Value switch
        {
            "alpha" => new ReleasePlace(number, ReleaseStage.Alpha, Of("number"), time),
            "beta" => new ReleasePlace(number, ReleaseStage.Beta, Of("number"), time),
            _ => new ReleasePlace(number, ReleaseStage.Version, 0, time),
        };

        int Of(string part) => int.Parse(name.Groups[part].ValueSpan, NumberStyles.None, CultureInfo.InvariantCulture);
    }

    /// <summary>
    /// The three numbers of a release, whatever stage or build of them it is, or null when its name cannot be
    /// placed. "0.3.0-beta.1" is 0.3.0 here. This is the question where only the number matters: whether an
    /// installation is of the oldest release that can be upgraded in place, or of a later one.
    /// </summary>
    public static Version? Numbered(string version) => Place(version)?.Number;

    // SECURITY INVARIANT: an installation only moves forward. A release older than the one installed is never
    // installed over it, by any command: an older release is one whose faults are known. The way back is
    // 'rollback', which goes to the one release that ran here before and to nothing older. Two names that
    // cannot be compared are not in an order, so neither is installed over the other.
    //
    // That holds between the stages of one version as it holds between versions. An alpha is older than a beta,
    // a beta is older than the version it led to, and a dev build is older than what it was on the way to: none
    // is installed over what came after it. A dev build is placed just below what it leads to, and not where
    // semantic versioning would place a name that goes on after "beta.2", above beta.2: it has to go over the
    // release before it, and the release it leads to has to go over it, with nothing ever going backwards.
    //
    // A name stands in the order only as itself, whole, and a dev build only with a time that was. Were a name
    // with a line's end after it taken for the name without, the two would be one place, and each installed
    // over the other; and a time that never was would stand above every dev build that was really made.
    /// <summary>
    /// Why <paramref name="offered"/> is not installed over <paramref name="installed"/>, or null when it may
    /// be: it is the same release, or it does not stand lower in the order.
    /// </summary>
    public static string? Refusal(string installed, string offered)
    {
        if (offered == installed)
        {
            return null;
        }

        if (Place(installed) is not { } has || Place(offered) is not { } comes)
        {
            return $"Release {offered} cannot be placed before or after release {installed}, which is installed: one of the two names is not a version.";
        }

        return comes.CompareTo(has) < 0
            ? $"Release {offered} is older than release {installed}, which is installed, and an installation does not go backwards. "
                + "To go back to the release that was installed before this one, use 'rollback'."
            : null;
    }
}
