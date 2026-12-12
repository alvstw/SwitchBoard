using System.Globalization;
using System.Text.RegularExpressions;
using SwitchBoard.Kernel;

namespace SwitchBoard.Release;

public enum ReleaseStage
{
    Alpha = 1,
    Beta = 2,
    Stable = 3,
}

public sealed partial class ReleaseVersion : IEquatable<ReleaseVersion>, IComparable<ReleaseVersion>
{
    private readonly string _name;

    private ReleaseVersion(string name, int major, int minor, int patch, ReleaseStage stage, int stageNumber,
        DateTimeOffset? devTimestampUtc)
    {
        _name = name;
        Major = major;
        Minor = minor;
        Patch = patch;
        Stage = stage;
        StageNumber = stageNumber;
        DevTimestampUtc = devTimestampUtc;
    }

    public int Major { get; }
    public int Minor { get; }
    public int Patch { get; }
    public ReleaseStage Stage { get; }
    public int StageNumber { get; }
    public DateTimeOffset? DevTimestampUtc { get; }
    public bool IsDevBuild => DevTimestampUtc.HasValue;
    public bool IsPublishable => !IsDevBuild;

    public ReleaseChannel NaturalChannel => Stage switch
    {
        ReleaseStage.Alpha => ReleaseChannel.Alpha,
        ReleaseStage.Beta => ReleaseChannel.Beta,
        ReleaseStage.Stable => ReleaseChannel.Stable,
        _ => throw new InvalidOperationException("Unknown release stage."),
    };

    public static Result<ReleaseVersion> Create(string? raw) => Parse(raw);

    // Each component has the installer's nine-digit bound and exactly one spelling.
    [GeneratedRegex(@"\A(?<major>0|[1-9][0-9]{0,8})\.(?<minor>0|[1-9][0-9]{0,8})\.(?<patch>0|[1-9][0-9]{0,8})" +
        @"(?:-(?<stage>alpha|beta)\.(?<number>[1-9][0-9]{0,8}))?(?:-dev\.(?<time>[0-9]{8}T[0-9]{6}Z))?\z",
        RegexOptions.CultureInvariant)]
    private static partial Regex VersionPattern();

    public static Result<ReleaseVersion> Parse(string? raw)
    {
        if (raw is null || VersionPattern().Match(raw) is not { Success: true } match)
        {
            return new InvalidValueError("The release version is not a canonical version name.");
        }

        DateTimeOffset? devTimestampUtc = null;
        if (match.Groups["time"] is { Success: true } timestamp)
        {
            if (!DateTimeOffset.TryParseExact(timestamp.ValueSpan, "yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var parsed) ||
                parsed.ToString("yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture) != timestamp.Value)
            {
                return new InvalidValueError("The development build timestamp is not a valid UTC date and time.");
            }

            devTimestampUtc = parsed;
        }

        var stage = match.Groups["stage"].Value switch
        {
            "alpha" => ReleaseStage.Alpha,
            "beta" => ReleaseStage.Beta,
            _ => ReleaseStage.Stable,
        };
        return new ReleaseVersion(raw, Number("major"), Number("minor"), Number("patch"), stage,
            stage == ReleaseStage.Stable ? 0 : Number("number"), devTimestampUtc);

        int Number(string group) => int.Parse(match.Groups[group].ValueSpan, NumberStyles.None, CultureInfo.InvariantCulture);
    }

    public int CompareTo(ReleaseVersion? other)
    {
        if (other is null)
        {
            return 1;
        }

        // A development build sits immediately below its own target. Only siblings compare by time.
        var target = (Major, Minor, Patch, Stage, StageNumber).CompareTo(
            (other.Major, other.Minor, other.Patch, other.Stage, other.StageNumber));
        return target != 0 ? target : (DevTimestampUtc, other.DevTimestampUtc) switch
        {
            (null, null) => 0,
            (null, _) => 1,
            (_, null) => -1,
            ({ } left, { } right) => left.CompareTo(right),
        };
    }

    public bool Equals(ReleaseVersion? other) => other is not null && _name == other._name;
    public override bool Equals(object? obj) => obj is ReleaseVersion other && Equals(other);
    public override int GetHashCode() => StringComparer.Ordinal.GetHashCode(_name);
    public override string ToString() => _name;

    public static bool operator ==(ReleaseVersion? left, ReleaseVersion? right) => Equals(left, right);
    public static bool operator !=(ReleaseVersion? left, ReleaseVersion? right) => !Equals(left, right);
    public static bool operator <(ReleaseVersion? left, ReleaseVersion? right) => Comparer<ReleaseVersion>.Default.Compare(left, right) < 0;
    public static bool operator <=(ReleaseVersion? left, ReleaseVersion? right) => !(left > right);
    public static bool operator >(ReleaseVersion? left, ReleaseVersion? right) => right < left;
    public static bool operator >=(ReleaseVersion? left, ReleaseVersion? right) => !(left < right);
}
