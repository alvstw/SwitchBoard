namespace SwitchBoard.Installer.Release;

/// <summary>Which of two releases is the older, by their names.</summary>
public static class ReleaseOrder
{
    /// <summary>
    /// A release's place in the order of releases, or null when its name is not a version. "0.3.0-check" is
    /// 0.3.0 here: what follows a dash names a build, not a place in the order.
    /// </summary>
    public static Version? Numbered(string version) =>
        Version.TryParse(version.Split('-')[0], out var parsed) ? parsed : null;

    // SECURITY INVARIANT: an installation only moves forward. A release older than the one installed is never
    // installed over it, by any command: an older release is one whose faults are known. The way back is
    // 'rollback', which goes to the one release that ran here before and to nothing older. Two names that
    // cannot be compared are not in an order, so neither is installed over the other.
    /// <summary>
    /// Why <paramref name="offered"/> is not installed over <paramref name="installed"/>, or null when it may
    /// be: it is the same release, or it is not older.
    /// </summary>
    public static string? Refusal(string installed, string offered)
    {
        if (offered == installed)
        {
            return null;
        }

        if (Numbered(installed) is not { } has || Numbered(offered) is not { } comes)
        {
            return $"Release {offered} cannot be placed before or after release {installed}, which is installed: one of the two names is not a version.";
        }

        return comes < has
            ? $"Release {offered} is older than release {installed}, which is installed, and an installation does not go backwards. "
                + "To go back to the release that was installed before this one, use 'rollback'."
            : null;
    }
}
