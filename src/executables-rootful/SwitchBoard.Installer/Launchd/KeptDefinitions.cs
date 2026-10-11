using SwitchBoard.Installer.Hosting;
using SwitchBoard.Installer.Release;

namespace SwitchBoard.Installer.Launchd;

/// <summary>
/// What a release is started with: the three job definitions and the command, as they were written for it.
/// A release and what starts it belong together. Each installer writes job definitions for its own release,
/// and one release's programs may not start on another's: a release that binds its own ports cannot start
/// under a definition that has launchd hold them. So when another release takes the place of the installed
/// one, what the installed one is started with is kept, and 'rollback' puts it back with the release.
/// </summary>
// SECURITY INVARIANT: what is kept here becomes, when it is put back, a job definition that launchd runs as
// root's. So only root's own files are kept: a regular file, root's, that nobody else may write, read from
// where the installer itself wrote it and kept in a directory only root can write. Nothing of another
// account's is ever put back as a job definition, and what was kept is looked at again before it is.
internal static class KeptDefinitions
{
    private const int KeptMode = 644;

    private sealed record Definition(string Name, string Installed, int Mode);

    private static Definition[] Definitions(Layout layout) =>
    [
        new("engine.plist", layout.EnginePlist, 644),
        new("daemon.plist", layout.DaemonPlist, 644),
        new("web.plist", layout.WebPlist, 644),
        new("switchboard", layout.Wrapper, 755),
    ];

    /// <summary>Whether anything is kept of what a release was started with.</summary>
    public static bool Has(InstallContext context, string version) =>
        ReleaseManifest.IsSafeVersion(version)
        && Definitions(context.Layout).Any(definition => context.System.Stat(Path.Combine(context.Layout.KeptDefinitionsOf(version), definition.Name)).Kind == PathKind.File);

    /// <summary>
    /// Why what is in place now cannot be kept, or null when it can: every definition that is there is root's
    /// own file, as the installer wrote it.
    /// </summary>
    public static string? Refusal(InstallContext context)
    {
        foreach (var definition in Definitions(context.Layout))
        {
            var found = context.System.Stat(definition.Installed);
            if (found.Exists && !found.Is(PathKind.File, Layout.Root, Layout.Wheel, definition.Mode))
            {
                return $"{definition.Installed} is not a file that is {Layout.Root}:{Layout.Wheel} {definition.Mode}, as the installer writes it, so it is not kept as what a release is started with. "
                    + "'stage', run from the folder of the release that is installed, writes it again.";
            }
        }

        return null;
    }

    /// <summary>Whether any of it is in place now.</summary>
    public static bool AnyInPlace(InstallContext context) =>
        Definitions(context.Layout).Any(definition => context.System.Stat(definition.Installed).Kind == PathKind.File);

    /// <summary>Keeps what is in place now as what a release is started with, in place of whatever was kept under that name.</summary>
    public static void Keep(InstallContext context, string version)
    {
        var (system, layout) = (context.System, context.Layout);
        if (!ReleaseManifest.IsSafeVersion(version))
        {
            throw new InvalidOperationException($"'{version}' is not a plain version name.");
        }

        if (Refusal(context) is { } refusal)
        {
            throw new InvalidOperationException(refusal);
        }

        // With nothing in place there is nothing to keep, and what was kept before stays as it is.
        if (!AnyInPlace(context))
        {
            return;
        }

        var directory = layout.KeptDefinitionsOf(version);
        system.Delete(directory);
        system.CreateDirectory(layout.KeptDefinitions, Layout.Root, Layout.Wheel, 755);
        system.CreateDirectory(directory, Layout.Root, Layout.Wheel, 755);
        foreach (var definition in Definitions(layout).Where(definition => system.Stat(definition.Installed).Kind == PathKind.File))
        {
            system.WriteFile(Path.Combine(directory, definition.Name), system.ReadFile(definition.Installed), Layout.Root, Layout.Wheel, KeptMode);
        }
    }

    /// <summary>
    /// Puts back what a release was started with. Returns the files it replaced: a job whose definition was
    /// replaced has to be loaded again before launchd goes by it.
    /// </summary>
    public static IReadOnlyList<string> PutBack(InstallContext context, string version)
    {
        var (system, layout) = (context.System, context.Layout);
        var directory = layout.KeptDefinitionsOf(version);

        // Looked at whole before anything is written, so that either all of it is put back or none.
        var kept = Definitions(layout).Select(definition => (Definition: definition, Path: Path.Combine(directory, definition.Name))).Where(found => system.Stat(found.Path).Exists).ToList();
        foreach (var (_, path) in kept)
        {
            if (!system.Stat(path).Is(PathKind.File, Layout.Root, Layout.Wheel, KeptMode))
            {
                throw new InvalidOperationException($"{path} is not root's own file as it was kept, so nothing is put back from {directory}.");
            }
        }

        var replaced = new List<string>();
        foreach (var (definition, path) in kept)
        {
            var content = system.ReadFile(path);
            var inPlace = system.Stat(definition.Installed);
            if (inPlace.Is(PathKind.File, Layout.Root, Layout.Wheel, definition.Mode) && system.ReadFile(definition.Installed).AsSpan().SequenceEqual(content))
            {
                continue;
            }

            system.WriteFile(definition.Installed, content, Layout.Root, Layout.Wheel, definition.Mode);
            replaced.Add(definition.Installed);
        }

        return replaced;
    }

    public static void Forget(InstallContext context, string version)
    {
        if (ReleaseManifest.IsSafeVersion(version) && context.System.Stat(context.Layout.KeptDefinitionsOf(version)).Exists)
        {
            context.System.Delete(context.Layout.KeptDefinitionsOf(version));
        }
    }

    /// <summary>
    /// The releases something is kept for, other than <paramref name="except"/>. Only a directory the installer
    /// made is named: a real one, root's, with a version for its name. Anything else found there is left.
    /// </summary>
    public static IReadOnlyList<string> Others(InstallContext context, string? except) =>
    [
        .. context.System.ListDirectory(context.Layout.KeptDefinitions)
            .Where(name => name != except
                && ReleaseManifest.IsSafeVersion(name)
                && context.System.Stat(context.Layout.KeptDefinitionsOf(name)).Is(PathKind.Directory, Layout.Root, Layout.Wheel, 755)),
    ];
}
