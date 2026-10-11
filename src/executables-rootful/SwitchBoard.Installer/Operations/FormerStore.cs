using SwitchBoard.Installer.Hosting;
using SwitchBoard.Output;

namespace SwitchBoard.Installer.Operations;

/// <summary>
/// The store an earlier release kept, which this release does not open. A release that replaces the store,
/// and does not bring the old one up to date, starts one of its own under another name; so an earlier release
/// that is gone back to never opens a store it does not know, and this one never reads what it cannot check.
/// Once this release is up the old store is nobody's, and it is deleted with what it holds: the tokens and the
/// audit trail of the earlier release.
/// </summary>
internal static class FormerStore
{
    /// <summary>The former store's files that are there now.</summary>
    public static IReadOnlyList<string> Found(InstallContext context) =>
        [.. context.Layout.FormerStoreFiles.Where(path => context.System.Stat(path).Kind != PathKind.Missing)];

    /// <summary>What a plan says of a former store before anything is done, or nothing when there is none.</summary>
    public static void SayWhatAnUpgradeDoes(InstallContext context)
    {
        if (Found(context) is not { Count: > 0 } found)
        {
            return;
        }

        var output = context.Output;
        output.Line($"  This release keeps a store of its own and does not read the one an earlier release kept: {string.Join(", ", found)}.");
        output.Line("  Once this release is up, that one is deleted, with the tokens and the audit trail it holds. Nothing is carried over: tokens are issued again.");
    }

    // SECURITY INVARIANT: this deletes files that are named here, in full, and nothing else: no pattern, no
    // directory, nothing a file names. The directory belongs to the daemon's account, so whatever is found
    // under one of those names is taken to be anything at all: a file or a link is removed as itself, by
    // descriptor and without following it, and a directory is left where it is and said.
    /// <summary>
    /// Deletes the former store. It is called only once this release is up: an upgrade that does not come up
    /// goes back to the earlier release, which then still has its store.
    /// </summary>
    public static void Remove(InstallContext context)
    {
        var (system, output) = (context.System, context.Output);
        var removed = new List<string>();
        foreach (var path in context.Layout.FormerStoreFiles)
        {
            switch (system.Stat(path).Kind)
            {
                case PathKind.File or PathKind.SymbolicLink:
                    system.Delete(path);
                    removed.Add(path);
                    break;
                case PathKind.Directory:
                    output.Line($"{path} is a directory, which no release made there. It is left as it is.");
                    break;
            }
        }

        if (removed.Count == 0)
        {
            return;
        }

        output.Line($"Deleted the store an earlier release kept, which this release does not read: {string.Join(", ", removed)}.");
        output.Line($"Its tokens and its audit trail went with it. Issue tokens again with: {context.Layout.Wrapper} platform access token issue --name <name> --permission <Observe|Control|Administer>");
    }

    /// <summary>Says, in a check of the installation, that a former store is still there. It is no failure of the installation.</summary>
    public static void Warn(InstallContext context)
    {
        if (Found(context) is not { Count: > 0 } found)
        {
            return;
        }

        context.Output.Outcome(
            "warn",
            Tone.Caution,
            "the store of an earlier release is still there",
            $"{string.Join(", ", found)}",
            "This release does not read it. 'upgrade', run from the folder of the release that is installed, deletes it.");
    }
}
