using System.Text;
using SwitchBoard.Installer.Launchd;
using SwitchBoard.Installer.Layout;
using SwitchBoard.Installer.System;
using static SwitchBoard.Installer.Layout.InstallerLayout;
using static SwitchBoard.Installer.Launchd.LaunchdJobRenderer;

namespace SwitchBoard.Installer.Operations;

internal sealed class ServiceJobs(ISystem system, InstallerLayout layout, ReleaseStaging staging)
{
    private (string Path, string Label, string Xml)[] Jobs =>
    [
        (layout.RootPlistPath, RootLabel, RenderRootDaemonPlist(layout)),
        (layout.DaemonPlistPath, DaemonLabel, RenderDaemonPlist(layout)),
    ];

    private (string Link, string Target)[] Links =>
    [
        (layout.BinSymlinkPath, layout.CurrentLinkPath + "/bin/switchboard"),
        (layout.InstallerSymlinkPath, layout.CurrentLinkPath + "/bin/switchboard-installer"),
    ];

    private string Saved(InstalledRelease release, string label) =>
        staging.DirectoryOf(release) + "/launchd/" + label + ".plist";

    private static readonly string[] LegacyLaunchdFiles =
    [
        "local.switchboard.engine.plist",
        "local.switchboard.daemon.plist",
        "local.switchboard.mihomo.plist",
        "local.switchboard.web.plist",
        "local.switchboard.broker.plist",
    ];

    internal void Prepare(InstalledRelease? active, InstalledRelease target, bool restore)
    {
        foreach (var (link, targetPath) in Links)
        {
            if (system.ReadLink(link) is { } found && found != targetPath)
            {
                throw new IOException("An unrelated command already occupies a SwitchBoard link.");
            }
        }

        if (active is null)
        {
            var launchdDir = Path.GetDirectoryName(layout.RootPlistPath)!;
            foreach (var legacy in LegacyLaunchdFiles)
            {
                if (system.Exists(launchdDir + "/" + legacy))
                {
                    throw new IOException("A legacy SwitchBoard launchd job is still installed. Remove it before installing.");
                }
            }
        }

        foreach (var (path, label, xml) in Jobs)
        {
            if (active is null && system.Exists(path))
            {
                throw new IOException("Refusing to replace an unowned launchd job.");
            }

            if (active is not null && active.Version != target.Version)
            {
                var bytes = system.ReadFileBounded(path, 65536);
                if (!bytes.AsSpan().SequenceEqual(system.ReadFileBounded(Saved(active, label), 65536)))
                {
                    throw new IOException("Installed launchd definition drifted. Run repair first.");
                }

                system.PlaceFileAtomically(Saved(active, label), bytes, Modes.PrivateFile, RootUser, WheelGroup);
            }

            if (restore)
            {
                system.ReadFileBounded(Saved(target, label), 65536);
            }
            else
            {
                system.PlaceFileAtomically(Saved(target, label), Encoding.UTF8.GetBytes(xml), Modes.PrivateFile, RootUser, WheelGroup);
            }
        }
    }

    internal void Stop()
    {
        foreach (var (path, label, _) in Jobs.Reverse())
        {
            system.UnloadServiceJob(label, path);
        }
    }

    internal void Start(InstalledRelease release)
    {
        system.SetSymlinkAtomically(layout.CurrentLinkPath, staging.DirectoryOf(release));
        foreach (var (link, target) in Links)
        {
            system.SetSymlinkAtomically(link, target);
        }

        foreach (var (path, label, _) in Jobs)
        {
            var bytes = system.ReadFileBounded(Saved(release, label), 65536);
            system.PlaceFileAtomically(path, bytes, Modes.PublicFile, RootUser, WheelGroup);
            if (!bytes.AsSpan().SequenceEqual(system.ReadFileBounded(path, 65536)))
            {
                throw new IOException("Service job readback failed.");
            }

            system.LoadServiceJob(path);
        }
    }

    internal void VerifyLinks(InstalledRelease active)
    {
        if (system.ReadLink(layout.CurrentLinkPath) != staging.DirectoryOf(active) ||
            Links.Any(pair => system.ReadLink(pair.Link) != pair.Target))
        {
            throw new IOException("The active release links do not match the selected release.");
        }
    }

    internal void Remove()
    {
        Stop();
        foreach (var (path, _, _) in Jobs)
        {
            system.DeleteFileNoFollow(path);
        }

        foreach (var (link, target) in Links)
        {
            if (system.ReadLink(link) == target)
            {
                system.DeleteFileNoFollow(link);
            }
        }
    }
}
