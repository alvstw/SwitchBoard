using System.Text;
using SwitchBoard.Installer.Launchd;
using SwitchBoard.Installer.Layout;
using SwitchBoard.Installer.System;
using static SwitchBoard.Installer.Layout.InstallerLayout;
using static SwitchBoard.Installer.Launchd.LaunchdJobRenderer;

namespace SwitchBoard.Installer.Operations;

internal sealed record PreparedJobDigests(
    string TargetRootPlistSha256,
    string TargetDaemonPlistSha256,
    string? OutgoingRootPlistSha256,
    string? OutgoingDaemonPlistSha256);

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

    internal (string RootPlistSha256, string DaemonPlistSha256) VerifySavedAndLivePlists(
        InstalledRelease active, LaunchdSlotDigests? expectedDigests = null)
    {
        if (!system.HasOwnedPrivateDirectory(staging.DirectoryOf(active) + "/launchd"))
        {
            throw new IOException($"Launchd directory for release {active.Version} has unexpected ownership or permissions.");
        }

        string? rootSha = null;
        string? daemonSha = null;
        foreach (var (path, label, _) in Jobs)
        {
            var savedPath = Saved(active, label);
            if (!system.HasPermissions(savedPath, Modes.PrivateFile, RootUser, WheelGroup))
            {
                throw new IOException($"Saved launchd definition for {label} has unexpected ownership or permissions.");
            }

            var liveBytes = system.ReadFileBounded(path, 65536);
            var savedBytes = system.ReadFileBounded(savedPath, 65536);
            if (!liveBytes.AsSpan().SequenceEqual(savedBytes))
            {
                throw new IOException("Installed launchd definition drifted. Run repair first.");
            }

            var sha = ReleaseStaging.Hash(savedBytes);
            var expectedSha = label == RootLabel
                ? expectedDigests?.RootPlistSha256Hex
                : expectedDigests?.DaemonPlistSha256Hex;
            if (expectedSha is not null && !string.Equals(sha, expectedSha, StringComparison.Ordinal))
            {
                throw new IOException("Saved launchd plist content does not match the recorded release state. Run repair first.");
            }

            if (label == RootLabel)
            {
                rootSha = sha;
            }
            else
            {
                daemonSha = sha;
            }
        }

        return (rootSha!, daemonSha!);
    }

    internal PreparedJobDigests Prepare(
        InstalledRelease? active,
        InstalledRelease target,
        bool restore,
        LaunchdSlotDigests? expectedOutgoingDigests = null,
        LaunchdSlotDigests? expectedRestoreDigests = null)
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

        var jobs = Jobs;

        // Pass 1 (read-only preflight): verify every outgoing and target prerequisite before writing any file.
        if (!system.HasOwnedPrivateDirectory(staging.DirectoryOf(target) + "/launchd"))
        {
            throw new IOException(
                $"Refusing to prepare launchd definitions for release {target.Version} inside a directory with unexpected ownership or permissions.");
        }

        if (active is not null && active.Version != target.Version &&
            !system.HasOwnedPrivateDirectory(staging.DirectoryOf(active) + "/launchd"))
        {
            throw new IOException(
                $"Refusing to transition from release {active.Version} because its launchd directory has unexpected ownership or permissions.");
        }

        string? outgoingRootSha = null;
        string? outgoingDaemonSha = null;
        var targetSnapshots = new (string Label, string? SavedSha256, byte[]? RenderedBytes)[jobs.Length];
        for (var i = 0; i < jobs.Length; i++)
        {
            var (path, label, xml) = jobs[i];
            if (active is null && system.Exists(path))
            {
                throw new IOException("Refusing to replace an unowned launchd job.");
            }

            if (active is not null && active.Version != target.Version)
            {
                var savedActivePath = Saved(active, label);
                if (!system.HasPermissions(savedActivePath, Modes.PrivateFile, RootUser, WheelGroup))
                {
                    throw new IOException($"Saved launchd definition for outgoing release {active.Version} has unexpected ownership or permissions.");
                }

                var liveBytes = system.ReadFileBounded(path, 65536);
                var savedBytes = system.ReadFileBounded(savedActivePath, 65536);
                if (!liveBytes.AsSpan().SequenceEqual(savedBytes))
                {
                    throw new IOException("Installed launchd definition drifted. Run repair first.");
                }

                var outgoingSha = ReleaseStaging.Hash(liveBytes);
                var expectedOutgoingSha = label == RootLabel
                    ? expectedOutgoingDigests?.RootPlistSha256Hex
                    : expectedOutgoingDigests?.DaemonPlistSha256Hex;
                if (expectedOutgoingSha is not null && !string.Equals(outgoingSha, expectedOutgoingSha, StringComparison.Ordinal))
                {
                    throw new IOException("Installed or saved launchd definition does not match the recorded release state. Run repair first.");
                }

                if (label == RootLabel)
                {
                    outgoingRootSha = outgoingSha;
                }
                else
                {
                    outgoingDaemonSha = outgoingSha;
                }
            }

            if (restore)
            {
                var savedPath = Saved(target, label);
                if (!system.HasPermissions(savedPath, Modes.PrivateFile, RootUser, WheelGroup))
                {
                    throw new IOException($"Saved launchd definition for release {target.Version} has unexpected ownership or permissions.");
                }

                var savedBytes = system.ReadFileBounded(savedPath, 65536);
                var observedSha = ReleaseStaging.Hash(savedBytes);
                var expectedRestoreSha = label == RootLabel
                    ? expectedRestoreDigests?.RootPlistSha256Hex
                    : expectedRestoreDigests?.DaemonPlistSha256Hex;
                if (expectedRestoreSha is not null && !string.Equals(observedSha, expectedRestoreSha, StringComparison.Ordinal))
                {
                    throw new IOException("Saved launchd plist content does not match the recorded release state.");
                }

                targetSnapshots[i] = (label, observedSha, null);
            }
            else
            {
                targetSnapshots[i] = (label, null, Encoding.UTF8.GetBytes(xml));
            }
        }

        // Pass 2 (writes): never rewrite outgoing saved plists.
        string? targetRootSha = null;
        string? targetDaemonSha = null;
        for (var i = 0; i < jobs.Length; i++)
        {
            var (label, savedSha, renderedBytes) = targetSnapshots[i];
            string targetSha;
            if (renderedBytes is not null)
            {
                targetSha = ReleaseStaging.Hash(renderedBytes);
                system.PlaceFileAtomically(Saved(target, label), renderedBytes, Modes.PrivateFile, RootUser, WheelGroup);
            }
            else
            {
                targetSha = savedSha!;
            }

            if (label == RootLabel)
            {
                targetRootSha = targetSha;
            }
            else
            {
                targetDaemonSha = targetSha;
            }
        }

        VerifySavedPlistDigests(target, targetRootSha!, targetDaemonSha!,
            restore
                ? "Saved launchd plist content does not match the recorded release state."
                : "Saved launchd plist content does not match the rendered definition.");
        if (active is not null && active.Version != target.Version)
        {
            VerifySavedPlistDigests(active, outgoingRootSha!, outgoingDaemonSha!,
                "Saved outgoing launchd plist content changed during preparation.");
        }

        return new(targetRootSha!, targetDaemonSha!, outgoingRootSha, outgoingDaemonSha);
    }

    private void VerifySavedPlistDigests(
        InstalledRelease release,
        string expectedRootSha,
        string expectedDaemonSha,
        string message)
    {
        foreach (var (label, expectedSha) in new[] { (RootLabel, expectedRootSha), (DaemonLabel, expectedDaemonSha) })
        {
            var savedPath = Saved(release, label);
            if (!system.HasPermissions(savedPath, Modes.PrivateFile, RootUser, WheelGroup))
            {
                throw new IOException(message);
            }

            var observed = ReleaseStaging.Hash(system.ReadFileBounded(savedPath, 65536));
            if (!string.Equals(observed, expectedSha, StringComparison.Ordinal))
            {
                throw new IOException(message);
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

    internal void Start(InstalledRelease release, string expectedRootPlistSha256, string expectedDaemonPlistSha256)
    {
        if (!system.HasOwnedPrivateDirectory(staging.DirectoryOf(release) + "/launchd"))
        {
            throw new IOException($"Launchd directory for release {release.Version} has unexpected ownership or permissions.");
        }

        var jobs = Jobs;
        var verified = new (string Path, byte[] Bytes)[jobs.Length];
        for (var i = 0; i < jobs.Length; i++)
        {
            var (path, label, _) = jobs[i];
            var expectedSha = label == RootLabel ? expectedRootPlistSha256 : expectedDaemonPlistSha256;
            var savedPath = Saved(release, label);
            if (!system.HasPermissions(savedPath, Modes.PrivateFile, RootUser, WheelGroup))
            {
                throw new IOException($"Saved launchd definition for {label} has unexpected ownership or permissions.");
            }

            var bytes = system.ReadFileBounded(savedPath, 65536);
            if (!string.Equals(ReleaseStaging.Hash(bytes), expectedSha, StringComparison.Ordinal))
            {
                throw new IOException($"Saved launchd definition for {label} no longer matches its expected digest.");
            }

            verified[i] = (path, bytes);
        }

        system.SetSymlinkAtomically(layout.CurrentLinkPath, staging.DirectoryOf(release));
        foreach (var (link, target) in Links)
        {
            system.SetSymlinkAtomically(link, target);
        }

        foreach (var (path, bytes) in verified)
        {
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
