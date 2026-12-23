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
    string? OutgoingDaemonPlistSha256,
    bool PlacedMissingTargetRootPlist = false,
    bool PlacedMissingTargetDaemonPlist = false);

internal sealed class ServiceJobs(ISystem system, InstallerLayout layout, ReleaseStaging staging)
{
    private (string Path, string Label, string Xml)[] Jobs =>
    [
        (layout.RootPlistPath, RootLabel, RenderRootDaemonPlist(layout)),
        (layout.DaemonPlistPath, DaemonLabel, RenderDaemonPlist(layout)),
    ];

    internal (string RootPlistSha256, string DaemonPlistSha256) RenderedPlistDigests() =>
        (ReleaseStaging.Hash(Encoding.UTF8.GetBytes(RenderRootDaemonPlist(layout))),
         ReleaseStaging.Hash(Encoding.UTF8.GetBytes(RenderDaemonPlist(layout))));

    internal (string? RootPlistSha256, string? DaemonPlistSha256) TryVerifyInstalledPlistsMatchSaved(InstalledRelease active)
    {
        string? rootSha = null;
        string? daemonSha = null;
        foreach (var (path, label, _) in Jobs)
        {
            var savedPath = Saved(active, label);
            if (!system.Exists(path) || !system.Exists(savedPath))
            {
                continue;
            }

            var liveBytes = system.ReadFileBounded(path, 65536);
            var savedBytes = system.ReadFileBounded(savedPath, 65536);
            if (!liveBytes.AsSpan().SequenceEqual(savedBytes))
            {
                continue;
            }

            var sha = ReleaseStaging.Hash(liveBytes);
            if (label == RootLabel)
            {
                rootSha = sha;
            }
            else
            {
                daemonSha = sha;
            }
        }

        return (rootSha, daemonSha);
    }

    internal (string RootPlistSha256, string DaemonPlistSha256) VerifyInstalledPlistsMatchSaved(InstalledRelease active)
    {
        string? rootSha = null;
        string? daemonSha = null;
        foreach (var (path, label, _) in Jobs)
        {
            var liveBytes = system.ReadFileBounded(path, 65536);
            var savedBytes = system.ReadFileBounded(Saved(active, label), 65536);
            if (!liveBytes.AsSpan().SequenceEqual(savedBytes))
            {
                throw new IOException("Installed launchd definition drifted. Run repair first.");
            }

            var sha = ReleaseStaging.Hash(liveBytes);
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

    internal PreparedJobDigests Prepare(
        InstalledRelease? active,
        InstalledRelease target,
        bool restore,
        DirectoryIdentity expectedTargetRootIdentity,
        DirectoryIdentity? expectedOutgoingRootIdentity = null,
        string? expectedRestoreRootSha = null,
        string? expectedRestoreDaemonSha = null,
        string? expectedOutgoingRootSha = null,
        string? expectedOutgoingDaemonSha = null,
        bool fillMissingSavedTargetPlists = false,
        Action? beforeWrites = null,
        Action<string, FileIdentity>? beforeExclusiveTargetPlistRename = null,
        Action<string, FileIdentity>? onExclusiveTargetPlistPlaced = null,
        DirectoryIdentity? expectedTargetLaunchdDirIdentity = null)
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

        // Pass 1 (read-only preflight): verify EVERY outgoing and target prerequisite — including private
        // 0700 root:wheel launchd/ directories and saved plist ownership/modes matching ServiceJobs.Start —
        // before writing ANY file or stopping running services.
        var targetLaunchdDir = staging.DirectoryOf(target) + "/launchd";
        if (!system.HasOwnedPrivateDirectory(targetLaunchdDir))
        {
            throw new IOException(
                $"Refusing to prepare launchd definitions for release {target.Version} inside a directory with unexpected ownership or permissions.");
        }

        var observedTargetLaunchdDirId = system.ReadDirectoryIdentity(targetLaunchdDir)
            ?? throw new IOException($"Saved launchd directory for release {target.Version} is missing.");
        if (expectedTargetLaunchdDirIdentity is { } expectedLaunchdId &&
            observedTargetLaunchdDirId != expectedLaunchdId)
        {
            throw new IOException(
                $"Saved launchd directory identity for release {target.Version} does not match the recorded staging provenance.");
        }

        var targetLaunchdDirIdentity = expectedTargetLaunchdDirIdentity ?? observedTargetLaunchdDirId;

        if (active is not null && active.Version != target.Version &&
            !system.HasOwnedPrivateDirectory(staging.DirectoryOf(active) + "/launchd"))
        {
            throw new IOException(
                $"Refusing to transition from release {active.Version} because its launchd directory has unexpected ownership or permissions.");
        }

        string? outgoingRootSha = null;
        string? outgoingDaemonSha = null;
        var isSameVersionRepair = !restore && active is not null &&
            string.Equals(active.Version, target.Version, StringComparison.Ordinal);
        var targetSnapshots = new (string Label, string? SavedSha256, byte[]? RenderedBytes, FileIdentity? ExistingFileId)[jobs.Length];
        for (var i = 0; i < jobs.Length; i++)
        {
            var (path, label, xml) = jobs[i];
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

                var outgoingSha = ReleaseStaging.Hash(bytes);
                var expectedOutgoingSha = label == RootLabel ? expectedOutgoingRootSha : expectedOutgoingDaemonSha;
                if (expectedOutgoingSha is not null && !string.Equals(outgoingSha, expectedOutgoingSha, StringComparison.Ordinal))
                {
                    throw new IOException("Installed or saved launchd definition does not match the recorded release provenance. Run repair first.");
                }

                if (expectedOutgoingRootIdentity is { } outId &&
                    !system.VerifyExistingReleaseFile(layout.ReleasesDir, active.Version, outId, "launchd", label + ".plist", outgoingSha))
                {
                    throw new IOException($"Saved launchd definition for outgoing release {active.Version} is missing.");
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
                var expectedRestoreSha = label == RootLabel ? expectedRestoreRootSha : expectedRestoreDaemonSha;
                var savedPath = Saved(target, label);
                if (expectedRestoreSha is null && fillMissingSavedTargetPlists)
                {
                    if (system.Exists(savedPath))
                    {
                        throw new IOException(
                            $"Refusing to overwrite an unrecorded file occupying previously absent launchd plist '{label}.plist' for retained release {target.Version}.");
                    }

                    targetSnapshots[i] = (label, null, Encoding.UTF8.GetBytes(xml), null);
                }
                else
                {
                    var savedBytes = system.ReadFileBounded(savedPath, 65536);
                    var observedSha = ReleaseStaging.Hash(savedBytes);
                    if (expectedRestoreSha is not null && !string.Equals(observedSha, expectedRestoreSha, StringComparison.Ordinal))
                    {
                        throw new IOException("Saved launchd plist content does not match the recorded release provenance.");
                    }

                    if (!system.VerifyExistingReleaseFile(layout.ReleasesDir, target.Version, expectedTargetRootIdentity, "launchd", label + ".plist", observedSha))
                    {
                        throw new IOException($"Saved launchd definition for release {target.Version} is missing.");
                    }

                    targetSnapshots[i] = (label, observedSha, null, null);
                }
            }
            else
            {
                var existingFileId = isSameVersionRepair ? system.ReadFileIdentity(Saved(target, label)) : null;
                targetSnapshots[i] = (label, null, Encoding.UTF8.GetBytes(xml), existingFileId);
            }
        }

        // Pass 2 (writes): only executed after all outgoing and target preflight checks succeeded.
        // Outgoing saved plists are already verified intact in Pass 1 and are never rewritten here.
        beforeWrites?.Invoke();
        string? targetRootSha = null;
        string? targetDaemonSha = null;
        var placedMissingRoot = false;
        var placedMissingDaemon = false;

        for (var i = 0; i < jobs.Length; i++)
        {
            var (label, savedSha, renderedBytes, existingFileId) = targetSnapshots[i];
            string targetSha;
            if (renderedBytes is not null)
            {
                targetSha = ReleaseStaging.Hash(renderedBytes);
                if (isSameVersionRepair)
                {
                    system.PlaceReleaseFile(
                        layout.ReleasesDir,
                        target.Version,
                        expectedTargetRootIdentity,
                        "launchd/" + label + ".plist",
                        renderedBytes,
                        Modes.PrivateFile,
                        RootUser,
                        WheelGroup,
                        exclusive: existingFileId is null,
                        expectedParentIdentity: targetLaunchdDirIdentity,
                        expectedExistingFileIdentity: existingFileId);
                }
                else
                {
                    FileIdentity? placedId = null;
                    system.PlaceReleaseFile(
                        layout.ReleasesDir,
                        target.Version,
                        expectedTargetRootIdentity,
                        "launchd/" + label + ".plist",
                        renderedBytes,
                        Modes.PrivateFile,
                        RootUser,
                        WheelGroup,
                        exclusive: true,
                        beforeExclusiveRename: id =>
                        {
                            placedId = id;
                            beforeExclusiveTargetPlistRename?.Invoke(label, id);
                        },
                        expectedParentIdentity: targetLaunchdDirIdentity);
                    if (placedId is { } id)
                    {
                        onExclusiveTargetPlistPlaced?.Invoke(label, id);
                    }

                    if (restore && fillMissingSavedTargetPlists)
                    {
                        if (label == RootLabel)
                        {
                            placedMissingRoot = true;
                        }
                        else
                        {
                            placedMissingDaemon = true;
                        }
                    }
                }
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

        VerifySavedPlistDigests(target, targetRootSha!, targetDaemonSha!, expectedTargetRootIdentity,
            restore && !placedMissingRoot && !placedMissingDaemon
                ? "Saved launchd plist content does not match the recorded release provenance."
                : "Saved launchd plist content does not match the rendered definition.");
        if (active is not null && active.Version != target.Version)
        {
            VerifySavedPlistDigests(active, outgoingRootSha!, outgoingDaemonSha!,
                expectedOutgoingRootIdentity ?? throw new IOException($"Missing recorded directory identity for outgoing release {active.Version}."),
                "Saved outgoing launchd plist content changed during preparation.");
        }

        return new(targetRootSha!, targetDaemonSha!, outgoingRootSha, outgoingDaemonSha, placedMissingRoot, placedMissingDaemon);
    }

    internal void VerifySavedPlistDigests(
        InstalledRelease release,
        string expectedRootSha,
        string expectedDaemonSha,
        DirectoryIdentity expectedRootIdentity,
        string message)
    {
        var observedRoot = ReleaseStaging.Hash(system.ReadFileBounded(Saved(release, RootLabel), 65536));
        var observedDaemon = ReleaseStaging.Hash(system.ReadFileBounded(Saved(release, DaemonLabel), 65536));
        if (!string.Equals(observedRoot, expectedRootSha, StringComparison.Ordinal) ||
            !string.Equals(observedDaemon, expectedDaemonSha, StringComparison.Ordinal))
        {
            throw new IOException(message);
        }

        if (!system.VerifyExistingReleaseFile(layout.ReleasesDir, release.Version, expectedRootIdentity, "launchd", RootLabel + ".plist", expectedRootSha) ||
            !system.VerifyExistingReleaseFile(layout.ReleasesDir, release.Version, expectedRootIdentity, "launchd", DaemonLabel + ".plist", expectedDaemonSha))
        {
            throw new IOException(message);
        }
    }

    internal void Stop()
    {
        foreach (var (path, label, _) in Jobs.Reverse())
        {
            system.UnloadServiceJob(label, path);
        }
    }

    internal void Start(
        InstalledRelease release,
        string expectedRootPlistSha256,
        string expectedDaemonPlistSha256,
        DirectoryIdentity expectedRootIdentity)
    {
        if (system.ReadDirectoryIdentity(staging.DirectoryOf(release)) != expectedRootIdentity)
        {
            throw new IOException($"Release directory identity for {release.Version} changed before service activation.");
        }

        var jobs = Jobs;
        var verified = new (string Path, byte[] Bytes)[jobs.Length];
        for (var i = 0; i < jobs.Length; i++)
        {
            var (path, label, _) = jobs[i];
            var expectedSha = label == RootLabel ? expectedRootPlistSha256 : expectedDaemonPlistSha256;
            if (!system.VerifyExistingReleaseFile(layout.ReleasesDir, release.Version, expectedRootIdentity, "launchd", label + ".plist", expectedSha))
            {
                throw new IOException($"Saved launchd definition for {label} is missing.");
            }

            var bytes = system.ReadFileBounded(Saved(release, label), 65536);
            if (!string.Equals(ReleaseStaging.Hash(bytes), expectedSha, StringComparison.Ordinal))
            {
                throw new IOException($"Saved launchd definition for {label} no longer matches its expected digest.");
            }

            verified[i] = (path, bytes);
        }

        if (system.ReadDirectoryIdentity(staging.DirectoryOf(release)) != expectedRootIdentity)
        {
            throw new IOException($"Release directory identity for {release.Version} changed before switching release links.");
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

            if (system.ReadDirectoryIdentity(staging.DirectoryOf(release)) != expectedRootIdentity)
            {
                throw new IOException($"Release directory identity for {release.Version} changed immediately before bootstrapping service job.");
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
