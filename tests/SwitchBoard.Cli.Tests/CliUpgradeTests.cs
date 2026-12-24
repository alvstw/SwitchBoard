using System.Diagnostics;
using System.IO.Compression;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using SwitchBoard.Daemon.Http;
using SwitchBoard.Kernel;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Release;
using SwitchBoard.Transport;
using static SwitchBoard.Transport.IpcCommandKind;

namespace SwitchBoard.Cli.Tests;

public sealed class CliUpgradeTests
{
    private const string FeedUrl = "https://updates.example.test";
    private const string DownloadPrefix = "https://github.com/alvstw/SwitchBoard-releases/releases/download/";
    private const string BaseSuffix = "/Library/Application Support/SwitchBoard";
    private static readonly TestClock Clock = new();
    private static readonly UnixFileMode Mode0700 = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
    private static readonly UnixFileMode Mode0755 = Mode0700 | UnixFileMode.GroupRead | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherExecute;
    private static readonly UnixFileMode Mode0600 = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private static readonly UnixFileMode Mode0644 = Mode0600 | UnixFileMode.GroupRead | UnixFileMode.OtherRead;

    private static int CreateHardLink(string oldPath, string newPath)
    {
        var start = new ProcessStartInfo("/bin/ln") { UseShellExecute = false };
        start.ArgumentList.Add(oldPath);
        start.ArgumentList.Add(newPath);
        using var process = Process.Start(start) ?? throw new InvalidOperationException("Could not start /bin/ln.");
        process.WaitForExit();
        return process.ExitCode;
    }

    [Fact]
    public async Task UpgradeCommandsParseAliasesHelpAndRejectInvalidFlagCombinations()
    {
        var stub = new StubTransport(_ => "{}");
        var app = new SwitchBoardCliApp(stub, Clock);

        foreach (var helpArgs in new[]
        {
            new[] { "upgrade", "--help" },
            new[] { "update", "apply", "--help" },
            new[] { "platform", "update", "apply", "--help" },
        })
        {
            var help = (await CliResult.RunAsync(app, helpArgs)).Success();
            Assert.Contains("--download-only", help, StringComparison.Ordinal);
            Assert.Contains("--keep-archive", help, StringComparison.Ordinal);
            Assert.Contains("--trust-system-ca", help, StringComparison.Ordinal);
            Assert.Contains("--reset-engine-binary", help, StringComparison.Ordinal);
            Assert.Contains("--non-interactive", help, StringComparison.Ordinal);
        }

        (await CliResult.RunAsync(app, "--json", "upgrade"))
            .AssertFailure(2, "Use --json with --download-only (interactive sudo upgrades cannot emit JSON).");
        (await CliResult.RunAsync(app, "--json", "update", "apply"))
            .AssertFailure(2, "Use --json with --download-only (interactive sudo upgrades cannot emit JSON).");
        (await CliResult.RunAsync(app, "upgrade", "--download-only", "--trust-system-ca"))
            .AssertFailure(2, "Do not combine --download-only with installer flags (--trust-system-ca, --reset-engine-binary, --non-interactive).");
        (await CliResult.RunAsync(app, "upgrade", "--download-only", "--reset-engine-binary"))
            .AssertFailure(2, "Do not combine --download-only with installer flags (--trust-system-ca, --reset-engine-binary, --non-interactive).");
        (await CliResult.RunAsync(app, "upgrade", "--download-only", "--non-interactive"))
            .AssertFailure(2, "Do not combine --download-only with installer flags (--trust-system-ca, --reset-engine-binary, --non-interactive).");
        (await CliResult.RunAsync(app, "upgrade", "--channel", "Nightly"))
            .AssertFailure(2, "Use --channel Stable, Beta or Alpha.");
        Assert.Empty(stub.Calls);
    }

    [Fact]
    public void InstalledInstallerVerifiesPinnedChainAndRejectsUnsafeStates()
    {
        using var dir = new CliDirectory();
        var (installerPath, releaseBinDir, baseDir, currentLink) = CreateSandboxInstallation(dir.Root, "1.0.0-alpha.9");
        var releasesDir = Path.Combine(baseDir, "releases");
        var slotDir = Path.Combine(releasesDir, "1.0.0-alpha.9");

        Assert.IsType<InvalidValueError>(InstalledInstaller.ResolveAndVerify("/", requireRootOwnership: false).Error);

        // 1. Valid installation resolves canonical path and ReleaseVersion.
        var ok = InstalledInstaller.ResolveAndVerify(dir.Root, requireRootOwnership: false);
        Assert.True(ok.IsSuccess, ok.IsFailure ? ok.Error.Message : null);
        Assert.Equal(installerPath, ok.Value.Path);
        Assert.Equal("1.0.0-alpha.9", ok.Value.Version.ToString());

        // 2. Live root ownership requirement rejects non-root files/directories.
        Assert.IsType<SecurityViolationError>(InstalledInstaller.ResolveAndVerify(dir.Root, requireRootOwnership: true).Error);

        // 3. Hardlinked installer binary is rejected.
        var hardLink = Path.Combine(dir.Root, "hardlink-installer");
        Assert.Equal(0, CreateHardLink(installerPath, hardLink));
        Assert.IsType<SecurityViolationError>(InstalledInstaller.ResolveAndVerify(dir.Root, requireRootOwnership: false).Error);
        File.Delete(hardLink);

        // 4. Setuid and setgid bits are rejected (validated directly because macOS strips/forbids them under /private/tmp for non-root).
        var setUidStatus = new CliDarwinNative.FileStatus { Mode = 0x8000 | 0x800 | 0x1ED, Links = 1, Owner = 0 };
        Assert.IsType<SecurityViolationError>(InstalledInstaller.ValidateBinaryStatus(setUidStatus, requireRootOwnership: true).Error);
        var setGidStatus = new CliDarwinNative.FileStatus { Mode = 0x8000 | 0x400 | 0x1ED, Links = 1, Owner = 0 };
        Assert.IsType<SecurityViolationError>(InstalledInstaller.ValidateBinaryStatus(setGidStatus, requireRootOwnership: true).Error);

        // 5. Group-writable and non-executable installer binaries are rejected.
        var origMode = File.GetUnixFileMode(installerPath);
        File.SetUnixFileMode(installerPath, origMode | UnixFileMode.GroupWrite);
        Assert.IsType<SecurityViolationError>(InstalledInstaller.ResolveAndVerify(dir.Root, requireRootOwnership: false).Error);
        File.SetUnixFileMode(installerPath, Mode0644);
        Assert.IsType<SecurityViolationError>(InstalledInstaller.ResolveAndVerify(dir.Root, requireRootOwnership: false).Error);
        File.SetUnixFileMode(installerPath, origMode);

        // 6. Missing installer binary returns NotFoundError.
        File.Delete(installerPath);
        Assert.IsType<NotFoundError>(InstalledInstaller.ResolveAndVerify(dir.Root, requireRootOwnership: false).Error);
        File.WriteAllText(installerPath, "installer");
        File.SetUnixFileMode(installerPath, Mode0755);

        // 7. Group-writable releases, slot, and bin directories are rejected.
        foreach (var targetDir in new[] { releasesDir, slotDir, releaseBinDir })
        {
            File.SetUnixFileMode(targetDir, Mode0755 | UnixFileMode.GroupWrite);
            Assert.IsType<SecurityViolationError>(InstalledInstaller.ResolveAndVerify(dir.Root, requireRootOwnership: false).Error);
            File.SetUnixFileMode(targetDir, Mode0755);
        }

        // 8. Symlink at bin directory is rejected.
        var realBin = Path.Combine(dir.Root, "real-bin");
        Directory.Move(releaseBinDir, realBin);
        Directory.CreateSymbolicLink(releaseBinDir, realBin);
        Assert.IsType<SecurityViolationError>(InstalledInstaller.ResolveAndVerify(dir.Root, requireRootOwnership: false).Error);
        Directory.Delete(releaseBinDir);
        Directory.Move(realBin, releaseBinDir);

        // 9. Current symlink escaping releases/, invalid version, or trailing slash is rejected.
        var outside = Path.Combine(dir.Root, "outside");
        Directory.CreateDirectory(outside);
        foreach (var badTarget in new[]
        {
            outside,
            Path.Combine(releasesDir, "not-a-version"),
            Path.Combine(releasesDir, "1.0.0-alpha.9", "nested"),
            slotDir + "/",
        })
        {
            File.Delete(currentLink);
            File.CreateSymbolicLink(currentLink, badTarget);
            Assert.IsType<SecurityViolationError>(InstalledInstaller.ResolveAndVerify(dir.Root, requireRootOwnership: false).Error);
        }

        // 10. Non-symlink current entry, missing current link, and missing base directory.
        File.Delete(currentLink);
        File.WriteAllText(currentLink, "not-a-symlink");
        Assert.IsType<SecurityViolationError>(InstalledInstaller.ResolveAndVerify(dir.Root, requireRootOwnership: false).Error);
        File.Delete(currentLink);
        Assert.IsType<NotFoundError>(InstalledInstaller.ResolveAndVerify(dir.Root, requireRootOwnership: false).Error);

        using var emptyDir = new CliDirectory();
        Assert.IsType<NotFoundError>(InstalledInstaller.ResolveAndVerify(emptyDir.Root, requireRootOwnership: false).Error);
    }

    [Fact]
    public async Task RunUpgradeProcessAsyncExecutesSandboxBinaryAndReturnsMinusOneOnMissingExecutable()
    {
        using var dir = new CliDirectory();
        var missing = await InstalledInstaller.RunUpgradeProcessAsync(
            dir.Root, Path.Combine(dir.Root, "does-not-exist"), ["upgrade", "a.zip"], CancellationToken.None);
        Assert.Equal(-1, missing);

        var okExit = await InstalledInstaller.RunUpgradeProcessAsync(
            dir.Root, "/usr/bin/true", [], CancellationToken.None);
        Assert.Equal(0, okExit);
    }

    [Fact]
    public async Task UpgradeDownloadsVerifiesInvokesInstallerDeletesArchiveAndRespectsKeepArchive()
    {
        using var dir = new CliDirectory();
        using var fixture = SignedFixture.Create("1.0.0-alpha.10", ReleaseChannel.Alpha, "1.0.0-alpha.8", sequence: 20, "One-command upgrade");
        var outDir = Path.Combine(dir.Root, "cache");
        var expectedZipPath = Path.Combine(outDir, fixture.ZipFileName);
        var verified = new VerifiedInstaller(dir.Root + BaseSuffix + "/releases/1.0.0-alpha.9/bin/switchboard-installer",
            ReleaseVersion.Parse("1.0.0-alpha.9").Value);

        var executed = new List<(string? Sandbox, string Installer, string[] Args)>();
        var status = new StubTransport(_ => StatusJson("Alpha", "DownloadAndNotify", "1.0.0-alpha.9"));
        var downloader = new UpdateDownloader(CliDarwinNative.GetEffectiveUid, dir.Root, fixture.Rid, fixture.Ring, fixture.CreateHttp(), DownloadPrefix);
        var app = new SwitchBoardCliApp(
            status, Clock, null,
            updateDownloader: downloader,
            installerResolver: _ => verified,
            upgradeExecutor: (sandbox, installer, args, _) =>
            {
                executed.Add((sandbox, installer, args.ToArray()));
                return Task.FromResult(0);
            });

        // 1. Happy path downloads, prints banner, forwards flags, and deletes cached zip on exit 0.
        var ok = await CliResult.RunAsync(app, "--sandbox-root", dir.Root, "upgrade", "--output", outDir,
            "--trust-system-ca", "--reset-engine-binary", "--non-interactive");
        var text = ok.Success();
        Assert.Contains("Upgrading SwitchBoard 1.0.0-alpha.9 -> 1.0.0-alpha.10 (Alpha", text);
        Assert.Contains(", verified)", text);
        Assert.Contains(fixture.ZipSha, text);
        Assert.Contains("Notes: One-command upgrade", text);
        var call = Assert.Single(executed);
        Assert.Equal(dir.Root, call.Sandbox);
        Assert.Equal(verified.Path, call.Installer);
        Assert.Equal(["upgrade", expectedZipPath, "--trust-system-ca", "--reset-engine-binary", "--non-interactive"], call.Args);
        Assert.False(File.Exists(expectedZipPath));

        // 2. --keep-archive retains verified archive after exit 0; next run reuses verified cached zip without re-downloading.
        var keep = await CliResult.RunAsync(app, "update", "apply", "--output", outDir, "--keep-archive");
        Assert.Equal(0, keep.ExitCode);
        Assert.True(File.Exists(expectedZipPath));

        var cacheHttp = fixture.CreateHttp();
        var cacheDownloader = new UpdateDownloader(CliDarwinNative.GetEffectiveUid, dir.Root, fixture.Rid, fixture.Ring, cacheHttp, DownloadPrefix);
        var cacheApp = new SwitchBoardCliApp(
            status, Clock, null,
            updateDownloader: cacheDownloader,
            installerResolver: _ => verified,
            upgradeExecutor: (sandbox, _, args, _) =>
            {
                executed.Add((sandbox, verified.Path, args.ToArray()));
                return Task.FromResult(0);
            });

        var reused = await CliResult.RunAsync(cacheApp, "platform", "update", "apply", "--output", outDir, "--keep-archive");
        var reusedText = reused.Success();
        Assert.Contains("verified cached", reusedText);
        Assert.Equal(0, cacheHttp.ArchiveRequests);
        Assert.True(File.Exists(expectedZipPath));
    }

    [Fact]
    public async Task UpgradeRefusesUnsafeCachedAndOutputPathsAndProtectsPostUpgradeCleanup()
    {
        using var dir = new CliDirectory();
        using var fixture = SignedFixture.Create("1.0.0-alpha.10", ReleaseChannel.Alpha, "1.0.0-alpha.8", sequence: 20, "Notes");
        var verified = new VerifiedInstaller(dir.Root + BaseSuffix + "/releases/1.0.0-alpha.9/bin/switchboard-installer",
            ReleaseVersion.Parse("1.0.0-alpha.9").Value);
        var status = new StubTransport(_ => StatusJson("Alpha", "DownloadAndNotify", "1.0.0-alpha.9"));

        // 1. Corrupt archive is NOT reused; re-downloaded cleanly.
        var corruptDir = Path.Combine(dir.Root, "corrupt");
        Directory.CreateDirectory(corruptDir, Mode0700);
        var corruptZip = fixture.ZipBytes.ToArray();
        corruptZip[^1] ^= 0xAA;
        var corruptPath = Path.Combine(corruptDir, fixture.ZipFileName);
        File.WriteAllBytes(corruptPath, corruptZip);
        File.SetUnixFileMode(corruptPath, Mode0600);
        var http1 = fixture.CreateHttp();
        var app1 = new SwitchBoardCliApp(status, Clock, null,
            new UpdateDownloader(CliDarwinNative.GetEffectiveUid, dir.Root, fixture.Rid, fixture.Ring, http1, DownloadPrefix),
            installerResolver: _ => verified,
            upgradeExecutor: (_, _, _, _) => Task.FromResult(0));
        Assert.Contains(", verified)", (await CliResult.RunAsync(app1, "upgrade", "--output", corruptDir, "--keep-archive")).Success());
        Assert.Equal(1, http1.ArchiveRequests);

        // 2. Wrong mode (0644) and wrong size (extra byte) are NOT reused; replaced with valid 0600 download.
        File.SetUnixFileMode(corruptPath, Mode0644);
        var http2 = fixture.CreateHttp();
        var app2 = new SwitchBoardCliApp(status, Clock, null,
            new UpdateDownloader(CliDarwinNative.GetEffectiveUid, dir.Root, fixture.Rid, fixture.Ring, http2, DownloadPrefix),
            installerResolver: _ => verified,
            upgradeExecutor: (_, _, _, _) => Task.FromResult(0));
        Assert.Contains(", verified)", (await CliResult.RunAsync(app2, "upgrade", "--output", corruptDir, "--keep-archive")).Success());
        Assert.Equal(1, http2.ArchiveRequests);
        Assert.Equal(Mode0600, File.GetUnixFileMode(corruptPath));

        File.AppendAllText(corruptPath, "x");
        var http2b = fixture.CreateHttp();
        var app2b = new SwitchBoardCliApp(status, Clock, null,
            new UpdateDownloader(CliDarwinNative.GetEffectiveUid, dir.Root, fixture.Rid, fixture.Ring, http2b, DownloadPrefix),
            installerResolver: _ => verified,
            upgradeExecutor: (_, _, _, _) => Task.FromResult(0));
        Assert.Contains(", verified)", (await CliResult.RunAsync(app2b, "upgrade", "--output", corruptDir, "--keep-archive")).Success());
        Assert.Equal(1, http2b.ArchiveRequests);

        // 3. Hardlinked cached file is NOT reused; replaced atomically.
        var hardlinkPath = Path.Combine(dir.Root, "extra-link.zip");
        Assert.Equal(0, CreateHardLink(corruptPath, hardlinkPath));
        var http3 = fixture.CreateHttp();
        var app3 = new SwitchBoardCliApp(status, Clock, null,
            new UpdateDownloader(CliDarwinNative.GetEffectiveUid, dir.Root, fixture.Rid, fixture.Ring, http3, DownloadPrefix),
            installerResolver: _ => verified,
            upgradeExecutor: (_, _, _, _) => Task.FromResult(0));
        Assert.Contains(", verified)", (await CliResult.RunAsync(app3, "upgrade", "--output", corruptDir, "--keep-archive")).Success());
        Assert.Equal(1, http3.ArchiveRequests);
        File.Delete(hardlinkPath);

        // 4. Symlink at destination, group-writable ancestor on --output, and --output / are refused before download.
        var symlinkDir = Path.Combine(dir.Root, "symlink");
        Directory.CreateDirectory(symlinkDir, Mode0700);
        File.CreateSymbolicLink(Path.Combine(symlinkDir, fixture.ZipFileName), Path.Combine(dir.Root, "missing"));
        var http4 = fixture.CreateHttp();
        var app4 = new SwitchBoardCliApp(status, Clock, null,
            new UpdateDownloader(CliDarwinNative.GetEffectiveUid, dir.Root, fixture.Rid, fixture.Ring, http4, DownloadPrefix),
            installerResolver: _ => verified,
            upgradeExecutor: (_, _, _, _) => Task.FromResult(0));
        var r4 = await CliResult.RunAsync(app4, "upgrade", "--output", symlinkDir);
        Assert.Equal(1, r4.ExitCode);
        Assert.Contains("symlink", r4.Error, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(0, http4.ArchiveRequests);

        var writableParent = Path.Combine(dir.Root, "writable-parent");
        Directory.CreateDirectory(writableParent);
        File.SetUnixFileMode(writableParent, Mode0755 | UnixFileMode.GroupWrite);
        var r4b = await CliResult.RunAsync(app4, "upgrade", "--output", Path.Combine(writableParent, "child"));
        Assert.Equal(1, r4b.ExitCode);
        Assert.Contains("non-sticky", r4b.Error, StringComparison.OrdinalIgnoreCase);

        var r4c = await CliResult.RunAsync(app4, "upgrade", "--output", "/");
        Assert.Equal(1, r4c.ExitCode);
        Assert.Contains("other than /", r4c.Error, StringComparison.OrdinalIgnoreCase);

        var badHomeApp = new SwitchBoardCliApp(status, Clock, null,
            new UpdateDownloader(CliDarwinNative.GetEffectiveUid, "relative/home", fixture.Rid, fixture.Ring, fixture.CreateHttp(), DownloadPrefix),
            installerResolver: _ => verified,
            upgradeExecutor: (_, _, _, _) => Task.FromResult(0));
        var r4d = await CliResult.RunAsync(badHomeApp, "upgrade", "--download-only");
        Assert.Equal(1, r4d.ExitCode);
        Assert.Contains("Set HOME", r4d.Error, StringComparison.Ordinal);

        // 5. Post-exit-0 cleanup refuses to delete a symlink OR a replaced same-UID regular file (different inode).
        var swapDir = Path.Combine(dir.Root, "swap");
        var swapTarget = Path.Combine(dir.Root, "precious.txt");
        File.WriteAllText(swapTarget, "keep");
        var app5 = new SwitchBoardCliApp(status, Clock, null,
            new UpdateDownloader(CliDarwinNative.GetEffectiveUid, dir.Root, fixture.Rid, fixture.Ring, fixture.CreateHttp(), DownloadPrefix),
            installerResolver: _ => verified,
            upgradeExecutor: (_, _, args, _) =>
            {
                File.Delete(args[1]);
                File.CreateSymbolicLink(args[1], swapTarget);
                return Task.FromResult(0);
            });
        Assert.Equal(0, (await CliResult.RunAsync(app5, "upgrade", "--output", swapDir)).ExitCode);
        Assert.True(File.Exists(swapTarget));
        Assert.NotNull(new FileInfo(Path.Combine(swapDir, fixture.ZipFileName)).LinkTarget);

        var replaceDir = Path.Combine(dir.Root, "replaced");
        var app6 = new SwitchBoardCliApp(status, Clock, null,
            new UpdateDownloader(CliDarwinNative.GetEffectiveUid, dir.Root, fixture.Rid, fixture.Ring, fixture.CreateHttp(), DownloadPrefix),
            installerResolver: _ => verified,
            upgradeExecutor: (_, _, args, _) =>
            {
                File.Delete(args[1]);
                File.WriteAllBytes(args[1], fixture.ZipBytes);
                File.SetUnixFileMode(args[1], Mode0600);
                return Task.FromResult(0);
            });
        Assert.Equal(0, (await CliResult.RunAsync(app6, "upgrade", "--output", replaceDir)).ExitCode);
        Assert.True(File.Exists(Path.Combine(replaceDir, fixture.ZipFileName)));
    }

    [Fact]
    public async Task UpgradeEnforcesUpToDateDeferralVersionPrecedenceChannelSanitizationAndCancellation()
    {
        using var dir = new CliDirectory();
        using var fixture = SignedFixture.Create("1.0.0-alpha.10", ReleaseChannel.Alpha, "1.0.0-alpha.8", sequence: 20, "Notes");
        var defaultCacheDir = Path.Combine(dir.Root, ".cache", "switchboard", "updates");
        var outDir = Path.Combine(dir.Root, "out");
        var installerCalled = false;

        Task<int> RejectExecutor(string? _, string __, IReadOnlyList<string> ___, CancellationToken ____)
        {
            installerCalled = true;
            return Task.FromResult(99);
        }

        // 1. Already up to date (equal AND newer than channel) does NOT create default cache dir, download, or run sudo.
        var http1 = fixture.CreateHttp();
        var sameApp = new SwitchBoardCliApp(
            new StubTransport(_ => StatusJson("Alpha", "DownloadAndNotify", "1.0.0-alpha.10")),
            Clock, null,
            new UpdateDownloader(CliDarwinNative.GetEffectiveUid, dir.Root, fixture.Rid, fixture.Ring, http1, DownloadPrefix),
            installerResolver: _ => new VerifiedInstaller("/x/releases/1.0.0-alpha.10/bin/switchboard-installer", ReleaseVersion.Parse("1.0.0-alpha.10").Value),
            upgradeExecutor: RejectExecutor);
        var upToDate = await CliResult.RunAsync(sameApp, "upgrade");
        Assert.Equal("SwitchBoard 1.0.0-alpha.10 is already up to date (Alpha).\n", upToDate.Success());
        Assert.False(Directory.Exists(defaultCacheDir));
        Assert.Equal(0, http1.ArchiveRequests);
        Assert.False(installerCalled);

        // Stale daemon CurrentVersion must NOT override verified installer version (1.0.0-alpha.11 > 1.0.0-alpha.10).
        var newerApp = new SwitchBoardCliApp(
            new StubTransport(_ => StatusJson("Alpha", "DownloadAndNotify", "1.0.0-alpha.9")),
            Clock, null,
            new UpdateDownloader(CliDarwinNative.GetEffectiveUid, dir.Root, fixture.Rid, fixture.Ring, fixture.CreateHttp(), DownloadPrefix),
            installerResolver: _ => new VerifiedInstaller("/x/releases/1.0.0-alpha.11/bin/switchboard-installer", ReleaseVersion.Parse("1.0.0-alpha.11").Value),
            upgradeExecutor: RejectExecutor);
        var newerRes = await CliResult.RunAsync(newerApp, "upgrade");
        Assert.Equal("SwitchBoard 1.0.0-alpha.11 is already up to date (Alpha latest: 1.0.0-alpha.10).\n", newerRes.Success());

        // 2. Daemon unreachable falls back to installer path version and its natural Alpha channel.
        var downRan = false;
        var downApp = new SwitchBoardCliApp(
            new StubTransport(_ => null, unreachable: true),
            Clock, null,
            new UpdateDownloader(CliDarwinNative.GetEffectiveUid, dir.Root, fixture.Rid, fixture.Ring, fixture.CreateHttp(), DownloadPrefix),
            installerResolver: _ => new VerifiedInstaller("/x/releases/1.0.0-alpha.9/bin/switchboard-installer", ReleaseVersion.Parse("1.0.0-alpha.9").Value),
            upgradeExecutor: (_, _, _, _) => { downRan = true; return Task.FromResult(0); });
        Assert.Contains("1.0.0-alpha.9 -> 1.0.0-alpha.10 (Alpha", (await CliResult.RunAsync(downApp, "upgrade", "--output", outDir)).Success());
        Assert.True(downRan);

        // 3. Subscribed channel mismatch returns sanitized update-policy guidance (rejecting injected status.Mode).
        var channelApp = new SwitchBoardCliApp(
            new StubTransport(_ => StatusJson("Stable", "AutoApply; rm -rf /", "1.0.0-alpha.9")),
            Clock, null,
            new UpdateDownloader(CliDarwinNative.GetEffectiveUid, dir.Root, fixture.Rid, fixture.Ring, fixture.CreateHttp(), DownloadPrefix),
            installerResolver: _ => new VerifiedInstaller("/x/releases/1.0.0-alpha.9/bin/switchboard-installer", ReleaseVersion.Parse("1.0.0-alpha.9").Value),
            upgradeExecutor: RejectExecutor);
        var mismatch = await CliResult.RunAsync(channelApp, "upgrade", "--channel", "Alpha", "--output", outDir);
        Assert.Equal(1, mismatch.ExitCode);
        Assert.Contains("sudo switchboard-installer update-policy set --channel Alpha --mode DownloadAndNotify", mismatch.Error);
        Assert.DoesNotContain("rm -rf", mismatch.Error, StringComparison.Ordinal);

        // 4. OldestUpgradable, dev build, and uid == 0 refusals.
        var oldApp = new SwitchBoardCliApp(
            new StubTransport(_ => StatusJson("Alpha", "DownloadAndNotify", "1.0.0-alpha.7")),
            Clock, null,
            new UpdateDownloader(CliDarwinNative.GetEffectiveUid, dir.Root, fixture.Rid, fixture.Ring, fixture.CreateHttp(), DownloadPrefix),
            installerResolver: _ => new VerifiedInstaller("/x/releases/1.0.0-alpha.7/bin/switchboard-installer", ReleaseVersion.Parse("1.0.0-alpha.7").Value),
            upgradeExecutor: RejectExecutor);
        var tooOld = await CliResult.RunAsync(oldApp, "upgrade", "--output", outDir);
        Assert.Equal(1, tooOld.ExitCode);
        Assert.Contains("requires an installed release of 1.0.0-alpha.8 or later", tooOld.Error);

        var devApp = new SwitchBoardCliApp(
            new StubTransport(_ => StatusJson("Alpha", "DownloadAndNotify", "1.0.0-alpha.9-dev.20261201T000000Z")),
            Clock, null,
            new UpdateDownloader(CliDarwinNative.GetEffectiveUid, dir.Root, fixture.Rid, fixture.Ring, fixture.CreateHttp(), DownloadPrefix),
            installerResolver: _ => new VerifiedInstaller("/x/releases/1.0.0-alpha.9-dev.20261201T000000Z/bin/switchboard-installer", ReleaseVersion.Parse("1.0.0-alpha.9-dev.20261201T000000Z").Value),
            upgradeExecutor: RejectExecutor);
        Assert.Contains("development builds", (await CliResult.RunAsync(devApp, "upgrade", "--output", outDir)).Error);

        var resolverCalled = false;
        var rootHttp = fixture.CreateHttp();
        var rootApp = new SwitchBoardCliApp(
            new StubTransport(_ => StatusJson("Alpha", "DownloadAndNotify", "1.0.0-alpha.9")),
            Clock, null,
            new UpdateDownloader(() => 0, dir.Root, fixture.Rid, fixture.Ring, rootHttp, DownloadPrefix),
            installerResolver: _ => { resolverCalled = true; return new NotFoundError("nope"); },
            upgradeExecutor: RejectExecutor);
        (await CliResult.RunAsync(rootApp, "upgrade", "--output", outDir))
            .AssertFailure(1, "Run switchboard upgrade as your normal macOS user, not with sudo.");
        Assert.False(resolverCalled);
        Assert.Equal(0, rootHttp.ChannelRequests);

        // 5. Caller cancellation reports Cancelled rather than timeout.
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();
        var cancelCode = await sameApp.RunAsync(["upgrade", "--output", outDir], stdout, stderr, cts.Token);
        Assert.Equal(1, cancelCode);
        Assert.Contains("Cancelled", stderr.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("timed out", stderr.ToString(), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task UpgradePreservesArchiveOnFailureAndDownloadOnlyWorksWithoutInstalledBinary()
    {
        using var dir = new CliDirectory();
        using var fixture = SignedFixture.Create("1.0.0-alpha.10", ReleaseChannel.Alpha, "1.0.0-alpha.8", sequence: 20, "Notes");
        var outDir = Path.Combine(dir.Root, "downloads");
        var expectedPath = Path.Combine(outDir, fixture.ZipFileName);
        var verified = new VerifiedInstaller("/x/releases/1.0.0-alpha.9/bin/switchboard-installer", ReleaseVersion.Parse("1.0.0-alpha.9").Value);

        // 1. Exit code 2 preserved and retry command printed with flags.
        var failApp = new SwitchBoardCliApp(
            new StubTransport(_ => StatusJson("Alpha", "DownloadAndNotify", "1.0.0-alpha.9")),
            Clock, null,
            new UpdateDownloader(CliDarwinNative.GetEffectiveUid, dir.Root, fixture.Rid, fixture.Ring, fixture.CreateHttp(), DownloadPrefix),
            installerResolver: _ => verified,
            upgradeExecutor: (_, _, _, _) => Task.FromResult(2));
        var failed = await CliResult.RunAsync(failApp, "upgrade", "--output", outDir, "--trust-system-ca");
        Assert.Equal(2, failed.ExitCode);
        Assert.True(File.Exists(expectedPath));
        Assert.Contains("(exit code 2)", failed.Error, StringComparison.Ordinal);
        Assert.Contains($"sudo switchboard-installer upgrade '{expectedPath}' --trust-system-ca", failed.Error);

        // 2. Launch failure (-1) maps to exit code 1 and omits "(exit code -1)".
        var launchFailApp = new SwitchBoardCliApp(
            new StubTransport(_ => StatusJson("Alpha", "DownloadAndNotify", "1.0.0-alpha.9")),
            Clock, null,
            new UpdateDownloader(CliDarwinNative.GetEffectiveUid, dir.Root, fixture.Rid, fixture.Ring, fixture.CreateHttp(), DownloadPrefix),
            installerResolver: _ => verified,
            upgradeExecutor: (_, _, _, _) => Task.FromResult(-1));
        var launchFailed = await CliResult.RunAsync(launchFailApp, "upgrade", "--output", outDir);
        Assert.Equal(1, launchFailed.ExitCode);
        Assert.DoesNotContain("exit code", launchFailed.Error, StringComparison.Ordinal);

        // 3. --download-only --json works even when installer resolver returns NotFoundError.
        var dlOnlyDir = Path.Combine(dir.Root, "dl-only");
        var dlOnlyApp = new SwitchBoardCliApp(
            new StubTransport(_ => StatusJson("Alpha", "DownloadAndNotify", "1.0.0-alpha.9")),
            Clock, null,
            new UpdateDownloader(CliDarwinNative.GetEffectiveUid, dir.Root, fixture.Rid, fixture.Ring, fixture.CreateHttp(), DownloadPrefix),
            installerResolver: _ => new NotFoundError("not installed"));
        var json = (await CliResult.RunAsync(dlOnlyApp, "--json", "upgrade", "--channel", "Alpha", "--output", dlOnlyDir, "--download-only")).Json();
        Assert.Equal("1.0.0-alpha.10", json.GetProperty("version").GetString());
        Assert.Equal(fixture.ZipSha, json.GetProperty("zipSha256Hex").GetString());
        Assert.True(File.Exists(Path.Combine(dlOnlyDir, fixture.ZipFileName)));
    }

    private static (string InstallerPath, string ReleaseBinDir, string BaseDir, string CurrentLink) CreateSandboxInstallation(string root, string version)
    {
        var baseDir = root + BaseSuffix;
        var releasesDir = Path.Combine(baseDir, "releases");
        var slotDir = Path.Combine(releasesDir, version);
        var binDir = Path.Combine(slotDir, "bin");
        Directory.CreateDirectory(baseDir, Mode0755);
        Directory.CreateDirectory(releasesDir, Mode0755);
        Directory.CreateDirectory(slotDir, Mode0755);
        Directory.CreateDirectory(binDir, Mode0755);
        var installerPath = Path.Combine(binDir, "switchboard-installer");
        File.WriteAllText(installerPath, "inert installer");
        File.SetUnixFileMode(installerPath, Mode0755);
        var currentLink = Path.Combine(baseDir, "current");
        File.CreateSymbolicLink(currentLink, slotDir);
        return (installerPath, binDir, baseDir, currentLink);
    }

    private static string StatusJson(string channel, string mode, string currentVersion) =>
        HttpProjection.Json(new UpdateStatusDto(channel, mode, FeedUrl, currentVersion, null, null, false, false, null, null, null, null, null));

    private sealed class SignedFixture : IDisposable
    {
        private readonly ECDsa _key;
        public string Rid { get; }
        public ReleaseTrustRing Ring { get; }
        public string ZipFileName { get; }
        public string ZipSha { get; }
        public byte[] ZipBytes { get; }
        private readonly byte[] _channelJson;
        private readonly byte[] _channelSig;
        private readonly string _downloadUrl;

        private SignedFixture(ECDsa key, string rid, ReleaseTrustRing ring, string zipFileName, string zipSha,
            byte[] zipBytes, byte[] channelJson, byte[] channelSig, string downloadUrl)
        {
            _key = key;
            Rid = rid;
            Ring = ring;
            ZipFileName = zipFileName;
            ZipSha = zipSha;
            ZipBytes = zipBytes;
            _channelJson = channelJson;
            _channelSig = channelSig;
            _downloadUrl = downloadUrl;
        }

        public static SignedFixture Create(string version, ReleaseChannel channel, string oldest, long sequence, string notes)
        {
            var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
            var ring = PinnedReleaseTrust.CreatePinnedTrustRing("active", key.ExportSubjectPublicKeyInfoPem()).Value;
            var rid = RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? "osx-arm64" : "osx-x64";
            var pin = new string('a', 64);
            var bundleArtifact = new BundleArtifactRecord(rid, pin, pin, pin, pin, "v1.19.35", new string('f', 64), pin, 1024);
            var bundleDoc = new BundleManifestDocument(2, version, channel, oldest, Clock.GetUtcNow().AddMinutes(-5), bundleArtifact, notes, sequence);
            var bundleJson = JsonSerializer.SerializeToUtf8Bytes(bundleDoc, ReleaseJsonContext.Default.BundleManifestDocument);
            var bundleSig = ReleaseSignatureVerifier.SignManifestForTooling(bundleJson, "active", key).Value;
            using var ms = new MemoryStream();
            using (var archive = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
            {
                var prefix = $"switchboard-{version}-{rid}/";
                using (var s = archive.CreateEntry(prefix + BundleManifest.FileName).Open()) s.Write(bundleJson);
                using (var s = archive.CreateEntry(prefix + BundleManifest.SignatureFileName).Open()) s.Write(bundleSig);
            }

            var zipBytes = ms.ToArray();
            var zipSha = Convert.ToHexStringLower(SHA256.HashData(zipBytes));
            var zipName = $"switchboard-{version}-{rid}.zip";
            var downloadUrl = $"{DownloadPrefix}v{version}/{zipName}";
            var channelDoc = new ChannelManifestDocument(2, version, channel, oldest,
                Clock.GetUtcNow().AddMinutes(-5), sequence, Clock.GetUtcNow().AddHours(24),
                [new ChannelArtifactRecord(zipName, zipBytes.Length, zipSha, downloadUrl, bundleArtifact)],
                notes);
            var channelJson = JsonSerializer.SerializeToUtf8Bytes(channelDoc, ReleaseJsonContext.Default.ChannelManifestDocument);
            var channelSig = ReleaseSignatureVerifier.SignManifestForTooling(channelJson, "active", key).Value;
            return new SignedFixture(key, rid, ring, zipName, zipSha, zipBytes, channelJson, channelSig, downloadUrl);
        }

        public CountingHttpHandler CreateHttp() => new(_channelJson, _channelSig, _downloadUrl, ZipBytes);
        public void Dispose() => _key.Dispose();
    }

    private sealed class CountingHttpHandler(byte[] channelJson, byte[] channelSig, string downloadUrl, byte[] zipBytes)
        : HttpMessageHandler
    {
        public int ChannelRequests { get; private set; }
        public int ArchiveRequests { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var url = request.RequestUri!.AbsoluteUri;
            if (url.EndsWith(".json", StringComparison.Ordinal))
            {
                ChannelRequests++;
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(channelJson) });
            }

            if (url.EndsWith(".sig", StringComparison.Ordinal))
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(channelSig) });
            }

            if (url == downloadUrl)
            {
                ArchiveRequests++;
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(zipBytes) });
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        }
    }

    private sealed class StubTransport(Func<IpcRequestFrame, string?> responder, bool unreachable = false) : IIpcTransport
    {
        public List<IpcRequestFrame> Calls { get; } = [];

        public Task<Result<IpcResponseFrame>> SendAsync(IpcSocketKind socket, string socketPath,
            IpcRequestFrame request, CancellationToken ct = default)
        {
            Calls.Add(request);
            if (unreachable)
            {
                throw new IOException("daemon unreachable");
            }

            return Task.FromResult<Result<IpcResponseFrame>>(new IpcResponseFrame(
                request.ProtocolVersion, request.RequestId, true, responder(request) ?? "{}"));
        }
    }
}
