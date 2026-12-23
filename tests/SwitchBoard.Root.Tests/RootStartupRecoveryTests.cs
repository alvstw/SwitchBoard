using System.Net.Sockets;
using System.Text;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Domain.Configuration;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Internal.Configuration;
using SwitchBoard.Network.Mihomo;
using SwitchBoard.Network.Mihomo.Control;
using SwitchBoard.Root.Coordinator;
using SwitchBoard.Root.Ipc;
using SwitchBoard.Root.Layout;
using SwitchBoard.Root.MacOS.Dns;
using SwitchBoard.Root.MacOS.Ipc;
using SwitchBoard.Root.MacOS.Native;
using SwitchBoard.Root.MacOS.Network;
using SwitchBoard.Root.MacOS.Routing;
using SwitchBoard.Root.MacOS.SystemProxy;
using SwitchBoard.Root.Runtime;
using SwitchBoard.Root.Storage;
using SwitchBoard.Transport;
using static SwitchBoard.Transport.IpcCommandKind;
using static SwitchBoard.Transport.IpcSocketKind;

namespace SwitchBoard.Root.Tests;

public sealed class RootStartupRecoveryTests
{
    private const UnixFileMode PrivateFile = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private const UnixFileMode PublicFile = PrivateFile | UnixFileMode.GroupRead | UnixFileMode.OtherRead;
    private const UnixFileMode PrivateDirectory = PrivateFile | UnixFileMode.UserExecute;
    private const UnixFileMode GroupReadableDirectory = PrivateDirectory | UnixFileMode.GroupRead | UnixFileMode.GroupExecute;
    private const UnixFileMode PublicDirectory = GroupReadableDirectory | UnixFileMode.OtherRead | UnixFileMode.OtherExecute;
    private static readonly DateTimeOffset Instant = new(2026, 10, 1, 12, 0, 0, TimeSpan.Zero);
    private static readonly string EngineDigest = new('a', 64);
    private static readonly string OtherDigest = new('b', 64);

    [Fact]
    public void EnsureRuntimeDirectoriesRecreatesMissingDirectoriesRepairsDriftedModesAndNeverTouchesRunDaemon()
    {
        using var sandbox = new RootTestDirectory();
        var layout = new RootLayout(sandbox.Path);
        var files = sandbox.Files;

        // 1. Missing run/ and run/engine/ from scratch.
        Program.EnsureRuntimeDirectories(layout, files, null, null);
        Assert.Equal(PublicDirectory, File.GetUnixFileMode(layout.RunDir));
        Assert.Equal(PrivateDirectory, File.GetUnixFileMode(layout.RunEngineDir));
        Assert.Equal(PrivateDirectory, File.GetUnixFileMode(layout.RunRootDaemonDir));
        Assert.Equal(PrivateDirectory, File.GetUnixFileMode(layout.RunRootLocalDir));
        var runDaemonDir = layout.RunDir + "/daemon";
        Assert.False(Directory.Exists(runDaemonDir));

        // 2. Seed run/daemon with a sentinel file and distinct mode, delete run/engine, and drift modes.
        Directory.CreateDirectory(runDaemonDir);
        File.SetUnixFileMode(runDaemonDir, GroupReadableDirectory);
        var daemonMarker = Path.Combine(runDaemonDir, "control.marker");
        File.WriteAllText(daemonMarker, "daemon-owned");
        Directory.Delete(layout.RunEngineDir);
        File.SetUnixFileMode(layout.RunDir, PrivateDirectory);
        File.SetUnixFileMode(layout.RunRootDaemonDir, PublicDirectory);
        File.SetUnixFileMode(layout.RunRootLocalDir, PublicDirectory);

        Program.EnsureRuntimeDirectories(layout, files, null, null);

        Assert.Equal(PublicDirectory, File.GetUnixFileMode(layout.RunDir));
        Assert.Equal(PrivateDirectory, File.GetUnixFileMode(layout.RunEngineDir));
        Assert.Equal(PrivateDirectory, File.GetUnixFileMode(layout.RunRootDaemonDir));
        Assert.Equal(PrivateDirectory, File.GetUnixFileMode(layout.RunRootLocalDir));
        Assert.Equal(GroupReadableDirectory, File.GetUnixFileMode(runDaemonDir));
        Assert.Equal("daemon-owned", File.ReadAllText(daemonMarker));

        // 3. Live mode requires both service group identities and matching sandbox mode.
        Assert.Throws<ArgumentException>(() => Program.EnsureRuntimeDirectories(new RootLayout(), files, 1, 2));
        Assert.Throws<IOException>(() => Program.EnsureRuntimeDirectories(new RootLayout(), new RootFilesystem(), null, 2));
        Assert.Throws<IOException>(() => Program.EnsureRuntimeDirectories(new RootLayout(), new RootFilesystem(), 1, null));
    }

    [Fact]
    public void VerifyDirectoryChecksExistenceModeAndRefusesSymlinksAndFiles()
    {
        using var sandbox = new RootTestDirectory();
        var layout = new RootLayout(sandbox.Path);
        var files = sandbox.Files;

        Assert.False(files.VerifyDirectory(layout.BaseDir, RootFilesystem.PublicDirectoryMode, 0));

        files.EnsureDirectory(layout.BaseDir, RootFilesystem.PrivateDirectoryMode, 0);
        Assert.False(files.VerifyDirectory(layout.BaseDir, RootFilesystem.PublicDirectoryMode, 0));
        Assert.True(files.VerifyDirectory(layout.BaseDir));

        files.EnsureDirectory(layout.BaseDir, RootFilesystem.PublicDirectoryMode, 0);
        Assert.True(files.VerifyDirectory(layout.BaseDir, RootFilesystem.PublicDirectoryMode, 0));
        Assert.False(files.VerifyDirectory(layout.BaseDir, RootFilesystem.PrivateDirectoryMode, 0));

        // Symlinked directory must be refused (O_NOFOLLOW_ANY).
        var realDir = layout.BaseDir + "/real";
        files.EnsureDirectory(realDir, RootFilesystem.PublicDirectoryMode, 0);
        var linkDir = layout.BaseDir + "/link";
        files.SwapSymlinkAtomically(linkDir, realDir);
        Assert.Throws<IOException>(() => files.VerifyDirectory(linkDir, RootFilesystem.PublicDirectoryMode, 0));

        // Regular file at a directory path must be refused (ENOTDIR).
        var filePath = layout.BaseDir + "/not-a-dir";
        files.PlaceFileAtomically(filePath, "data"u8);
        Assert.Throws<IOException>(() => files.VerifyDirectory(filePath, RootFilesystem.PublicDirectoryMode, 0));
    }

    [Fact]
    public void CleanupOrphanValidationDirectoriesRemovesOnlyMatchingNonSymlinkDirectoriesAndNeverCrashes()
    {
        using var sandbox = new RootTestDirectory();
        var layout = new RootLayout(sandbox.Path);
        var files = sandbox.Files;

        // Missing engine/ is a clean no-op.
        Program.CleanupOrphanValidationDirectories(layout, files);

        files.EnsureDirectory(layout.EngineDir);
        var geovalHex = "0123456789abcdef0123456789abcdef";
        var validateHex = "fedcba9876543210fedcba9876543210";
        var symlinkHex = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        var fileHex = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

        // Matching non-empty orphan directories must be removed.
        var orphanGeoval = layout.EngineDir + "/geoval-" + geovalHex;
        var orphanValidate = layout.EngineDir + "/validate-" + validateHex;
        files.EnsureDirectory(orphanGeoval + "/nested");
        files.PlaceFileAtomically(orphanGeoval + "/nested/probe.yaml", "probe"u8);
        files.EnsureDirectory(orphanValidate);
        files.PlaceFileAtomically(orphanValidate + "/config.yaml", "config"u8);

        // Symlink with matching orphan name must be spared along with its target.
        var protectedTarget = layout.BaseDir + "/protected-target";
        files.EnsureDirectory(protectedTarget);
        files.PlaceFileAtomically(protectedTarget + "/keep.txt", "keep"u8);
        var symlinkOrphan = layout.EngineDir + "/geoval-" + symlinkHex;
        files.SwapSymlinkAtomically(symlinkOrphan, protectedTarget);

        // Regular file with matching orphan name must be spared.
        var fileOrphan = layout.EngineDir + "/validate-" + fileHex;
        files.PlaceFileAtomically(fileOrphan, "not-a-directory"u8);

        // Unrelated directories, symlinks, and near-miss names must be spared.
        var revisionsDir = layout.RevisionsDir;
        var uppercaseDir = layout.EngineDir + "/geoval-1111222233334444AAAABBBBCCCCDDDD";
        var shortDir = layout.EngineDir + "/validate-0123456789abcdef";
        var longDir = layout.EngineDir + "/geoval-" + geovalHex + "0";
        var otherPrefixDir = layout.EngineDir + "/scratch-" + geovalHex;
        files.EnsureDirectory(revisionsDir);
        files.EnsureDirectory(uppercaseDir);
        files.EnsureDirectory(shortDir);
        files.EnsureDirectory(longDir);
        files.EnsureDirectory(otherPrefixDir);
        files.SwapSymlinkAtomically(layout.ActiveConfigPath, protectedTarget + "/keep.txt");

        Program.CleanupOrphanValidationDirectories(layout, files);

        Assert.False(Directory.Exists(orphanGeoval));
        Assert.False(Directory.Exists(orphanValidate));
        Assert.Equal(protectedTarget, files.ReadLink(symlinkOrphan));
        Assert.Equal("keep"u8.ToArray(), files.ReadFileBounded(protectedTarget + "/keep.txt", 16));
        Assert.Equal("not-a-directory"u8.ToArray(), files.ReadFileBounded(fileOrphan, 32));
        Assert.True(Directory.Exists(revisionsDir));
        Assert.True(Directory.Exists(uppercaseDir));
        Assert.True(Directory.Exists(shortDir));
        Assert.True(Directory.Exists(longDir));
        Assert.True(Directory.Exists(otherPrefixDir));
        Assert.Equal(protectedTarget + "/keep.txt", files.ReadLink(layout.ActiveConfigPath));

        // Symlinked engine/ must be refused cleanly without crashing startup.
        using var linkSandbox = new RootTestDirectory();
        var linkLayout = new RootLayout(linkSandbox.Path);
        var linkFiles = linkSandbox.Files;
        var outside = linkLayout.BaseDir + "/outside";
        linkFiles.EnsureDirectory(outside);
        linkFiles.EnsureDirectory(outside + "/geoval-" + geovalHex);
        linkFiles.SwapSymlinkAtomically(linkLayout.EngineDir, outside);

        Program.CleanupOrphanValidationDirectories(linkLayout, linkFiles);
        Assert.True(Directory.Exists(outside + "/geoval-" + geovalHex));
    }

    [Fact]
    public void DiagnosticLogSanitizesSyslogMessagesAndFormatsSecretFreeStageDiagnostics()
    {
        var sanitized = RootDiagnosticLog.SanitizeForSyslog("stage 'claim-runtime' %s%n%x\r\n\t\0\x01\x7f" + new string('a', 400));
        Assert.DoesNotContain('%', sanitized);
        Assert.DoesNotContain('\r', sanitized);
        Assert.DoesNotContain('\n', sanitized);
        Assert.DoesNotContain('\t', sanitized);
        Assert.DoesNotContain('\0', sanitized);
        Assert.DoesNotContain('\x01', sanitized);
        Assert.DoesNotContain('\x7f', sanitized);
        Assert.Equal(240, sanitized.Length);
        Assert.StartsWith("stage 'claim-runtime' snx", sanitized, StringComparison.Ordinal);

        Assert.Equal("Supervisor diagnostic event.", RootDiagnosticLog.SanitizeForSyslog(null));
        Assert.Equal("Supervisor diagnostic event.", RootDiagnosticLog.SanitizeForSyslog("   "));
        Assert.Equal("Supervisor diagnostic event.", RootDiagnosticLog.SanitizeForSyslog("%%%\0\r\n\t"));

        var ioMessage = Program.FormatFailureDiagnostic("claim-runtime", new IOException("/secret/path/with-token-value"));
        Assert.Equal("Supervisor failed at stage 'claim-runtime' (IOException).", ioMessage);
        Assert.DoesNotContain("secret", ioMessage, StringComparison.OrdinalIgnoreCase);

        var socketMessage = Program.FormatFailureDiagnostic("bind-sockets", new SocketException((int)SocketError.AddressAlreadyInUse));
        Assert.Equal("Supervisor failed at stage 'bind-sockets' (SocketException, AddressAlreadyInUse).", socketMessage);
    }

    [Fact]
    public void EngineRunStateStoreRoundTripsValidStateAndFailsClosedWithoutOverwritingInvalidRecords()
    {
        using var sandbox = new RootTestDirectory();
        var layout = new RootLayout(sandbox.Path);
        var files = sandbox.Files;
        var store = new EngineRunStateStore(layout, files);

        // Missing file -> DesiredRunning = false, no corruption.
        Assert.Null(store.Read());
        Assert.False(store.TryReadDesiredRunning(out var corrupted));
        Assert.False(corrupted);

        // Valid round-trip keeps 0600 file under 0750 state/.
        store.Save(true, Instant);
        Assert.Equal(new EngineRunStateRecord(1, true, Instant), store.Read());
        Assert.True(store.TryReadDesiredRunning(out corrupted));
        Assert.False(corrupted);
        Assert.Equal(PrivateFile, File.GetUnixFileMode(layout.EngineRunStatePath));
        Assert.Equal(GroupReadableDirectory, File.GetUnixFileMode(layout.StateDir));

        store.Save(false, Instant.AddMinutes(1));
        Assert.Equal(new EngineRunStateRecord(1, false, Instant.AddMinutes(1)), store.Read());
        Assert.False(store.TryReadDesiredRunning(out corrupted));
        Assert.False(corrupted);

        // Save rejects non-UTC offset.
        Assert.Throws<ArgumentException>(() => store.Save(true, new DateTimeOffset(2026, 10, 1, 20, 0, 0, TimeSpan.FromHours(8))));

        // Corrupt JSON, missing required fields, duplicate keys, wrong schema, non-UTC offset, unknown field -> fail closed without overwriting.
        var badPayloads = new[]
        {
            "{not-json",
            "{}",
            """{"schemaVersion":1,"desiredRunning":true}""",
            """{"schemaVersion":1,"updatedAtUtc":"2026-10-01T12:00:00Z"}""",
            """{"schemaVersion":1,"schemaVersion":1,"desiredRunning":true,"updatedAtUtc":"2026-10-01T12:00:00Z"}""",
            """{"schemaVersion":2,"desiredRunning":true,"updatedAtUtc":"2026-10-01T12:00:00Z"}""",
            """{"schemaVersion":0,"desiredRunning":true,"updatedAtUtc":"2026-10-01T12:00:00Z"}""",
            """{"schemaVersion":1,"desiredRunning":true,"updatedAtUtc":"2026-10-01T20:00:00+08:00"}""",
            """{"schemaVersion":1,"desiredRunning":true,"updatedAtUtc":"2026-10-01T12:00:00Z","extra":1}""",
        };
        foreach (var payload in badPayloads)
        {
            files.PlaceFileAtomically(layout.EngineRunStatePath, Encoding.UTF8.GetBytes(payload));
            Assert.False(store.TryReadDesiredRunning(out corrupted));
            Assert.True(corrupted);
            Assert.Equal(payload, File.ReadAllText(layout.EngineRunStatePath));
        }

        // Invalid mode (0644) fails closed without overwriting or chmodding on read.
        store.Save(true, Instant);
        var originalBytes = File.ReadAllBytes(layout.EngineRunStatePath);
        File.SetUnixFileMode(layout.EngineRunStatePath, PublicFile);
        Assert.False(store.TryReadDesiredRunning(out corrupted));
        Assert.True(corrupted);
        Assert.Equal(PublicFile, File.GetUnixFileMode(layout.EngineRunStatePath));
        Assert.Equal(originalBytes, File.ReadAllBytes(layout.EngineRunStatePath));

        // Symlink fails closed without touching target.
        var target = layout.BaseDir + "/symlink-target.json";
        files.PlaceFileAtomically(target, """{"schemaVersion":1,"desiredRunning":true,"updatedAtUtc":"2026-10-01T12:00:00Z"}"""u8);
        files.SwapSymlinkAtomically(layout.EngineRunStatePath, target);
        Assert.False(store.TryReadDesiredRunning(out corrupted));
        Assert.True(corrupted);
        Assert.Equal(target, files.ReadLink(layout.EngineRunStatePath));
    }

    [Theory]
    [InlineData("Committed")]
    [InlineData("RolledBack")]
    [InlineData("Rejected")]
    public async Task StartRecoveredEngineIfDesiredAutoStartsEligibleRevisionAndPreservesStateAcrossDispose(string outcome)
    {
        using var sandbox = new RootTestDirectory();
        var layout = new RootLayout(sandbox.Path);
        var files = sandbox.Files;
        var clock = new FixedClock();

        // Seed committed/rolled-back revision 1 and desiredRunning=true.
        SeedRevision(layout, files, 1, outcome, clock);
        new EngineRunStateStore(layout, files).Save(true, Instant);

        var runtime = new StubRuntime();
        await using (var coordinator = new RootSupervisorCoordinator(layout, files, runtime, clock, TimeSpan.Zero))
        {
            Assert.Equal(EnginePhase.Stopped, coordinator.EngineState.Phase);
            await coordinator.StartRecoveredEngineIfDesiredAsync(CancellationToken.None);
            Assert.Equal(EnginePhase.Running, coordinator.EngineState.Phase);
            Assert.Equal(GuardPhase.GuardTunnelActive, coordinator.GuardState.Phase);
            Assert.Equal(1, coordinator.RevisionState.ActiveRevision);
        }

        // DisposeAsync must NEVER clear engine-run-state.json.
        var persisted = new EngineRunStateStore(layout, files).Read();
        Assert.NotNull(persisted);
        Assert.True(persisted.DesiredRunning);

        // Next supervisor instance auto-starts again cleanly.
        var secondRuntime = new StubRuntime();
        await using var restarted = new RootSupervisorCoordinator(layout, files, secondRuntime, clock, TimeSpan.Zero);
        await restarted.StartRecoveredEngineIfDesiredAsync(CancellationToken.None);
        Assert.Equal(EnginePhase.Running, restarted.EngineState.Phase);
    }

    [Theory]
    [InlineData("Committed", false, true)]
    [InlineData("RollbackFailed", true, true)]
    [InlineData("Interrupted", true, true)]
    [InlineData("Committed", true, false)]
    public async Task StartRecoveredEngineIfDesiredSkipsWhenNotDesiredNoActiveRevisionOrUnsafePhase(
        string outcome,
        bool desiredRunning,
        bool hasActiveRevision)
    {
        using var sandbox = new RootTestDirectory();
        var layout = new RootLayout(sandbox.Path);
        var files = sandbox.Files;
        var clock = new FixedClock();

        if (hasActiveRevision)
        {
            SeedRevision(layout, files, 1, outcome, clock);
        }

        if (desiredRunning)
        {
            new EngineRunStateStore(layout, files).Save(true, Instant);
        }
        else
        {
            new EngineRunStateStore(layout, files).Save(false, Instant);
        }

        var runtime = new StubRuntime();
        await using var coordinator = new RootSupervisorCoordinator(layout, files, runtime, clock, TimeSpan.Zero);
        await coordinator.StartRecoveredEngineIfDesiredAsync(CancellationToken.None);

        Assert.Equal(EnginePhase.Stopped, coordinator.EngineState.Phase);
        Assert.DoesNotContain("start", runtime.Calls);
    }

    [Fact]
    public async Task StartRecoveredEngineIfDesiredSkipsAfterExplicitStopOrUnsealAndNeverCrashesOnStartFailureOrCorruptState()
    {
        // 1. Explicit EngineStop before recovery skips auto-start and writes false.
        using (var sandbox = new RootTestDirectory())
        {
            var layout = new RootLayout(sandbox.Path);
            var files = sandbox.Files;
            var clock = new FixedClock();
            SeedRevision(layout, files, 1, "Committed", clock);
            new EngineRunStateStore(layout, files).Save(true, Instant);

            var runtime = new StubRuntime();
            await using var coordinator = new RootSupervisorCoordinator(layout, files, runtime, clock, TimeSpan.Zero);
            var stopped = await coordinator.HandleRequestAsync(LocalRequest(EngineStop));
            Assert.True(stopped.Ok);
            Assert.False(new EngineRunStateStore(layout, files).Read()!.DesiredRunning);

            await coordinator.StartRecoveredEngineIfDesiredAsync(CancellationToken.None);
            Assert.Equal(EnginePhase.Stopped, coordinator.EngineState.Phase);
            Assert.DoesNotContain("start", runtime.Calls);
        }

        // 2. Explicit GuardUnseal before recovery skips auto-start and writes false.
        using (var sandbox = new RootTestDirectory())
        {
            var layout = new RootLayout(sandbox.Path);
            var files = sandbox.Files;
            var clock = new FixedClock();
            SeedRevision(layout, files, 1, "Committed", clock);
            new EngineRunStateStore(layout, files).Save(true, Instant);

            var runtime = new StubRuntime();
            await using var coordinator = new RootSupervisorCoordinator(layout, files, runtime, clock, TimeSpan.Zero);
            var unsealed = await coordinator.HandleRequestAsync(LocalRequest(GuardUnseal));
            Assert.True(unsealed.Ok);
            Assert.False(new EngineRunStateStore(layout, files).Read()!.DesiredRunning);

            await coordinator.StartRecoveredEngineIfDesiredAsync(CancellationToken.None);
            Assert.Equal(EnginePhase.Stopped, coordinator.EngineState.Phase);
            Assert.DoesNotContain("start", runtime.Calls);
        }

        // 3. Start failure (binary integrity fault) does not throw or crash coordinator.
        using (var sandbox = new RootTestDirectory())
        {
            var layout = new RootLayout(sandbox.Path);
            var files = sandbox.Files;
            var clock = new FixedClock();
            SeedRevision(layout, files, 1, "Committed", clock);
            new EngineRunStateStore(layout, files).Save(true, Instant);

            var runtime = new StubRuntime { ObservedDigest = OtherDigest };
            await using var coordinator = new RootSupervisorCoordinator(layout, files, runtime, clock, TimeSpan.Zero);
            await coordinator.StartRecoveredEngineIfDesiredAsync(CancellationToken.None);

            Assert.Equal(EnginePhase.Faulted, coordinator.EngineState.Phase);
            Assert.Equal(EngineFaultKind.BinaryIntegrityFault, coordinator.EngineState.FaultKind);
            Assert.True((await coordinator.HandleRequestAsync(LocalRequest(RootGetStatus))).Ok);
            Assert.True(new EngineRunStateStore(layout, files).Read()!.DesiredRunning);
        }

        // 4. Corrupt engine-run-state.json fails closed without crashing or overwriting until explicit transition.
        using (var sandbox = new RootTestDirectory())
        {
            var layout = new RootLayout(sandbox.Path);
            var files = sandbox.Files;
            var clock = new FixedClock();
            SeedRevision(layout, files, 1, "Committed", clock);
            const string corruptJson = "{corrupt-desired-state";
            files.PlaceFileAtomically(layout.EngineRunStatePath, Encoding.UTF8.GetBytes(corruptJson));

            var runtime = new StubRuntime();
            await using var coordinator = new RootSupervisorCoordinator(layout, files, runtime, clock, TimeSpan.Zero);
            await coordinator.StartRecoveredEngineIfDesiredAsync(CancellationToken.None);

            Assert.Equal(EnginePhase.Stopped, coordinator.EngineState.Phase);
            Assert.DoesNotContain("start", runtime.Calls);
            Assert.Equal(corruptJson, File.ReadAllText(layout.EngineRunStatePath));

            // Explicit EngineStart writes a valid 0600 record replacing the corrupt file.
            var started = await coordinator.HandleRequestAsync(DaemonRequest(EngineStart));
            Assert.True(started.Ok);
            Assert.Equal(EnginePhase.Running, coordinator.EngineState.Phase);
            Assert.True(new EngineRunStateStore(layout, files).Read()!.DesiredRunning);
            Assert.Equal(PrivateFile, File.GetUnixFileMode(layout.EngineRunStatePath));
        }

        // 5. Already-cancelled token exits cleanly without starting the engine.
        using (var sandbox = new RootTestDirectory())
        {
            var layout = new RootLayout(sandbox.Path);
            var files = sandbox.Files;
            var clock = new FixedClock();
            SeedRevision(layout, files, 1, "Committed", clock);
            new EngineRunStateStore(layout, files).Save(true, Instant);

            var runtime = new StubRuntime();
            await using var coordinator = new RootSupervisorCoordinator(layout, files, runtime, clock, TimeSpan.Zero);
            using var cancelled = new CancellationTokenSource();
            cancelled.Cancel();
            await coordinator.StartRecoveredEngineIfDesiredAsync(cancelled.Token);

            Assert.Equal(EnginePhase.Stopped, coordinator.EngineState.Phase);
            Assert.DoesNotContain("start", runtime.Calls);
        }

        // 6. Break-glass GuardUnseal succeeds even when persisting engine-run-state.json fails on disk.
        using (var sandbox = new RootTestDirectory())
        {
            var layout = new RootLayout(sandbox.Path);
            var files = sandbox.Files;
            var clock = new FixedClock();
            SeedRevision(layout, files, 1, "Committed", clock);
            files.EnsureStateDirectory(layout.StateDir);
            files.EnsureDirectory(layout.EngineRunStatePath + "/blocking-subdir");

            var runtime = new StubRuntime();
            await using var coordinator = new RootSupervisorCoordinator(layout, files, runtime, clock, TimeSpan.Zero);
            var unsealed = await coordinator.HandleRequestAsync(LocalRequest(GuardUnseal));
            Assert.True(unsealed.Ok);
            Assert.Equal(GuardPhase.Open, coordinator.GuardState.Phase);
        }
    }

    [Fact]
    public async Task GuardUnsealPreemptsStartupRecoveryFencesInFlightStartsAndAllowsFollowUpEngineStart()
    {
        var deadline = TimeSpan.FromSeconds(5);

        // Part 1: GuardUnseal during StartRecoveredEngineIfDesiredAsync fences startup epoch 0
        // and a follow-up EngineStart after GuardUnseal succeeds and persists DesiredRunning = true.
        using (var sandbox = new RootTestDirectory())
        {
            var layout = new RootLayout(sandbox.Path);
            var files = sandbox.Files;
            var clock = new FixedClock();
            SeedRevision(layout, files, 1, "Committed", clock);
            var store = new EngineRunStateStore(layout, files);
            store.Save(true, Instant);

            var startEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var releaseStart = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var runtime = new StubRuntime
            {
                OnStartEngineAsync = async ct =>
                {
                    startEntered.TrySetResult();
                    await releaseStart.Task.WaitAsync(ct);
                },
            };

            await using var coordinator = new RootSupervisorCoordinator(layout, files, runtime, clock, TimeSpan.Zero);
            var recovery = coordinator.StartRecoveredEngineIfDesiredAsync(CancellationToken.None);
            await startEntered.Task.WaitAsync(deadline);

            var unseal = await coordinator.HandleRequestAsync(LocalRequest(GuardUnseal));
            Assert.True(unseal.Ok);
            Assert.False(store.Read()!.DesiredRunning);

            releaseStart.TrySetResult();
            await recovery.WaitAsync(deadline);
            Assert.Equal(EnginePhase.Stopped, coordinator.EngineState.Phase);
            Assert.Equal(GuardPhase.Open, coordinator.GuardState.Phase);
            Assert.False(store.Read()!.DesiredRunning);

            // Follow-up EngineStart after GuardUnseal completes succeeds cleanly and persists true.
            runtime.OnStartEngineAsync = null;
            var started = await coordinator.HandleRequestAsync(DaemonRequest(EngineStart));
            Assert.True(started.Ok);
            Assert.Equal(EnginePhase.Running, coordinator.EngineState.Phase);
            Assert.True(store.Read()!.DesiredRunning);
        }

        // Part 2: EngineStart queued during GuardUnseal teardown (between first and second epoch increment)
        // is fenced by the second increment before GuardTeardownCompleted and cannot overwrite DesiredRunning = false.
        using (var sandbox = new RootTestDirectory())
        {
            var layout = new RootLayout(sandbox.Path);
            var files = sandbox.Files;
            var clock = new FixedClock();
            SeedRevision(layout, files, 1, "Committed", clock);
            var store = new EngineRunStateStore(layout, files);
            store.Save(true, Instant);

            var validateEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var releaseValidate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var unsealEnteredTeardown = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            using var releaseUnsealTeardown = new ManualResetEventSlim(false);
            var runtime = new StubRuntime
            {
                OnValidateConfigAsync = async ct =>
                {
                    validateEntered.TrySetResult();
                    await releaseValidate.Task.WaitAsync(ct);
                },
            };

            await using var coordinator = new RootSupervisorCoordinator(layout, files, runtime, clock, TimeSpan.Zero);
            // Hold _operations with an in-flight revision submission.
            var submitTask = coordinator.HandleRequestAsync(DaemonSubmitRequest(2, expectedActiveRevision: 1, clock));
            try
            {
                await validateEntered.Task.WaitAsync(deadline);

                runtime.OnRestoreSystemProxy = () =>
                {
                    unsealEnteredTeardown.TrySetResult();
                    releaseUnsealTeardown.Wait(deadline);
                };
                var unsealTask = Task.Run(() => coordinator.HandleRequestAsync(LocalRequest(GuardUnseal)));
                await unsealEnteredTeardown.Task.WaitAsync(deadline);

                // Queue EngineStart while Unseal is mid-teardown (after first _unsealEpoch increment, before second).
                var racingStart = coordinator.HandleRequestAsync(DaemonRequest(EngineStart));

                // Allow GuardUnseal to persist false, apply the second _unsealEpoch increment, and finish teardown.
                runtime.OnRestoreSystemProxy = null;
                releaseUnsealTeardown.Set();
                var unsealResp = await unsealTask.WaitAsync(deadline);
                Assert.True(unsealResp.Ok);
                Assert.False(store.Read()!.DesiredRunning);

                // Release the held operation; the queued racing EngineStart must be fenced with Conflict.
                releaseValidate.TrySetResult();
                Assert.False((await submitTask.WaitAsync(deadline)).Ok);
                var racingResp = await racingStart.WaitAsync(deadline);
                Assert.False(racingResp.Ok);
                Assert.Equal(ErrorCode.Conflict, racingResp.Error?.Code);
                Assert.Equal(EnginePhase.Stopped, coordinator.EngineState.Phase);
                Assert.False(store.Read()!.DesiredRunning);

                // A fresh EngineStart after GuardUnseal completed succeeds cleanly.
                var followUp = await coordinator.HandleRequestAsync(DaemonRequest(EngineStart));
                Assert.True(followUp.Ok);
                Assert.Equal(EnginePhase.Running, coordinator.EngineState.Phase);
                Assert.True(store.Read()!.DesiredRunning);
            }
            finally
            {
                runtime.OnRestoreSystemProxy = null;
                releaseUnsealTeardown.Set();
                releaseValidate.TrySetResult();
            }
        }
    }

    [Fact]
    public async Task EngineStopPersistsDesiredFalseEvenWhenConcurrentWithGuardFaultTimeoutElapsed()
    {
        using var sandbox = new RootTestDirectory();
        var layout = new RootLayout(sandbox.Path);
        var files = sandbox.Files;
        var clock = new ControlledClock();
        SeedRevision(layout, files, 1, "Committed", clock, GuardFaultPolicy.ReleaseAfterTimeout, faultTimeoutSeconds: 5);
        var store = new EngineRunStateStore(layout, files);

        var runtime = new StubRuntime();
        await using var coordinator = new RootSupervisorCoordinator(layout, files, runtime, clock, TimeSpan.Zero);

        Assert.True((await coordinator.HandleRequestAsync(DaemonRequest(EngineStart))).Ok);
        Assert.True(store.Read()!.DesiredRunning);
        Assert.Equal(GuardPhase.GuardTunnelActive, coordinator.GuardState.Phase);

        // Trigger a binary integrity fault on restart so Guard enters HoldingOnFault with a 5s fault timer
        // while DesiredRunning remains true.
        runtime.ObservedDigest = OtherDigest;
        var failedRestart = await coordinator.HandleRequestAsync(DaemonRequest(EngineRestart));
        Assert.False(failedRestart.Ok);
        Assert.Equal(GuardPhase.HoldingOnFault, coordinator.GuardState.Phase);
        Assert.True(store.Read()!.DesiredRunning);

        // Fire GuardFaultTimeoutElapsed (incrementing _unsealEpoch) right during EngineStop's proxy restore.
        var firedFaultTimeout = false;
        runtime.OnRestoreSystemProxy = () =>
        {
            if (firedFaultTimeout)
            {
                return;
            }

            firedFaultTimeout = true;
            clock.Advance(TimeSpan.FromSeconds(5));
        };

        var stopped = await coordinator.HandleRequestAsync(DaemonRequest(EngineStop));
        Assert.True(stopped.Ok);
        Assert.True(firedFaultTimeout);
        Assert.Equal(GuardPhase.FaultedOpen, coordinator.GuardState.Phase);
        Assert.Equal(EnginePhase.Stopped, coordinator.EngineState.Phase);
        Assert.False(store.Read()!.DesiredRunning);
    }

    [Fact]
    public async Task DesiredRunStateDiskFailuresCompensateStartFailStopAndNeverBreakCommittedSubmitOrRollback()
    {
        // 1. EngineStart disk persistence failure stops the engine and returns Unavailable.
        using (var sandbox = new RootTestDirectory())
        {
            var layout = new RootLayout(sandbox.Path);
            var files = sandbox.Files;
            var clock = new FixedClock();
            SeedRevision(layout, files, 1, "Committed", clock);
            files.EnsureStateDirectory(layout.StateDir);
            files.EnsureDirectory(layout.EngineRunStatePath + "/blocker");

            var runtime = new StubRuntime();
            await using var coordinator = new RootSupervisorCoordinator(layout, files, runtime, clock, TimeSpan.Zero);
            var start = await coordinator.HandleRequestAsync(DaemonRequest(EngineStart));
            Assert.False(start.Ok);
            Assert.Equal(ErrorCode.Unavailable, start.Error?.Code);
            Assert.Equal(EnginePhase.Stopped, coordinator.EngineState.Phase);
            Assert.Null(runtime.Pid);
        }

        // 2. EngineStop disk persistence failure returns Unavailable while clearing in-memory _desiredRunning.
        using (var sandbox = new RootTestDirectory())
        {
            var layout = new RootLayout(sandbox.Path);
            var files = sandbox.Files;
            var clock = new FixedClock();
            SeedRevision(layout, files, 1, "Committed", clock);

            var runtime = new StubRuntime();
            await using var coordinator = new RootSupervisorCoordinator(layout, files, runtime, clock, TimeSpan.Zero);
            Assert.True((await coordinator.HandleRequestAsync(DaemonRequest(EngineStart))).Ok);
            Assert.Equal(EnginePhase.Running, coordinator.EngineState.Phase);

            files.DeleteFileNoFollow(layout.EngineRunStatePath);
            files.EnsureDirectory(layout.EngineRunStatePath + "/blocker");

            var stop = await coordinator.HandleRequestAsync(DaemonRequest(EngineStop));
            Assert.False(stop.Ok);
            Assert.Equal(ErrorCode.Unavailable, stop.Error?.Code);
            Assert.Equal(EnginePhase.Stopped, coordinator.EngineState.Phase);

            // In-memory _desiredRunning must already be false so recovery cannot restart the engine.
            runtime.Calls.Clear();
            await coordinator.StartRecoveredEngineIfDesiredAsync(CancellationToken.None);
            Assert.Equal(EnginePhase.Stopped, coordinator.EngineState.Phase);
            Assert.DoesNotContain("start", runtime.Calls);
        }

        // 3. ConfigSubmitRevision and ConfigRollback succeed even when engine-run-state.json cannot be persisted,
        //    and SubmitAsync still prunes revisions beyond PruneKeepCount.
        using (var sandbox = new RootTestDirectory())
        {
            var layout = new RootLayout(sandbox.Path);
            var files = sandbox.Files;
            var clock = new FixedClock();
            for (var rev = 1; rev <= ConfigRevisionFsm.PruneKeepCount; rev++)
            {
                SeedRevision(layout, files, rev, "Committed", clock, previousGood: rev - 1);
            }

            files.EnsureStateDirectory(layout.StateDir);
            files.EnsureDirectory(layout.EngineRunStatePath + "/blocker");

            var runtime = new StubRuntime();
            await using var coordinator = new RootSupervisorCoordinator(layout, files, runtime, clock, TimeSpan.Zero);

            var submit = await coordinator.HandleRequestAsync(
                DaemonSubmitRequest(ConfigRevisionFsm.PruneKeepCount + 1, expectedActiveRevision: ConfigRevisionFsm.PruneKeepCount, clock));
            Assert.True(submit.Ok);
            Assert.Equal(ConfigRevisionPhase.Committed, coordinator.RevisionState.Phase);
            Assert.Equal(ConfigRevisionFsm.PruneKeepCount + 1, coordinator.RevisionState.ActiveRevision);
            Assert.False(Directory.Exists(layout.RevisionDir(1)));

            var rollback = await coordinator.HandleRequestAsync(new UdsRequestContext(
                RootLocal,
                new PeerIdentity(501, 123),
                new IpcRequestFrame(1, ConfigRollback, "rb", $$"""{"targetRevision":{{ConfigRevisionFsm.PruneKeepCount}}}""")));
            Assert.True(rollback.Ok);
            Assert.Equal(ConfigRevisionPhase.RolledBack, coordinator.RevisionState.Phase);
            Assert.Equal(ConfigRevisionFsm.PruneKeepCount, coordinator.RevisionState.ActiveRevision);
            Assert.Equal(EnginePhase.Running, coordinator.EngineState.Phase);
        }
    }

    [Fact]
    public async Task StartRecoveredEngineIfDesiredYieldsAndCancelsCleanlyDuringStartEngineProcessAsync()
    {
        var deadline = TimeSpan.FromSeconds(5);
        using var sandbox = new RootTestDirectory();
        var layout = new RootLayout(sandbox.Path);
        var files = sandbox.Files;
        var clock = new FixedClock();
        SeedRevision(layout, files, 1, "Committed", clock);
        new EngineRunStateStore(layout, files).Save(true, Instant);

        var startEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var neverRelease = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var runtime = new StubRuntime
        {
            OnStartEngineAsync = async ct =>
            {
                startEntered.TrySetResult();
                await neverRelease.Task.WaitAsync(ct);
            },
        };

        await using var coordinator = new RootSupervisorCoordinator(layout, files, runtime, clock, TimeSpan.Zero);
        using var cts = new CancellationTokenSource();
        var recoveryTask = coordinator.StartRecoveredEngineIfDesiredAsync(cts.Token);

        // Task.Yield() guarantees the caller receives control back before recovery blocks.
        Assert.False(recoveryTask.IsCompleted);

        await startEntered.Task.WaitAsync(deadline);
        cts.Cancel();

        await recoveryTask.WaitAsync(deadline);
        Assert.Equal(EnginePhase.Stopped, coordinator.EngineState.Phase);
        Assert.Null(runtime.Pid);
    }

    private static UdsRequestContext LocalRequest(IpcCommandKind command) =>
        new(RootLocal, new PeerIdentity(501, 123), new IpcRequestFrame(1, command, "req", "{}"));

    private static UdsRequestContext DaemonRequest(IpcCommandKind command) =>
        new(RootDaemon, new PeerIdentity(502, 456), new IpcRequestFrame(1, command, "req", "{}"));

    private static UdsRequestContext DaemonSubmitRequest(long revision, long expectedActiveRevision, TimeProvider clock)
    {
        var basic = BasicEngineSettings.Create(
            ProxyPort.Create(7890).Value,
            httpPort: null,
            socksPort: null,
            allowLan: false,
            BindHost.Loopback,
            interfaceName: null,
            RoutingMode.Rule,
            ipv6: false,
            EngineLogLevel.Info,
            unifiedDelay: true,
            tcpConcurrent: true,
            keepAliveIntervalSeconds: 30 + (int)(revision % 500),
            geodataMode: false).Value;
        var config = NetworkConfiguration.Create(
            TrafficSettings.CreateDefault(),
            basic,
            EngineProfileSettings.CreateDefault(),
            TunnelSettings.CreateDefault(),
            DnsSettings.CreateDefault(),
            SnifferSettings.CreateDefault(),
            exits: [],
            proxyProviders: [],
            ruleProviders: [],
            proxyGroups: [],
            rules: [],
            clock).Value;
        var snapshot = CanonicalConfigJsonCodec.Serialize(config);
        var compiled = new MihomoConfigCompiler().Compile(config, new Dictionary<SecretReference, string>()).Value;
        var body = new ConfigSubmitRevisionRequest(revision, expectedActiveRevision, compiled.PayloadSha256Hex, snapshot);
        var payload = System.Text.Json.JsonSerializer.Serialize(body, RootJsonContext.Default.ConfigSubmitRevisionRequest);
        return new(RootDaemon, new PeerIdentity(502, 456), new IpcRequestFrame(1, ConfigSubmitRevision, "sub", payload));
    }

    private static void SeedRevision(
        RootLayout layout,
        RootFilesystem files,
        long revision,
        string outcome,
        TimeProvider clock,
        GuardFaultPolicy faultPolicy = GuardFaultPolicy.HoldUntilUnseal,
        int faultTimeoutSeconds = 0,
        long previousGood = 0)
    {
        var store = new RevisionStore(layout, files);
        var traffic = faultPolicy == GuardFaultPolicy.HoldUntilUnseal
            ? TrafficSettings.CreateDefault()
            : TrafficSettings.Create(
                TrafficMode.Tun,
                GuardMode.GuardTunnel,
                faultPolicy,
                TimeSpan.FromSeconds(faultTimeoutSeconds),
                blockIpv6WhenEngineIpv6Disabled: true).Value;
        var config = NetworkConfiguration.Create(
            traffic,
            BasicEngineSettings.CreateDefault(),
            EngineProfileSettings.CreateDefault(),
            TunnelSettings.CreateDefault(),
            DnsSettings.CreateDefault(),
            SnifferSettings.CreateDefault(),
            exits: [],
            proxyProviders: [],
            ruleProviders: [],
            proxyGroups: [],
            rules: [],
            clock).Value;
        var snapshot = CanonicalConfigJsonCodec.Serialize(config);
        var compiled = new MihomoConfigCompiler().Compile(config, new Dictionary<SecretReference, string>()).Value;
        var candidate = store.CompileCandidate(snapshot, null, compiled.PayloadSha256Hex, null).Value;
        Assert.True(store.WriteStaged(revision, candidate).IsSuccess);
        store.SwapActive(revision);
        store.SwapLkg(revision);
        store.SaveOutcome(new RevisionOutcomeRecord(revision, previousGood, Math.Max(1, revision), outcome, Instant));
    }

    private sealed class FixedClock : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => Instant;
    }

    private sealed class ControlledClock : TimeProvider
    {
        private readonly Lock _gate = new();
        private readonly List<OneShot> _timers = [];
        private long _ticks;

        public override DateTimeOffset GetUtcNow() => Instant;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => Interlocked.Read(ref _ticks);

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            var timer = new OneShot(this, callback, state);
            timer.Change(dueTime, period);
            return timer;
        }

        public void Advance(TimeSpan elapsed)
        {
            OneShot[] due;
            lock (_gate)
            {
                var now = Interlocked.Add(ref _ticks, elapsed.Ticks);
                due = _timers.Where(timer => timer.Due <= now).ToArray();
                _timers.RemoveAll(timer => timer.Due <= now);
            }

            foreach (var timer in due)
            {
                timer.Fire();
            }
        }

        private sealed class OneShot(ControlledClock owner, TimerCallback callback, object? state) : ITimer
        {
            public long Due { get; private set; }

            public bool Change(TimeSpan dueTime, TimeSpan period)
            {
                lock (owner._gate)
                {
                    owner._timers.Remove(this);
                    if (dueTime != Timeout.InfiniteTimeSpan)
                    {
                        Due = owner.GetTimestamp() + dueTime.Ticks;
                        owner._timers.Add(this);
                    }
                }

                return true;
            }

            public void Fire() => callback(state);

            public void Dispose()
            {
                lock (owner._gate)
                {
                    owner._timers.Remove(this);
                }
            }

            public ValueTask DisposeAsync()
            {
                Dispose();
                return ValueTask.CompletedTask;
            }
        }
    }

    private sealed class StubRuntime : IRootRuntimeServices, IRootEngineController
    {
        private long _generation;
        public event Action<long, int>? EngineProcessExited;
        public IRootEngineController Controller => this;
        public List<string> Calls { get; } = [];
        public string ObservedDigest { get; set; } = EngineDigest;
        public int? Pid { get; private set; }
        public Func<CancellationToken, Task>? OnStartEngineAsync { get; set; }
        public Func<CancellationToken, Task>? OnValidateConfigAsync { get; set; }
        public Action? OnRestoreSystemProxy { get; set; }

        public Result<IGuardTunnelHandle> OpenGuardTunnel(bool blockIpv6, IReadOnlyList<RoutePrefix> guardRoutes, Action<long> onDropped)
        {
            Calls.Add("tunnel");
            return Result.Success<IGuardTunnelHandle>(new StubTunnel());
        }

        public UnitResult VerifyEngineTunnelInterface(string engineInterfaceName, string guardInterfaceName, string expectedIpv4Address) =>
            UnitResult.Success();

        public UnitResult VerifyEngineProxyListeners(int enginePid, int? httpPort, int? socksPort) => UnitResult.Success();

        public Result<PrimaryGateways> ReadPrimaryGateways(string? guardInterfaceName, string? engineInterfaceName) =>
            new PrimaryGateways(new PrimaryGateway("192.0.2.1", 4, "en0"), null);

        public Result<ISessionDnsHandle> OpenSessionDns(string dnsTargetIpv4) =>
            Result.Success<ISessionDnsHandle>(new StubDns());

        public UnitResult ApplySystemProxy(int? httpPort, int? socksPort, IReadOnlyList<string> bypassHosts, long generation) =>
            UnitResult.Success();

        public Result<SystemProxyRestoreReport> RestoreSystemProxy()
        {
            OnRestoreSystemProxy?.Invoke();
            return new SystemProxyRestoreReport(0, [], []);
        }

        public Result<EngineExecutable> ResolveEngineExecutable() => new EngineExecutable("/synthetic/engine", EngineDigest);
        public Result<string> VerifyEngineBinary(EngineExecutable engine) => ObservedDigest;

        public ValueTask<UnitResult> VerifyActiveConfigAssetsAsync(long? expectedRevision = null, bool allowPendingTransition = false,
            CancellationToken ct = default)
        {
            ct.ThrowIfCancellationRequested();
            return ValueTask.FromResult(UnitResult.Success());
        }

        public Result<string?> ResolveVerifiedEngineDigestForGeodata() => Result.Success<string?>(null);
        public ValueTask<Result<string?>> ValidateStagedGeodataOfflineAsync(GeodataKind kind, ReadOnlyMemory<byte> verifiedBytes, CancellationToken ct) =>
            ValueTask.FromResult(Result.Success<string?>(null));

        public async ValueTask<UnitResult> ValidateConfigOfflineAsync(EngineExecutable engine, string stagedConfigPath,
            string expectedProviderRootPath, string geodataDir, CancellationToken ct)
        {
            if (OnValidateConfigAsync is not null)
            {
                await OnValidateConfigAsync(ct);
            }

            return UnitResult.Success();
        }

        public async ValueTask<Result<int>> StartEngineProcessAsync(EngineExecutable engine, long generation, long? expectedRevision = null,
            bool allowPendingTransition = false, CancellationToken ct = default)
        {
            ct.ThrowIfCancellationRequested();
            if (OnStartEngineAsync is not null)
            {
                await OnStartEngineAsync(ct);
            }

            Calls.Add("start");
            _generation = generation;
            Pid = checked(2000 + (int)generation);
            return Pid.Value;
        }

        public UnitResult SendSigTerm(int pid)
        {
            Pid = null;
            EngineProcessExited?.Invoke(_generation, 0);
            return UnitResult.Success();
        }

        public UnitResult SendSigKill(int pid) => UnitResult.Success();

        public ValueTask<UnitResult> HotReloadActiveConfigAsync(string expectedActiveConfigPath, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(UnitResult.Success());

        public ValueTask<Result<string>> GetVersionAsync(CancellationToken cancellationToken = default) =>
            ValueTask.FromResult<Result<string>>("1.19.0");

        public ValueTask<Result<IReadOnlyDictionary<string, IReadOnlyList<string>>>> ListProxyGroupsAsync(CancellationToken cancellationToken = default) =>
            ValueTask.FromResult<Result<IReadOnlyDictionary<string, IReadOnlyList<string>>>>(new Dictionary<string, IReadOnlyList<string>>());

        public ValueTask<UnitResult> SelectProxyAsync(string groupName, string proxyName, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(UnitResult.Success());

        public ValueTask<Result<string?>> GetTunnelDeviceAsync(CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(Result.Success<string?>("utun43"));

        public ValueTask<Result<int>> TestSingleExitDelayAsync(string exitName, string testUrl, TimeSpan timeout, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult<Result<int>>(10);

        private sealed class StubTunnel : IGuardTunnelHandle
        {
            public string InterfaceName => "utun42";
            public uint InterfaceIndex => 42;
            public long DroppedPacketCount => 0;
            public bool IsDraining { get; private set; } = true;
            public void Dispose() => IsDraining = false;
            public void UpdateGuardRoutes(bool blockIpv6, IReadOnlyList<RoutePrefix> guardRoutes) { }
            public void InstallEngineSplitRoutes(string engineInterfaceName, IReadOnlyList<RoutePrefix> engineRoutes,
                IReadOnlyList<RoutePrefix> excludeRoutes, string? primaryIpv4Gateway, string? primaryIpv6Gateway,
                ushort primaryIpv4InterfaceIndex = 0, ushort primaryIpv6InterfaceIndex = 0)
            { }
            public void RemoveEngineSplitRoutes() { }
            public bool VerifyEngineSplitRoutes() => true;
        }

        private sealed class StubDns : ISessionDnsHandle
        {
            public string Key => "stub-dns";
            public void UpdateTarget(string dnsTargetIpv4) { }
            public void Dispose() { }
        }
    }
}
