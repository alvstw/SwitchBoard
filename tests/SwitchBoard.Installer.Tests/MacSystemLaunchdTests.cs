using SwitchBoard.Installer.Launchd;
using SwitchBoard.Installer.Layout;
using SwitchBoard.Installer.System;

namespace SwitchBoard.Installer.Tests;

// SECURITY INVARIANT: PRES-ROOT-PLACEMENT
public sealed class MacSystemLaunchdTests
{
    private static readonly InstallerLayout Layout = new();

    [Fact]
    public void UnloadWaitsUntilLaunchctlPrintObservesDomainRemoval()
    {
        var clock = new SteppingClock();
        var calls = new List<string[]>();
        var printExits = new Queue<int>([0, 0, 113]);
        var controller = new MacSystem.LaunchdServiceController(Layout, (_, args) =>
        {
            calls.Add(args);
            return args[0] switch
            {
                "bootout" => (0, "", ""),
                "print" => (printExits.Dequeue(), "", ""),
                _ => throw new InvalidOperationException(),
            };
        }, clock, clock.Advance);

        controller.Unload(LaunchdJobRenderer.RootLabel, Layout.RootPlistPath);

        Assert.Collection(calls,
            bootout => Assert.Equal(new[] { "bootout", "system/com.switchboard.root" }, bootout),
            p1 => Assert.Equal(new[] { "print", "system/com.switchboard.root" }, p1),
            p2 => Assert.Equal(new[] { "print", "system/com.switchboard.root" }, p2),
            p3 => Assert.Equal(new[] { "print", "system/com.switchboard.root" }, p3));
        Assert.Equal(TimeSpan.FromMilliseconds(500), clock.Elapsed);
    }

    [Theory]
    [InlineData(3, 113)]
    [InlineData(113, 3)]
    [InlineData(5, 113)]
    public void UnloadAcceptsAlreadyAbsentServiceOnlyWhenPrintConfirmsAbsence(int bootoutExit, int printExit)
    {
        var clock = new SteppingClock();
        var calls = new List<string[]>();
        var controller = new MacSystem.LaunchdServiceController(Layout, (_, args) =>
        {
            calls.Add(args);
            return args[0] switch
            {
                "bootout" => (bootoutExit, "", ""),
                "print" => (printExit, "", ""),
                _ => throw new InvalidOperationException(),
            };
        }, clock, clock.Advance);

        controller.Unload(LaunchdJobRenderer.DaemonLabel, Layout.DaemonPlistPath);
        Assert.Collection(calls,
            bootout => Assert.Equal(new[] { "bootout", "system/com.switchboard.daemon" }, bootout),
            print => Assert.Equal(new[] { "print", "system/com.switchboard.daemon" }, print));
        Assert.Equal(TimeSpan.Zero, clock.Elapsed);
    }

    [Theory]
    [InlineData(3)]
    [InlineData(113)]
    public void UnloadStillWaitsWhenBootoutReturnsAbsentCodeButPrintReportsLoaded(int bootoutExit)
    {
        var clock = new SteppingClock();
        var calls = new List<string[]>();
        var printExits = new Queue<int>([0, 113]);
        var controller = new MacSystem.LaunchdServiceController(Layout, (_, args) =>
        {
            calls.Add(args);
            return args[0] switch
            {
                "bootout" => (bootoutExit, "", ""),
                "print" => (printExits.Dequeue(), "", ""),
                _ => throw new InvalidOperationException(),
            };
        }, clock, clock.Advance);

        controller.Unload(LaunchdJobRenderer.RootLabel, Layout.RootPlistPath);
        Assert.Collection(calls,
            bootout => Assert.Equal(new[] { "bootout", "system/com.switchboard.root" }, bootout),
            p1 => Assert.Equal(new[] { "print", "system/com.switchboard.root" }, p1),
            p2 => Assert.Equal(new[] { "print", "system/com.switchboard.root" }, p2));
        Assert.Equal(MacSystem.LaunchdServiceController.PollInterval, clock.Elapsed);
    }

    [Fact]
    public void UnloadFailsClosedOnBootoutErrorOrUnloadTimeoutWithoutEchoingStderr()
    {
        var clock = new SteppingClock();
        var bootoutEioStillLoaded = new MacSystem.LaunchdServiceController(Layout, (_, args) => args[0] switch
        {
            "bootout" => (5, "", "raw launchd diagnostic"),
            "print" => (0, "state = running", ""),
            _ => throw new InvalidOperationException(),
        }, clock, clock.Advance);

        var eioError = Assert.Throws<IOException>(() =>
            bootoutEioStillLoaded.Unload(LaunchdJobRenderer.RootLabel, Layout.RootPlistPath));
        Assert.Equal("launchctl bootout system/com.switchboard.root failed with exit code 5.", eioError.Message);

        var stuckClock = new SteppingClock();
        var stuck = new MacSystem.LaunchdServiceController(Layout, (_, args) => args[0] switch
        {
            "bootout" => (0, "", ""),
            "print" => (0, "state = running", ""),
            _ => throw new InvalidOperationException(),
        }, stuckClock, stuckClock.Advance);

        var timeoutError = Assert.Throws<IOException>(() =>
            stuck.Unload(LaunchdJobRenderer.RootLabel, Layout.RootPlistPath));
        Assert.Equal("Timed out waiting for launchd to unload system/com.switchboard.root.", timeoutError.Message);
        Assert.True(stuckClock.Elapsed <= MacSystem.LaunchdServiceController.UnloadTimeout);
        Assert.True(stuckClock.Elapsed >= MacSystem.LaunchdServiceController.UnloadTimeout - MacSystem.LaunchdServiceController.PollInterval);

        var unknownPrintClock = new SteppingClock();
        var unknownPrint = new MacSystem.LaunchdServiceController(Layout, (_, args) => args[0] switch
        {
            "bootout" => (0, "", ""),
            "print" => (1, "", "unexpected"),
            _ => throw new InvalidOperationException(),
        }, unknownPrintClock, unknownPrintClock.Advance);

        var unknownError = Assert.Throws<IOException>(() =>
            unknownPrint.Unload(LaunchdJobRenderer.UpdaterLabel, Layout.UpdaterPlistPath));
        Assert.Equal("Could not confirm launchd unload of system/com.switchboard.updater (launchctl print exited with code 1).",
            unknownError.Message);
    }

    [Fact]
    public void LoadRetriesTransientExitCodeFiveAndFailsClosedOnTimeoutOrOtherErrors()
    {
        var clock = new SteppingClock();
        var results = new Queue<int>([5, 5, 0]);
        var calls = 0;
        var controller = new MacSystem.LaunchdServiceController(Layout, (_, args) =>
        {
            Assert.Equal(new[] { "bootstrap", "system", Layout.RootPlistPath }, args);
            calls++;
            return (results.Dequeue(), "", "Bootstrap failed: 5: Input/output error");
        }, clock, clock.Advance);

        controller.Load(Layout.RootPlistPath);
        Assert.Equal(3, calls);
        Assert.Equal(TimeSpan.FromMilliseconds(500), clock.Elapsed);

        var exhaustedClock = new SteppingClock();
        var persistentFive = new MacSystem.LaunchdServiceController(Layout, (_, _) => (5, "", "raw stderr"), exhaustedClock, exhaustedClock.Advance);
        var exhaustedError = Assert.Throws<IOException>(() => persistentFive.Load(Layout.DaemonPlistPath));
        Assert.Equal("launchctl bootstrap system/com.switchboard.daemon failed with exit code 5.", exhaustedError.Message);
        Assert.True(exhaustedClock.Elapsed <= MacSystem.LaunchdServiceController.BootstrapTimeout);
        Assert.True(exhaustedClock.Elapsed >= MacSystem.LaunchdServiceController.BootstrapTimeout - MacSystem.LaunchdServiceController.PollInterval);

        var immediateClock = new SteppingClock();
        var nonTransientCalls = 0;
        var nonTransient = new MacSystem.LaunchdServiceController(Layout, (_, _) =>
        {
            nonTransientCalls++;
            return (37, "", "raw stderr");
        }, immediateClock, immediateClock.Advance);
        var immediateError = Assert.Throws<IOException>(() => nonTransient.Load(Layout.RootPlistPath));
        Assert.Equal("launchctl bootstrap system/com.switchboard.root failed with exit code 37.", immediateError.Message);
        Assert.Equal(1, nonTransientCalls);
        Assert.Equal(TimeSpan.Zero, immediateClock.Elapsed);
    }

    [Fact]
    public void UnloadAndLoadShrinkCommandBudgetsAsCommandsConsumeMonotonicTime()
    {
        var loadClock = new SteppingClock();
        var loadTimeouts = new List<TimeSpan>();
        var slowLoad = new MacSystem.LaunchdServiceController(Layout, (timeout, _) =>
        {
            loadTimeouts.Add(timeout);
            loadClock.Advance(TimeSpan.FromSeconds(2));
            return (5, "", "");
        }, loadClock, loadClock.Advance);

        Assert.Throws<IOException>(() => slowLoad.Load(Layout.RootPlistPath));
        Assert.Equal(new[]
        {
            TimeSpan.FromSeconds(5),
            TimeSpan.FromMilliseconds(2750),
            TimeSpan.FromMilliseconds(500),
        }, loadTimeouts);

        var unloadClock = new SteppingClock();
        var unloadTimeouts = new List<TimeSpan>();
        var slowUnload = new MacSystem.LaunchdServiceController(Layout, (timeout, args) =>
        {
            unloadTimeouts.Add(timeout);
            unloadClock.Advance(TimeSpan.FromSeconds(5));
            return args[0] == "bootout" ? (0, "", "") : (0, "state = running", "");
        }, unloadClock, unloadClock.Advance);

        Assert.Throws<IOException>(() => slowUnload.Unload(LaunchdJobRenderer.RootLabel, Layout.RootPlistPath));
        Assert.Equal(new[]
        {
            TimeSpan.FromSeconds(15),
            TimeSpan.FromSeconds(10),
            TimeSpan.FromMilliseconds(4750),
        }, unloadTimeouts);
    }

    [Fact]
    public void DelayOvershootAndSlowBootoutNeverIssueCommandsPastMonotonicBudget()
    {
        var loadClock = new SteppingClock();
        var loadCalls = 0;
        var overshootLoad = new MacSystem.LaunchdServiceController(Layout, (_, _) =>
        {
            loadCalls++;
            return (5, "", "");
        }, loadClock, _ => loadClock.Advance(TimeSpan.FromSeconds(6)));

        var loadError = Assert.Throws<IOException>(() => overshootLoad.Load(Layout.RootPlistPath));
        Assert.Equal("launchctl bootstrap system/com.switchboard.root failed with exit code 5.", loadError.Message);
        Assert.Equal(1, loadCalls);

        var unloadClock = new SteppingClock();
        var printCalls = 0;
        var overshootUnload = new MacSystem.LaunchdServiceController(Layout, (_, args) =>
        {
            if (args[0] == "print")
            {
                printCalls++;
                return (0, "state = running", "");
            }

            return (0, "", "");
        }, unloadClock, _ => unloadClock.Advance(TimeSpan.FromSeconds(16)));

        var unloadError = Assert.Throws<IOException>(() => overshootUnload.Unload(LaunchdJobRenderer.RootLabel, Layout.RootPlistPath));
        Assert.Equal("Timed out waiting for launchd to unload system/com.switchboard.root.", unloadError.Message);
        Assert.Equal(1, printCalls);

        var slowBootoutClock = new SteppingClock();
        var slowBootoutPrints = 0;
        var slowBootout = new MacSystem.LaunchdServiceController(Layout, (_, args) =>
        {
            if (args[0] == "bootout")
            {
                slowBootoutClock.Advance(TimeSpan.FromMilliseconds(14_800));
                return (0, "", "");
            }

            slowBootoutPrints++;
            return (113, "", "");
        }, slowBootoutClock, slowBootoutClock.Advance);

        var slowBootoutError = Assert.Throws<IOException>(() =>
            slowBootout.Unload(LaunchdJobRenderer.RootLabel, Layout.RootPlistPath));
        Assert.Equal("Timed out waiting for launchd to unload system/com.switchboard.root.", slowBootoutError.Message);
        Assert.Equal(0, slowBootoutPrints);

        var slowEioClock = new SteppingClock();
        var slowEioPrints = 0;
        var slowEio = new MacSystem.LaunchdServiceController(Layout, (_, args) =>
        {
            if (args[0] == "bootout")
            {
                slowEioClock.Advance(TimeSpan.FromMilliseconds(14_800));
                return (5, "", "");
            }

            slowEioPrints++;
            return (113, "", "");
        }, slowEioClock, slowEioClock.Advance);

        var slowEioError = Assert.Throws<IOException>(() =>
            slowEio.Unload(LaunchdJobRenderer.RootLabel, Layout.RootPlistPath));
        Assert.Equal("launchctl bootout system/com.switchboard.root failed with exit code 5.", slowEioError.Message);
        Assert.Equal(0, slowEioPrints);

        // Even before the first bootstrap call, an already-expired budget must fail closed with a timeout (not a fabricated exit code).
        var expiredBeforeFirstCall = new AutoAdvancingClock(TimeSpan.FromSeconds(6));
        var expiredCalls = 0;
        var expiredLoad = new MacSystem.LaunchdServiceController(Layout, (_, _) =>
        {
            expiredCalls++;
            return (0, "", "");
        }, expiredBeforeFirstCall);
        var expiredError = Assert.Throws<IOException>(() => expiredLoad.Load(Layout.RootPlistPath));
        Assert.Equal("Timed out waiting for launchd to bootstrap system/com.switchboard.root.", expiredError.Message);
        Assert.Equal(0, expiredCalls);
    }

    [Fact]
    public void CheckPresenceDistinguishesLoadedAbsentAndIndeterminateAndRejectsUnknownLabels()
    {
        var clock = new SteppingClock();
        Assert.Equal(ServiceJobPresence.Loaded,
            new MacSystem.LaunchdServiceController(Layout, (_, args) =>
            {
                Assert.Equal(new[] { "print", "system/com.switchboard.root" }, args);
                return (0, "state = running", "");
            }, clock).CheckPresence(LaunchdJobRenderer.RootLabel));

        foreach (var absentCode in new[] { 3, 113 })
        {
            Assert.Equal(ServiceJobPresence.Absent,
                new MacSystem.LaunchdServiceController(Layout, (_, _) => (absentCode, "", ""), clock)
                    .CheckPresence(LaunchdJobRenderer.DaemonLabel));
        }

        Assert.Equal(ServiceJobPresence.Indeterminate,
            new MacSystem.LaunchdServiceController(Layout, (_, _) => (1, "", "error"), clock)
                .CheckPresence(LaunchdJobRenderer.RootLabel));

        Assert.Equal(ServiceJobPresence.Indeterminate,
            new MacSystem.LaunchdServiceController(Layout, (_, _) => throw new OperationCanceledException(), clock)
                .CheckPresence(LaunchdJobRenderer.RootLabel));

        Assert.Throws<IOException>(() =>
            new MacSystem.LaunchdServiceController(Layout, (_, _) => throw new InvalidOperationException(), clock)
                .CheckPresence("com.example.other"));
    }

    [Fact]
    public void RejectsUnknownLabelsAndMismatchedPlistPaths()
    {
        var clock = new SteppingClock();
        var controller = new MacSystem.LaunchdServiceController(Layout, (_, _) => throw new InvalidOperationException(), clock, clock.Advance);

        Assert.Throws<IOException>(() => controller.Load(Layout.UpdaterPlistPath));
        Assert.Throws<IOException>(() => controller.Load("/Library/LaunchDaemons/com.example.other.plist"));
        Assert.Throws<IOException>(() => controller.Unload(LaunchdJobRenderer.RootLabel, Layout.DaemonPlistPath));
        Assert.Throws<IOException>(() => controller.Unload("com.example.other", Layout.RootPlistPath));
    }

    private sealed class SteppingClock : TimeProvider
    {
        private long _ticks;
        public TimeSpan Elapsed => TimeSpan.FromTicks(_ticks);
        public override DateTimeOffset GetUtcNow() => new(2026, 12, 21, 0, 0, 0, TimeSpan.Zero);
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => _ticks;
        public void Advance(TimeSpan delta) => _ticks += delta.Ticks;
    }

    private sealed class AutoAdvancingClock(TimeSpan stepPerRead) : TimeProvider
    {
        private long _ticks;
        public override DateTimeOffset GetUtcNow() => new(2026, 12, 21, 0, 0, 0, TimeSpan.Zero);
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp()
        {
            var current = _ticks;
            _ticks += stepPerRead.Ticks;
            return current;
        }
    }
}
