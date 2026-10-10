using System.Globalization;
using System.Text.Json;
using SwitchBoard.Installer.Engine;
using SwitchBoard.Installer.Hosting;
using SwitchBoard.Installer.Release;
using SwitchBoard.Installer.Steps;

namespace SwitchBoard.Installer.Operations;

/// <summary>How long the takeover waits for the old engine to stop and for the new one and the daemon to answer.</summary>
public sealed record CutoverPatience(TimeSpan Startup, TimeSpan Shutdown, TimeSpan Poll)
{
    public static CutoverPatience Default { get; } = new(TimeSpan.FromSeconds(30), TimeSpan.FromSeconds(15), TimeSpan.FromMilliseconds(500));
}

/// <summary>
/// The takeover: the engine that was started by hand is stopped and the installed one is started in its place,
/// then the daemon. This is the only part of an installation that interrupts the network, so every way it can
/// go wrong ends with an engine running again.
/// </summary>
public static class Cutover
{
    public static async Task<bool> RunAsync(
        InstallContext context,
        bool acceptWithoutBaseline,
        CancellationToken cancellationToken,
        CutoverPatience? patience = null)
    {
        var (system, layout, output) = (context.System, context.Layout, context.Output);
        patience ??= CutoverPatience.Default;

        if (context.ReadRecord() is not { } record
            || system.Stat(layout.EnginePlist).Kind != PathKind.File
            || system.Stat(layout.DaemonPlist).Kind != PathKind.File)
        {
            output.WriteLine("Nothing is staged. Run 'stage' first.");
            return false;
        }

        // SECURITY INVARIANT: the engine is never started on a configuration that opens a controller of its own,
        // however long ago it was staged and whatever was done to the file since.
        if (system.Stat(layout.EngineConfig).Kind != PathKind.File
            || ControllerLockdown.OpensController(System.Text.Encoding.UTF8.GetString(system.ReadFile(layout.EngineConfig))))
        {
            output.WriteLine($"{layout.EngineConfig} is missing or opens a controller of its own. Nothing was changed. Run 'plan'.");
            return false;
        }

        var baseline = ReadBaseline(context);
        if (baseline is null && !acceptWithoutBaseline)
        {
            output.WriteLine("No baseline was recorded when the configuration was adopted, so the takeover could not be checked against");
            output.WriteLine("the engine as it ran before. Pass --accept-without-baseline to take over anyway.");
            return false;
        }

        if (!system.JobIsLoaded(layout.EngineLabel))
        {
            var foreign = context.RunningEngines;
            foreach (var engine in foreign)
            {
                output.WriteLine($"Stopping the engine that was started by hand (process {engine.ProcessId}).");
                system.Terminate(engine.ProcessId);
            }

            if (!await WaitAsync(() => Task.FromResult(foreign.All(engine => !system.ProcessIsRunning(engine.ProcessId))), patience.Shutdown, patience.Poll, cancellationToken))
            {
                output.WriteLine("The old engine did not stop. Nothing else was changed. Check whether it is still running before trying again.");
                return false;
            }

            TakeOverMemory(context, record);

            output.WriteLine("Starting the installed engine.");
            var started = system.BootstrapJob(layout.EnginePlist);
            if (!started.Succeeded)
            {
                output.WriteLine($"launchd refused the engine job: {started.Error.Trim()}");
                return RestoreOldEngine(context, record);
            }
        }

        var socket = system.Locate(layout.EngineSocket);
        JsonElement? reported = null;
        await WaitAsync(
            async () => (reported = await context.Controller.ReadConfigsOverSocketAsync(socket, cancellationToken)) is not null,
            patience.Startup,
            patience.Poll,
            cancellationToken);
        if (reported is not { } configs)
        {
            output.WriteLine("The installed engine did not answer on its socket.");
            return RestoreOldEngine(context, record);
        }

        var fingerprint = EngineFingerprint.Read(configs);
        if (baseline is not null)
        {
            var differences = EngineFingerprint.Differences(baseline, fingerprint);
            if (differences.Count > 0)
            {
                output.WriteLine("The installed engine does not report the settings the old one did:");
                foreach (var difference in differences)
                {
                    output.WriteLine("  " + difference);
                }

                return RestoreOldEngine(context, record);
            }

            output.WriteLine("The installed engine reports the same settings as the old one.");
        }

        // Reporting a setting is not the same as serving on it, so the proxy port is tried as a client would.
        if (InboundPort(fingerprint) is { } inbound
            && !await WaitAsync(() => context.Controller.AcceptsConnectionsAsync(inbound, cancellationToken), patience.Startup, patience.Poll, cancellationToken))
        {
            output.WriteLine($"The installed engine does not accept connections on its proxy port {inbound}.");
            return RestoreOldEngine(context, record);
        }

        // SECURITY INVARIANT: the takeover is not accepted on the strength of having edited a file. The address
        // the old controller listened on is asked, as any local process could ask it, and must not answer.
        if (record.FormerTcpController is { } former)
        {
            if (await context.Controller.ProbeTcpAsync(former, cancellationToken) != ControllerAnswer.None)
            {
                output.WriteLine($"A controller still answers at {former}. The engine's controller is not closed.");
                return RestoreOldEngine(context, record);
            }

            output.WriteLine($"Nothing answers at {former} any more. The engine's controller is reachable only through its Unix socket.");
        }
        else
        {
            output.WriteLine("The adopted configuration opened no TCP controller, so there was no former address to check.");
        }

        // From here on the engine is SwitchBoard's. That is written down at once, so that whatever happens to the
        // rest, a later run and an uninstall both know which engine is the one running.
        if (record.EngineTakenOverAt is null)
        {
            record = record with { EngineTakenOverAt = context.Time.GetUtcNow() };
            system.WriteFile(layout.InstallRecord, record.ToJson(), Layout.Root, Layout.Wheel, 644);
        }

        if (!system.JobIsLoaded(layout.DaemonLabel))
        {
            output.WriteLine("Starting the daemon.");
            var started = system.BootstrapJob(layout.DaemonPlist);
            if (!started.Succeeded)
            {
                output.WriteLine($"launchd refused the daemon job: {started.Error.Trim()}");
                output.WriteLine("The installed engine keeps running; the network is unaffected.");
                return false;
            }
        }

        if (!await WaitAsync(() => context.Controller.DaemonIsHealthyAsync(context.Settings.ApiPort, cancellationToken), patience.Startup, patience.Poll, cancellationToken))
        {
            system.BootOutJob(layout.DaemonLabel);
            output.WriteLine($"The daemon did not answer on port {context.Settings.ApiPort} and was stopped again. See {layout.DaemonLog}.");
            output.WriteLine("The installed engine keeps running; the network is unaffected. Run 'cutover' again once the cause is fixed.");
            return false;
        }

        if (!system.JobIsLoaded(layout.WebLabel))
        {
            output.WriteLine("Starting the web gateway.");
            var started = system.BootstrapJob(layout.WebPlist);
            if (!started.Succeeded)
            {
                output.WriteLine($"launchd refused the web gateway job: {started.Error.Trim()}");
                output.WriteLine("The engine and the daemon keep running; only the dashboard is missing.");
                return false;
            }
        }

        if (!await WaitAsync(() => context.Controller.DashboardIsServedAsync(context.Settings.WebPort, cancellationToken), patience.Startup, patience.Poll, cancellationToken))
        {
            system.BootOutJob(layout.WebLabel);
            output.WriteLine($"The web gateway did not serve the dashboard on port {context.Settings.WebPort} and was stopped again. See {layout.WebLog}.");
            output.WriteLine("The engine and the daemon keep running; only the dashboard is missing. Run 'cutover' again once the cause is fixed.");
            return false;
        }

        system.WriteFile(layout.InstallRecord, (record with { CutOverAt = context.Time.GetUtcNow() }).ToJson(), Layout.Root, Layout.Wheel, 644);
        output.WriteLine("The takeover is complete. All three jobs start at boot from now on.");
        output.WriteLine($"Issue access tokens with: {layout.Wrapper} token issue --name <name> --permission <Observe|Control|Administer>");
        output.WriteLine($"Open the dashboard at: http://127.0.0.1:{context.Settings.WebPort}");
        return true;
    }

    // The old engine has let go of what it remembers: the selected proxies and its address assignments. They are
    // taken over as they were when it stopped, not as they were when the installation was staged.
    private static void TakeOverMemory(InstallContext context, InstallRecord record)
    {
        if (record.AdoptedEngineHome is not { } home)
        {
            return;
        }

        try
        {
            EngineState.Copy(context, home, [EngineState.Memory]);
        }
        catch (Exception failure) when (failure is IOException or UnauthorizedAccessException)
        {
            context.Output.WriteLine($"The old engine's {EngineState.Memory} could not be read again ({failure.Message}). The copy made at staging is used.");
        }
    }

    /// <summary>Stops the installed engine and brings back the one that was running before, the way it was started.</summary>
    private static bool RestoreOldEngine(InstallContext context, InstallRecord record)
    {
        var (system, layout, output) = (context.System, context.Layout, context.Output);

        if (system.JobIsLoaded(layout.EngineLabel))
        {
            system.BootOutJob(layout.EngineLabel);
        }

        if (record.AdoptedEngineProgram is { } program && record.AdoptedEngineHome is { } home)
        {
            output.WriteLine($"Rolling back: starting {program} from {home} again, as before.");
            system.StartDetached(program, home, ["-d", home]);
            output.WriteLine("It runs until the next restart of the machine. Start it your usual way to have it attached to a terminal again.");
        }
        else
        {
            output.WriteLine("Rolling back: the installed engine was stopped. Start your engine the way you did before.");
        }

        return false;
    }

    private static IReadOnlyDictionary<string, string>? ReadBaseline(InstallContext context) =>
        context.System.Stat(context.Layout.Baseline).Kind == PathKind.File
            ? JsonSerializer.Deserialize(context.System.ReadFile(context.Layout.Baseline), InstallerJsonContext.Default.DictionaryStringString)
            : null;

    private static int? InboundPort(IReadOnlyDictionary<string, string> fingerprint) =>
        fingerprint.TryGetValue("mixed-port", out var text) && int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var port) && port > 0
            ? port
            : null;

    internal static async Task<bool> WaitAsync(Func<Task<bool>> condition, TimeSpan patience, TimeSpan poll, CancellationToken cancellationToken)
    {
        var deadline = DateTime.UtcNow + patience;
        while (true)
        {
            if (await condition())
            {
                return true;
            }

            if (DateTime.UtcNow >= deadline)
            {
                return false;
            }

            await Task.Delay(poll, cancellationToken);
        }
    }
}
