using System.Globalization;
using System.Text.Json;
using SwitchBoard.Installer.Engine;
using SwitchBoard.Installer.Hosting;
using SwitchBoard.Installer.Release;
using SwitchBoard.Installer.Steps;
using SwitchBoard.Output;

namespace SwitchBoard.Installer.Operations;

/// <summary>How long the takeover waits for the old engine to stop and for the new one and the daemon to answer.</summary>
public sealed record CutoverPatience(TimeSpan Startup, TimeSpan Shutdown, TimeSpan Poll)
{
    public static CutoverPatience Default { get; } = new(TimeSpan.FromSeconds(30), TimeSpan.FromSeconds(15), TimeSpan.FromMilliseconds(500));
}

/// <summary>
/// The takeover: the engine that was started by hand is stopped and the installed one is started in its place,
/// then the daemon. This is the only part of an installation that interrupts the network. Until the installed
/// engine has been accepted, every way it can go wrong ends the same way: the installed engine is stopped,
/// nothing else is started, and the administrator is told what state the Mac is in and how to start the engine
/// that ran before. After that, the installed engine keeps running whatever happens to the rest.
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
            output.Line("Nothing is staged. Run 'stage' first.");
            return false;
        }

        // SECURITY INVARIANT: the engine is never started on a configuration that opens a controller of its own,
        // however long ago it was staged and whatever was done to the file since.
        if (system.Stat(layout.EngineConfig).Kind != PathKind.File
            || ControllerLockdown.OpensController(System.Text.Encoding.UTF8.GetString(system.ReadFile(layout.EngineConfig))))
        {
            output.Line($"{layout.EngineConfig} is missing or opens a controller of its own. Nothing was changed. Run 'plan'.");
            return false;
        }

        // SECURITY INVARIANT: the job that is about to be loaded runs the copy of the engine that staging made
        // and hashed, and nothing else. The file is hashed again here, before anything that runs is touched.
        if (InstalledEngine.Difference(context, record.EngineSha256) is { } changed)
        {
            output.Line($"{changed} Nothing was changed.");
            return false;
        }

        var baseline = ReadBaseline(context);
        if (baseline is null && !acceptWithoutBaseline)
        {
            output.Line("No baseline was recorded when the configuration was adopted, so the takeover could not be checked against");
            output.Line("the engine as it ran before. Pass --accept-without-baseline to take over anyway.");
            return false;
        }

        IReadOnlyList<RunningEngine> stopped = [];
        if (!system.JobIsLoaded(layout.EngineLabel))
        {
            // Only an engine this system can see running is stopped. A rehearsal sees none: it stops nothing, so
            // it names no process of the machine it happens to be run on.
            var running = context.RunningEngines.Where(engine => system.ProcessIsRunning(engine.ProcessId)).ToList();

            // SECURITY INVARIANT: root stops a process for being the engine only if root started it, or if it
            // runs on the home that was named when the installation was staged. A process another account
            // started under the engine's name is said, and is left alone.
            var foreign = running.Where(engine => engine.RunsAsRoot || (engine.Home is { } home && home == record.AdoptedEngineHome)).ToList();
            foreach (var other in running.Except(foreign))
            {
                output.Line($"{RunningEngine.Describe([other])} It was not named when the installation was staged, so it is not stopped.");
                output.Line("If it holds a port that the installed engine needs, the takeover will be undone.");
            }

            foreach (var engine in foreign)
            {
                output.Line($"Stopping the engine that was started by hand (process {engine.ProcessId}).");
                system.Terminate(engine.ProcessId);
            }

            if (!await WaitAsync(() => Task.FromResult(foreign.All(engine => !system.ProcessIsRunning(engine.ProcessId))), patience.Shutdown, patience.Poll, cancellationToken))
            {
                output.Line("The old engine did not stop. Nothing else was changed. Check whether it is still running before trying again.");
                return false;
            }

            stopped = foreign;
            TakeOverMemory(context, record);

            output.Line("Starting the installed engine.");
            var started = system.BootstrapJob(layout.EnginePlist);
            if (!started.Succeeded)
            {
                output.Line($"launchd refused the engine job: {started.Error.Trim()}");
                return UndoTakeover(context, record, stopped);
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
            output.Line("The installed engine did not answer on its socket.");
            return UndoTakeover(context, record, stopped);
        }

        var fingerprint = EngineFingerprint.Read(configs);
        if (baseline is not null)
        {
            var differences = EngineFingerprint.Differences(baseline, fingerprint);
            if (differences.Count > 0)
            {
                output.Line("The installed engine does not report the settings the old one did:");
                foreach (var difference in differences)
                {
                    output.Line("  " + difference);
                }

                return UndoTakeover(context, record, stopped);
            }

            output.Line("The installed engine reports the same settings as the old one.");
        }

        // Reporting a setting is not the same as serving on it, so the proxy port is tried as a client would.
        if (InboundPort(fingerprint) is { } inbound
            && !await WaitAsync(() => context.Controller.AcceptsConnectionsAsync(inbound, cancellationToken), patience.Startup, patience.Poll, cancellationToken))
        {
            output.Line($"The installed engine does not accept connections on its proxy port {inbound}.");
            return UndoTakeover(context, record, stopped);
        }

        // SECURITY INVARIANT: the takeover is not accepted on the strength of having edited a file. The address
        // the old controller listened on is asked, as any local process could ask it, and must not answer.
        if (record.FormerTcpController is { } former)
        {
            if (await context.Controller.ProbeTcpAsync(former, cancellationToken) != ControllerAnswer.None)
            {
                output.Line($"A controller still answers at {former}. The engine's controller is not closed.");
                return UndoTakeover(context, record, stopped);
            }

            output.Line($"Nothing answers at {former} any more. The engine's controller is reachable only through its Unix socket.");
        }
        else
        {
            output.Line("The adopted configuration opened no TCP controller, so there was no former address to check.");
        }

        // From here on the engine is SwitchBoard's. That is written down at once, so that whatever happens to the
        // rest, a later run and an uninstall both know which engine is the one running.
        if (record.EngineTakenOverAt is null)
        {
            record = record with { EngineTakenOverAt = context.Time.GetUtcNow() };
            system.WriteFile(layout.InstallRecord, record.ToJson(), Layout.Root, Layout.Wheel, 644);
        }

        // The daemon and the web gateway each serve with a key of their own on a port launchd holds for them,
        // and each is asked for by that key: what merely took a port is not the service.
        var daemon = Service.Daemon(context);
        if (!system.JobIsLoaded(layout.DaemonLabel))
        {
            output.Line("Starting the daemon.");
            var started = system.BootstrapJob(layout.DaemonPlist);
            if (!started.Succeeded)
            {
                output.Line($"launchd refused the daemon job: {started.Error.Trim()}");
                output.Line("The installed engine keeps running; the network is unaffected.");
                return false;
            }
        }

        if (await Services.WaitAsync(context, daemon, patience, cancellationToken) is { IsUp: false } daemonSaid)
        {
            system.BootOutJob(layout.DaemonLabel);
            output.Line($"The daemon did not answer on port {context.Settings.ApiPort} and was stopped again. See {layout.DaemonLog}.");
            Services.SayNotUp(context, daemon, daemonSaid);
            output.Line("The installed engine keeps running; the network is unaffected. Run 'cutover' again once the cause is fixed.");
            return false;
        }

        var web = Service.WebGateway(context);
        if (!system.JobIsLoaded(layout.WebLabel))
        {
            output.Line("Starting the web gateway.");
            var started = system.BootstrapJob(layout.WebPlist);
            if (!started.Succeeded)
            {
                output.Line($"launchd refused the web gateway job: {started.Error.Trim()}");
                output.Line("The engine and the daemon keep running; only the dashboard is missing.");
                return false;
            }
        }

        if (await Services.WaitAsync(context, web, patience, cancellationToken) is { IsUp: false } webSaid)
        {
            system.BootOutJob(layout.WebLabel);
            output.Line($"The web gateway did not serve the dashboard on port {context.Settings.WebPort} and was stopped again. See {layout.WebLog}.");
            Services.SayNotUp(context, web, webSaid);
            output.Line("The engine and the daemon keep running; only the dashboard is missing. Run 'cutover' again once the cause is fixed.");
            return false;
        }

        system.WriteFile(layout.InstallRecord, (record with { CutOverAt = context.Time.GetUtcNow() }).ToJson(), Layout.Root, Layout.Wheel, 644);
        output.Line("The takeover is complete. All three jobs start at boot from now on.");
        FormerStore.Remove(context);
        output.Line($"Issue access tokens with: {layout.Wrapper} platform access token issue --name <name> --permission <Observe|Control|Administer>");
        output.Line($"Open the dashboard at: {layout.DashboardAddress}");
        output.Line($"A browser accepts it once the account that opens it has run, as itself and without sudo: {Layout.TrustWord}");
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

        // Staging copies it only when no engine holds it, so there may be no earlier copy to fall back on. The
        // old engine has stopped by now, so the takeover goes on either way: an engine has to run again.
        string? unread;
        try
        {
            unread = EngineState.Copy(context, home, EngineState.Memory) switch
            {
                Adopted.Refused refused => $"is not copied. {refused.Met} {Adoption.Rule}",
                Adopted.Held => "is still held locked by another process, and is not copied.",
                _ => null,
            };
        }
        catch (Exception failure) when (failure is IOException or UnauthorizedAccessException)
        {
            unread = $"could not be copied ({failure.Message}).";
        }

        if (unread is not null)
        {
            var staged = context.System.Stat(Path.Combine(context.Layout.EngineHome, EngineState.Memory)).Kind == PathKind.File;
            context.Output.Line($"The old engine's {EngineState.Memory} {unread}");
            context.Output.Line(staged
                ? "The copy made at staging is used."
                : "The installed engine starts without what the old one remembered.");
        }
    }

    /// <summary>
    /// Undoes a takeover that was not accepted: the installed engine is stopped and its job unloaded. Nothing is
    /// started in its place, and what the Mac is left with is said.
    /// </summary>
    // SECURITY INVARIANT: a failed takeover never has root run a program from where it was found. The engine
    // that ran before is a file, on a configuration, that an account other than root can write, and root runs
    // the engine only as the copy it made and hashed. That copy on the adopted configuration is what has just
    // been refused, so starting it by another way would start what the checks turned down. So going back starts
    // nothing: this Mac is left without an engine, which is said, with the command that starts the old one as
    // it was started before. Starting it is the administrator's act, as it was then.
    private static bool UndoTakeover(InstallContext context, InstallRecord record, IReadOnlyList<RunningEngine> stopped)
    {
        var (system, layout, output) = (context.System, context.Layout, context.Output);

        if (system.JobIsLoaded(layout.EngineLabel))
        {
            system.BootOutJob(layout.EngineLabel);
        }

        // What is said is what is seen, not what was asked for.
        var unloaded = !system.JobIsLoaded(layout.EngineLabel);
        var others = new[] { ("daemon", layout.DaemonLabel), ("web gateway", layout.WebLabel) }.Where(job => system.JobIsLoaded(job.Item2)).ToList();

        output.Line("The takeover was undone. This Mac is now in this state:");
        output.Line(unloaded
            ? "  No engine is running. The installed engine's job is unloaded, and nothing was started in its place."
            : $"  The installed engine's job could not be unloaded and may still run. Unload it with: sudo launchctl bootout system/{layout.EngineLabel}");
        if (stopped.Count > 0)
        {
            output.Line($"  The engine that was started by hand was stopped (process {string.Join(", ", stopped.Select(engine => engine.ProcessId))}) and has not been started again.");
        }

        output.Line(others.Count == 0
            ? "  The daemon and the web gateway are not running."
            : $"  Still loaded from an earlier run, and without an engine to talk to: the {string.Join(" and the ", others.Select(job => job.Item1))}.");
        output.Line("  What was staged is on disk as it was, and your engine's own files were never changed.");
        output.Line(record is { AdoptedEngineProgram: { } program, AdoptedEngineHome: { } home }
            ? $"To have the network as it was, start your engine as before, for example: sudo {program} -d \"{home}\""
            : "To have the network as it was, start your engine the way you did before.");
        output.Line("The installer does not start it: root runs the engine only as its own copy, never from a file another account can write.");
        output.Line("Once the cause is fixed, run 'cutover' again.");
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
