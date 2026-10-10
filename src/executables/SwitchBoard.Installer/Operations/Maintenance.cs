using SwitchBoard.Installer.Engine;
using SwitchBoard.Installer.Hosting;

namespace SwitchBoard.Installer.Operations;

/// <summary>Checking an installation, going back a release, and removing it.</summary>
public static class Maintenance
{
    /// <summary>Checks an installed system against everything staging and the takeover established. Changes nothing.</summary>
    public static async Task<bool> VerifyAsync(InstallContext context, CancellationToken cancellationToken)
    {
        var (system, layout, output) = (context.System, context.Layout, context.Output);

        output.WriteLine("On disk:");
        var sound = Stage.Inspect(context).All(state => state is Steps.StepState.Satisfied);

        output.WriteLine("Running:");
        sound &= Report(output, "the engine job is loaded", system.JobIsLoaded(layout.EngineLabel));
        sound &= Report(output, "the daemon job is loaded", system.JobIsLoaded(layout.DaemonLabel));
        sound &= Report(
            output,
            "the engine answers on its Unix socket",
            await context.Controller.ReadConfigsOverSocketAsync(system.Locate(layout.EngineSocket), cancellationToken) is not null);

        var former = context.ReadRecord()?.FormerTcpController ?? $"127.0.0.1:{context.Settings.EngineUiPort}";
        var answer = await context.Controller.ProbeTcpAsync(former, cancellationToken);
        sound &= Report(output, $"no engine controller answers openly at {former}", answer != ControllerAnswer.Open);
        if (answer == ControllerAnswer.DemandsSecret)
        {
            output.WriteLine("          something there demands a secret: the engine UI gateway is open, or a controller is.");
        }

        sound &= Report(output, $"the daemon answers on port {context.Settings.ApiPort}", await context.Controller.DaemonIsHealthyAsync(context.Settings.ApiPort, cancellationToken));
        sound &= Report(output, "the web gateway job is loaded", system.JobIsLoaded(layout.WebLabel));
        sound &= Report(output, $"the dashboard is served on port {context.Settings.WebPort}", await context.Controller.DashboardIsServedAsync(context.Settings.WebPort, cancellationToken));
        return sound;
    }

    /// <summary>
    /// Installs the bundle's release beside the one that is running, switches to it, and restarts the daemon and
    /// the web gateway. The engine is not touched, so the network is not interrupted. If either does not come up
    /// on the new release, both are put back on the old one.
    /// </summary>
    public static async Task<bool> UpgradeAsync(InstallContext context, CancellationToken cancellationToken, CutoverPatience? patience = null)
    {
        var (system, layout, output) = (context.System, context.Layout, context.Output);
        patience ??= CutoverPatience.Default;

        if (context.ReadRecord() is not { CutOverAt: not null } installed)
        {
            output.WriteLine("There is no installation to upgrade. Run 'stage' and then 'cutover' first.");
            return false;
        }

        if (!HasPrograms(context, installed.Version))
        {
            output.WriteLine($"Release {installed.Version} is laid out differently from this one, so it cannot be upgraded in place.");
            output.WriteLine("Remove it with its own installer's 'uninstall', which keeps your tokens and configuration, start your engine by hand,");
            output.WriteLine("and then run 'stage' and 'cutover' with this one. Nothing was changed.");
            return false;
        }

        if (!Stage.Apply(context))
        {
            return false;
        }

        var staged = context.ReadRecord()!;
        if (staged.Version == installed.Version)
        {
            output.WriteLine($"Release {staged.Version} is the one already installed. Nothing was restarted.");
            return true;
        }

        output.WriteLine($"Restarting the daemon and the web gateway on release {staged.Version}.");
        system.RestartJob(layout.DaemonLabel);
        var daemonIsUp = await Cutover.WaitAsync(() => context.Controller.DaemonIsHealthyAsync(context.Settings.ApiPort, cancellationToken), patience.Startup, patience.Poll, cancellationToken);
        if (daemonIsUp)
        {
            system.RestartJob(layout.WebLabel);
            if (await Cutover.WaitAsync(() => context.Controller.DashboardIsServedAsync(context.Settings.WebPort, cancellationToken), patience.Startup, patience.Poll, cancellationToken))
            {
                output.WriteLine($"The daemon and the web gateway run release {staged.Version}. The engine was not touched.");
                return true;
            }
        }

        output.WriteLine(daemonIsUp
            ? $"The web gateway did not serve the dashboard on release {staged.Version}. See {layout.WebLog}. Going back to {installed.Version}."
            : $"The daemon did not answer on release {staged.Version}. See {layout.DaemonLog}. Going back to {installed.Version}.");
        Rollback(context);
        return false;
    }

    /// <summary>Selects the release that was installed before the current one and restarts the daemon and the web gateway on it.</summary>
    public static bool Rollback(InstallContext context)
    {
        var (system, layout, output) = (context.System, context.Layout, context.Output);
        if (context.ReadRecord() is not { PreviousVersion: { } previous } record
            || system.Stat(layout.ReleaseDirectory(previous)).Kind != PathKind.Directory)
        {
            output.WriteLine("There is no earlier release to go back to.");
            return false;
        }

        if (!HasPrograms(context, previous))
        {
            output.WriteLine($"Release {previous} is laid out differently from this one and cannot be gone back to with this installer. Nothing was changed.");
            return false;
        }

        system.ReplaceLink(layout.CurrentRelease, Path.Combine("releases", previous));
        system.WriteFile(
            layout.InstallRecord,
            (record with { Version = previous, PreviousVersion = record.Version }).ToJson(),
            Layout.Root,
            Layout.Wheel,
            644);

        foreach (var label in new[] { layout.DaemonLabel, layout.WebLabel }.Where(system.JobIsLoaded))
        {
            system.RestartJob(label);
        }

        output.WriteLine($"The daemon and the web gateway now run release {previous}. The engine was not touched.");
        return true;
    }

    /// <summary>Stops and removes the jobs. Data and configuration stay unless a purge is asked for.</summary>
    public static bool Uninstall(InstallContext context, bool purge)
    {
        var (system, layout, output) = (context.System, context.Layout, context.Output);
        var record = context.ReadRecord();

        foreach (var label in new[] { layout.WebLabel, layout.DaemonLabel, layout.EngineLabel })
        {
            if (system.JobIsLoaded(label))
            {
                output.WriteLine($"Stopping {label}.");
                system.BootOutJob(label);
            }
        }

        foreach (var path in new[] { layout.WebPlist, layout.DaemonPlist, layout.EnginePlist, layout.Wrapper })
        {
            if (system.Stat(path).Exists)
            {
                system.Delete(path);
                output.WriteLine($"Removed {path}.");
            }
        }

        // Without its jobs this is no longer a taken-over system. The record says so, and the old comparison
        // point goes with it, so that installing again is a fresh takeover measured against the engine as it
        // runs then.
        if (!purge && record is not null)
        {
            system.WriteFile(layout.InstallRecord, (record with { EngineTakenOverAt = null, CutOverAt = null }).ToJson(), Layout.Root, Layout.Wheel, 644);
            if (system.Stat(layout.Baseline).Exists)
            {
                system.Delete(layout.Baseline);
            }
        }

        if (purge)
        {
            // SECURITY INVARIANT: a purge removes what this installer put there, by name, and nothing else. It
            // never deletes the prefix as a whole: that is whatever directory the command line named.
            if (record is null)
            {
                output.WriteLine($"There is no installation record beneath {layout.Prefix}, so nothing there is known to be SwitchBoard's. Nothing more was removed.");
                return false;
            }

            var installed = new[]
            {
                layout.CurrentRelease, layout.Releases, Path.GetDirectoryName(layout.EngineVersions)!, layout.ConfigDirectory, layout.EngineHome,
                layout.RunDirectory, layout.DataDirectory, layout.StateDirectory, layout.EngineLog, layout.DaemonLog, layout.WebLog,
            };
            foreach (var path in installed.Where(path => system.Stat(path).Exists))
            {
                system.Delete(path);
                output.WriteLine($"Removed {path}.");
            }

            foreach (var directory in new[] { layout.Prefix, layout.LogDirectory })
            {
                if (system.Stat(directory).Kind == PathKind.Directory && system.ListDirectory(directory).Count == 0)
                {
                    system.Delete(directory);
                    output.WriteLine($"Removed {directory}.");
                }
                else if (system.Stat(directory).Exists)
                {
                    output.WriteLine($"Kept {directory}: it holds something SwitchBoard did not put there.");
                }
            }

            foreach (var account in new[] { context.Settings.WebAccount, context.Settings.ServiceAccount })
            {
                system.DeleteAccountAndGroup(account);
                output.WriteLine($"Removed the account {account}.");
            }
        }
        else
        {
            output.WriteLine($"Kept {layout.Prefix}: the database, the adopted configuration, and the installed releases.");
        }

        output.WriteLine(record switch
        {
            // Staged but never taken over: the engine that was started by hand was never stopped for good.
            null or { EngineTakenOverAt: null } => "The takeover never happened, so the engine you start yourself was not touched.",
            { AdoptedEngineProgram: { } program, AdoptedEngineHome: { } home } => $"No engine is running now. Start yours as before, for example: sudo {program} -d \"{home}\"",
            _ => "No engine is running now. Start yours the way you did before.",
        });
        return true;
    }

    // The job definitions name the programs of a release by their place in it. A release that keeps them
    // elsewhere cannot be switched to or from by moving a link: its services would be started on files that are
    // not there.
    private static bool HasPrograms(InstallContext context, string version) =>
        new[] { Layout.DaemonProgram, Layout.CliProgram, Layout.WebProgram }
            .All(program => context.System.Stat(Path.Combine(context.Layout.ReleaseDirectory(version), program)).Kind == PathKind.File);

    private static bool Report(TextWriter output, string claim, bool holds)
    {
        output.WriteLine($"  {(holds ? "ok     " : "FAILED ")} {claim}");
        return holds;
    }
}
