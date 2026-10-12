using System.Security.Cryptography;
using SwitchBoard.Installer.Engine;
using SwitchBoard.Installer.Hosting;
using SwitchBoard.Installer.Launchd;
using SwitchBoard.Installer.Release;
using SwitchBoard.Installer.Steps;
using SwitchBoard.Output;
using SwitchBoard.Transport;

namespace SwitchBoard.Installer.Operations;

/// <summary>Checking an installation, going back a release, and removing it.</summary>
public static class Maintenance
{
    /// <summary>Checks an installed system against everything staging and the takeover established. Changes nothing.</summary>
    public static async Task<bool> VerifyAsync(InstallContext context, CancellationToken cancellationToken)
    {
        var (system, layout, output) = (context.System, context.Layout, context.Output);

        // Among the steps: every directory and file of the two identities is there for exactly who may use it,
        // each certificate is within its scope, and each belongs to its key.
        output.Line("On disk:");
        var sound = Stage.Inspect(context).All(state => state is StepState.Satisfied);
        WarnOfALapsingCertificate(context, Identity.OfDaemon(context), "the daemon and the web gateway");
        WarnOfALapsingCertificate(context, Identity.OfDashboard(context), "the web gateway");
        FormerStore.Warn(context);

        output.Line("Running:");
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
            output.Line("          something there demands a secret: the engine UI gateway is open, or a controller is.");
        }

        sound &= await ReportAsync(context, Service.Daemon(context), $"the daemon answers on port {context.Settings.ApiPort}, with the key of its certificate", cancellationToken);
        sound &= Report(output, "the web gateway job is loaded", system.JobIsLoaded(layout.WebLabel));
        sound &= await ReportAsync(context, Service.WebGateway(context), $"the dashboard is served on port {context.Settings.WebPort}, with the key of its certificate", cancellationToken);
        return sound;
    }

    // A certificate that is about to run out, or has, is not something wrong with the installation: the
    // programs serve with it, and whatever binds to a key goes on doing so. It is said, with the command
    // that makes a new one, and the check does not fail for it.
    private static void WarnOfALapsingCertificate(InstallContext context, Identity identity, string restarted)
    {
        if (Identities.Lapsing(context, identity) is not { } lapse)
        {
            return;
        }

        string[] renewal =
        [
            "Renew it with 'upgrade', run from the folder of the release that is installed:",
            $"it makes a new key and certificate and loads {restarted} again on them.",
        ];
        context.Output.Outcome(
            "warn",
            Tone.Caution,
            $"{identity.Possessive} certificate {lapse}",
            identity.IsTheDashboards
                ? [.. renewal, $"A browser refuses a certificate that has run out. An account that trusts this one then trusts the new one: {Layout.TrustWord}"]
                : renewal);
    }

    /// <summary>
    /// Installs the bundle's release beside the one that is running, switches to it, makes the daemon's
    /// identity again, and starts the daemon and the web gateway on the new release. The engine is not touched,
    /// so the network is not interrupted. If either does not come up on the new release, what was seen is said
    /// and both are put back on the old one, with the job definitions the old one is started with.
    /// </summary>
    /// <remarks>
    /// Offered the release that is already installed, it installs nothing: it renews a certificate that is
    /// about to run out, and has launchd load again the job of a program that does not answer with the key
    /// that is on disk.
    /// </remarks>
    public static async Task<bool> UpgradeAsync(InstallContext context, CancellationToken cancellationToken, CutoverPatience? patience = null)
    {
        var (system, layout, output) = (context.System, context.Layout, context.Output);
        patience ??= CutoverPatience.Default;

        if (context.ReadRecord() is not { CutOverAt: not null } installed)
        {
            output.Line("There is no installation to upgrade. Run 'stage' and then 'cutover' first.");
            return false;
        }

        if (!HasPrograms(context, installed.Version))
        {
            output.Line($"Release {installed.Version} is laid out differently from this one, so it cannot be upgraded in place.");
            output.Line("Remove it with its own installer's 'uninstall', which keeps your configuration, start your engine by hand,");
            output.Line("and then run 'stage' and 'cutover' with this one. This release keeps a store of its own, so tokens are issued again. Nothing was changed.");
            return false;
        }

        if (!CanBeUpgraded(installed.Version))
        {
            output.Line($"Release {installed.Version} is older than {Layout.OldestUpgradable}, the oldest release that can be upgraded in place.");
            output.Line("Remove it with its own installer's 'uninstall', which keeps your configuration, start your engine by hand,");
            output.Line("and then run 'stage' and 'cutover' with this one. This release keeps a store of its own, so tokens are issued again. Nothing was changed.");
            return false;
        }

        // Said here in words, before a plan is printed. The step that holds the rule is in staging itself, so
        // that no other command installs an older release either.
        if (context.Manifest is { } offered && ReleaseOrder.Refusal(installed.Version, offered.Version) is { } refusal)
        {
            output.Line(refusal);
            output.Line("Nothing was changed.");
            return false;
        }

        // Staging selects the new release before its last steps, and writes its job definitions. If staging,
        // or what follows it before anything is restarted, does not finish, the daemon and the web gateway
        // still run the old release: so the old one is selected and recorded again, with what it is started
        // with. What is selected is what runs, and running 'upgrade' again starts from the beginning.
        var selected = system.Stat(layout.CurrentRelease).LinkTarget;
        var definitions = new[] { Service.Daemon(context), Service.WebGateway(context) }.ToDictionary(service => service.Label, service => Read(system, service.Definition));

        void SelectAgain(string what)
        {
            var put = false;
            if (selected is not null && system.Stat(layout.CurrentRelease).LinkTarget != selected)
            {
                system.ReplaceLink(layout.CurrentRelease, selected);
                put = true;
            }

            if (context.ReadRecord()?.Version != installed.Version)
            {
                system.WriteFile(layout.InstallRecord, installed.ToJson(), Layout.Root, Layout.Wheel, 644);
                put = true;
            }

            if (KeptDefinitions.Has(context, installed.Version))
            {
                try
                {
                    put |= KeptDefinitions.PutBack(context, installed.Version).Count > 0;
                }
                catch (Exception failure) when (failure is InvalidOperationException or IOException or UnauthorizedAccessException)
                {
                    // Said, because it matters at the next start of the Mac: launchd would then load job
                    // definitions that were written for the new release.
                    output.Line($"The job definitions release {installed.Version} is started with could not be put back: {failure.Message}");
                    output.Line($"They are kept in {layout.KeptDefinitionsOf(installed.Version)}. Run 'upgrade' again before this Mac is restarted.");
                }
            }

            if (put)
            {
                output.Line($"{what} did not finish, so release {installed.Version} is selected again. It is the one that runs: nothing was restarted.");
            }
        }

        if (!Stage.Apply(context))
        {
            SelectAgain("Staging");
            return false;
        }

        var staged = context.ReadRecord()!;
        var toAnotherRelease = staged.Version != installed.Version;
        try
        {
            Identities.RenewAtUpgrade(context, toAnotherRelease);
        }
        catch (Exception failure) when (failure is InvalidOperationException or IOException or UnauthorizedAccessException or CryptographicException)
        {
            output.Line($"A key and certificate could not be made: {failure.Message}");
            SelectAgain("The upgrade");
            return false;
        }

        if (!toAnotherRelease)
        {
            return await BringInLineAsync(context, staged.Version, patience, cancellationToken);
        }

        // A job whose definition this release changed is loaded again, because launchd reads a definition, and
        // makes the sockets it holds for a job, only when the job is loaded. One whose definition is as it was
        // is restarted, and launchd goes on holding its port all the while.
        var unloaded = new HashSet<string>(StringComparer.Ordinal);
        output.Line($"Restarting the daemon and the web gateway on release {staged.Version}.");
        foreach (var service in new[] { Service.Daemon(context), Service.WebGateway(context) })
        {
            var changed = !Read(system, service.Definition).AsSpan().SequenceEqual(definitions[service.Label]);
            var started = changed ? await Services.LoadAgainAsync(context, service, patience, cancellationToken, unloaded) : system.RestartJob(service.Label);
            var up = started.Succeeded ? await Services.WaitAsync(context, service, patience, cancellationToken) : ServiceAnswer.NotUp($"launchd refused the job: {started.Error.Trim()}");
            if (up.IsUp)
            {
                continue;
            }

            output.Line(service.IsTheDaemon(context)
                ? $"The daemon did not answer on release {staged.Version}. See {layout.DaemonLog}. Going back to {installed.Version}."
                : $"The web gateway did not serve the dashboard on release {staged.Version}. See {layout.WebLog}. Going back to {installed.Version}.");
            Services.SayNotUp(context, service, up);
            Rollback(context, patience, unloaded);
            return false;
        }

        output.Line($"The daemon and the web gateway run release {staged.Version}. The engine was not touched.");

        // Only now, with this release up. Had it not come up, the release gone back to would still have its store.
        FormerStore.Remove(context);
        return true;
    }

    // The release that is installed was offered again. Nothing is restarted for that. But what runs has to be
    // what is on disk: a program that does not answer with the key of its certificate, because a new one was
    // made a moment ago or because its job was never loaded from the definition that is there, has its job
    // loaded again. This is also how a certificate that is about to run out is renewed.
    private static async Task<bool> BringInLineAsync(InstallContext context, string version, CutoverPatience patience, CancellationToken cancellationToken)
    {
        var output = context.Output;
        var loaded = new List<string>();
        foreach (var service in new[] { Service.Daemon(context), Service.WebGateway(context) })
        {
            var asked = await Services.AskAsync(context, service, cancellationToken);
            if (asked.IsUp)
            {
                continue;
            }

            output.Line($"The {service.Name} does not answer as what is installed: {asked.Saw}. Loading its job again.");
            var started = await Services.LoadAgainAsync(context, service, patience, cancellationToken);
            var up = started.Succeeded ? await Services.WaitAsync(context, service, patience, cancellationToken) : ServiceAnswer.NotUp($"launchd refused the job: {started.Error.Trim()}");
            if (!up.IsUp)
            {
                output.Line($"The {service.Name} did not come up. Nothing else was changed, and no release was gone back to: it is the same release.");
                Services.SayNotUp(context, service, up);
                output.Line("Run 'upgrade' again once the cause is fixed.");
                return false;
            }

            loaded.Add(service.Name);
        }

        output.Line(loaded.Count == 0
            ? $"Release {version} is the one already installed. Nothing was restarted."
            : $"Release {version} is the one already installed. Loaded again, and up: the {string.Join(" and the ", loaded)}.");
        FormerStore.Remove(context);
        return true;
    }

    /// <summary>
    /// Whether an installed release is one that can be upgraded in place: its name is a version, and that version
    /// is not older than <see cref="Layout.OldestUpgradable"/>. A name that cannot be compared is not upgraded.
    /// </summary>
    internal static bool CanBeUpgraded(string version) =>
        ReleaseOrder.Numbered(version) is { } installed && installed >= ReleaseOrder.Numbered(Layout.OldestUpgradable);

    /// <summary>Selects the release that was installed before the current one and restarts the daemon and the web gateway on it.</summary>
    public static bool Rollback(InstallContext context) => Rollback(context, CutoverPatience.Default);

    /// <summary>
    /// The same, with how long to wait for launchd. A release goes back together with what it is started
    /// with: its job definitions and its command are put back, and a job whose definition changed by that is
    /// loaded again.
    /// </summary>
    public static bool Rollback(InstallContext context, CutoverPatience patience) => Rollback(context, patience, new HashSet<string>());

    private static bool Rollback(InstallContext context, CutoverPatience patience, ISet<string> unloaded)
    {
        var (system, layout, output) = (context.System, context.Layout, context.Output);
        if (context.ReadRecord() is not { PreviousVersion: { } previous } record
            || system.Stat(layout.ReleaseDirectory(previous)).Kind != PathKind.Directory)
        {
            output.Line("There is no earlier release to go back to.");
            return false;
        }

        if (!HasPrograms(context, previous))
        {
            output.Line($"Release {previous} is laid out differently from this one and cannot be gone back to with this installer. Nothing was changed.");
            return false;
        }

        // A release's programs are not started on another release's job definitions by guessing that they
        // suit it: one that binds its own ports does not start under a definition that has launchd hold them.
        if (!KeptDefinitions.Has(context, previous))
        {
            output.Line($"Nothing is kept of what release {previous} was started with ({layout.KeptDefinitionsOf(previous)} is not there), so this installer cannot start it as it was started.");
            output.Line($"Nothing was changed. To run release {previous}, remove this installation with 'uninstall', which keeps your configuration, and install it from its own folder.");
            return false;
        }

        IReadOnlyList<string> replaced;
        try
        {
            // What this release is started with is kept in turn, so that going back can itself be gone back on.
            KeptDefinitions.Keep(context, record.Version);
            replaced = KeptDefinitions.PutBack(context, previous);
        }
        catch (Exception failure) when (failure is InvalidOperationException or IOException or UnauthorizedAccessException)
        {
            output.Line($"What release {previous} was started with could not be put back: {failure.Message}");
            if (KeptDefinitions.Has(context, record.Version))
            {
                KeptDefinitions.PutBack(context, record.Version);
            }

            output.Line($"Release {record.Version} stays selected, with its own job definitions. Nothing was restarted.");
            return false;
        }

        system.ReplaceLink(layout.CurrentRelease, Path.Combine("releases", previous));
        system.WriteFile(
            layout.InstallRecord,
            (record with { Version = previous, PreviousVersion = record.Version }).ToJson(),
            Layout.Root,
            Layout.Wheel,
            644);
        KeptDefinitions.Forget(context, previous);

        var restarted = true;
        // SECURITY INVARIANT: automatic rollback also loads every job the upgrade unloaded, using the
        // restored earlier definition. A failed replacement load never leaves that job silently down.
        foreach (var service in new[] { Service.Daemon(context), Service.WebGateway(context) }
            .Where(service => system.JobIsLoaded(service.Label) || unloaded.Contains(service.Label)))
        {
            var started = !system.JobIsLoaded(service.Label) || replaced.Contains(service.Definition)
                ? Services.LoadAgainAsync(context, service, patience, CancellationToken.None).GetAwaiter().GetResult()
                : system.RestartJob(service.Label);
            if (!started.Succeeded)
            {
                output.Line($"launchd did not start the {service.Name} again on release {previous}: {started.Error.Trim()}");
                restarted = false;
            }
        }

        if (replaced.Count > 0)
        {
            output.Line($"Put back, as release {previous} was started with them: {string.Join(", ", replaced)}.");
        }

        // The identities are left where they are. A release from before them does not look at them, and a
        // later upgrade serves with the dashboard's again, so an account's trust in it is not lost by going back.
        if (system.Stat(layout.DaemonPlist).Kind == PathKind.File
            && system.Stat(layout.IdentityDirectory).Exists
            && !System.Text.Encoding.UTF8.GetString(system.ReadFile(layout.DaemonPlist)).Contains(layout.DaemonCertificate, StringComparison.Ordinal))
        {
            output.Line($"Release {previous} serves without the keys and certificates in {layout.IdentityDirectory}. They are left as they are: a later 'upgrade' uses the dashboard's again,");
            output.Line("so an account that trusts it does not have to trust another. Check this installation with the installer in that release's own folder.");

            // A release from before the identities is also from before this store. Its own was deleted when
            // this release came up, so it starts an empty one; this release's store is left for coming back.
            if (FormerStore.Found(context).Count == 0)
            {
                output.Line($"Release {previous} keeps a store of its own, and none is there: one that was, was deleted when the release gone back from came up.");
                output.Line($"Release {previous} starts an empty one. Issue its tokens again.");
                output.Line("The store of the release gone back from is left as it is, and a later 'upgrade' uses it again.");
            }
        }

        output.Line(restarted
            ? $"The daemon and the web gateway now run release {previous}. The engine was not touched."
            : $"Release {previous} is selected. The engine was not touched.");
        return restarted;
    }

    /// <summary>Stops and removes the jobs. Data and configuration stay unless a purge is asked for.</summary>
    public static bool Uninstall(InstallContext context, bool purge, CutoverPatience? patience = null)
    {
        var (system, layout, output) = (context.System, context.Layout, context.Output);
        var record = context.ReadRecord();
        patience ??= CutoverPatience.Default;

        // SECURITY INVARIANT: the installer never reads or changes an account's trust settings, in any command.
        // Whether an account trusts the dashboard's certificate is that account's own, so it is said, before
        // anything is removed, that such trust outlasts this, with the word that takes it away.
        if (system.Stat(layout.DashboardCertificate).Exists || system.Stat(layout.PreviousDashboardCertificate).Exists)
        {
            output.Line(purge
                ? "An account that trusted the dashboard's certificate trusts it still when this is done. The installer never reads or changes an account's"
                : "The dashboard's key and certificate are kept with the rest, so an account that trusted the certificate trusts it still. The installer never");
            output.Line(purge
                ? $"trust settings, and it is about to remove the certificate. Each such account takes its trust away first, as itself: {Layout.UntrustWord}"
                : $"reads or changes an account's trust settings. The word that takes that trust away is back when SwitchBoard is installed again: {Layout.UntrustWord}");
            if (purge)
            {
                output.Line($"What is left otherwise is a trust for the one name {CertificateScope.DashboardName}, for a certificate whose key is deleted here.");
            }
        }

        // What this release is started with is kept before it is removed: installing a newer release later, and
        // then going back, puts it back.
        if (!purge && record is not null)
        {
            try
            {
                KeptDefinitions.Keep(context, record.Version);
            }
            catch (Exception failure) when (failure is InvalidOperationException or IOException or UnauthorizedAccessException)
            {
                output.Line($"What release {record.Version} is started with was not kept: {failure.Message}");
            }
        }

        foreach (var label in new[] { layout.WebLabel, layout.DaemonLabel, layout.EngineLabel })
        {
            if (system.JobIsLoaded(label))
            {
                output.Line($"Stopping {label}.");
                system.BootOutJob(label);
            }
        }

        foreach (var path in new[] { layout.WebPlist, layout.DaemonPlist, layout.EnginePlist, layout.Wrapper })
        {
            if (system.Stat(path).Exists)
            {
                system.Delete(path);
                output.Line($"Removed {path}.");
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
                output.Line($"There is no installation record beneath {layout.Prefix}, so nothing there is known to be SwitchBoard's. Nothing more was removed.");
                return false;
            }

            // SECURITY INVARIANT: nothing is deleted while a process of either account still runs. The daemon's
            // account owns a directory that root is about to empty, and whoever runs as it could put a link in
            // the way while that happens. The jobs were told to stop above; that their processes are gone is
            // seen here, not assumed, and what cannot be seen counts as still running. The deletion itself
            // follows no link either way.
            string[] accounts = [context.Settings.WebAccount, context.Settings.ServiceAccount];
            if (ProcessesLeft(context, accounts, patience) is { } left)
            {
                output.Line($"{left} Nothing of an account is deleted while a process of it runs: it could put a link in the way of the deletion.");
                output.Line("The jobs and the command were removed. The data, the configuration, the releases, the logs, and the accounts are as they were.");
                output.Line("Stop what still runs, and run 'uninstall --purge' again.");
                return false;
            }

            // The keys go here, with their certificates and with the directories a Mac kept them in while the
            // programs ran. Some of this belongs to the two accounts; that no process of either is left was
            // seen above.
            var installed = new[]
            {
                layout.CurrentRelease, layout.Releases, Path.GetDirectoryName(layout.EngineVersions)!, layout.ConfigDirectory, layout.EngineHome,
                layout.RunDirectory, layout.IdentityDirectory, layout.DataDirectory, layout.StateDirectory, layout.EngineLog, layout.DaemonLog, layout.WebLog,
                layout.DaemonLogDirectory, layout.WebLogDirectory,
            };

            try
            {
                foreach (var path in installed.Where(path => system.Stat(path).Exists))
                {
                    system.Delete(path);
                    output.Line($"Removed {path}.");
                }

                foreach (var directory in new[] { layout.Prefix, layout.LogDirectory })
                {
                    if (system.Stat(directory).Kind == PathKind.Directory && system.ListDirectory(directory).Count == 0)
                    {
                        system.Delete(directory);
                        output.Line($"Removed {directory}.");
                    }
                    else if (system.Stat(directory).Exists)
                    {
                        output.Line($"Kept {directory}: it holds something SwitchBoard did not put there.");
                    }
                }
            }
            catch (Exception failure) when (failure is IOException or UnauthorizedAccessException)
            {
                output.Line($"{failure.Message} Nothing more was removed, and both accounts were kept. Run 'uninstall --purge' again once that is put right.");
                return false;
            }

            foreach (var account in accounts)
            {
                system.DeleteAccountAndGroup(account);
                output.Line($"Removed the account {account}.");
            }
        }
        else
        {
            output.Line($"Kept {layout.Prefix}: the database, the adopted configuration, the installed releases, and the keys and certificates.");
        }

        output.Line(record switch
        {
            // Staged but never taken over: the engine that was started by hand was never stopped for good.
            null or { EngineTakenOverAt: null } => "The takeover never happened, so the engine you start yourself was not touched. "
                + "If a takeover was tried and undone, that engine was stopped then, and is yours to start again.",
            { AdoptedEngineProgram: { } program, AdoptedEngineHome: { } home } => $"No engine is running now. Start yours as before, for example: sudo {program} -d \"{home}\"",
            _ => "No engine is running now. Start yours the way you did before.",
        });
        return true;
    }

    // Waits for the processes of the accounts to end, and says which are left. Null when none is.
    private static string? ProcessesLeft(InstallContext context, IReadOnlyList<string> accounts, CutoverPatience patience)
    {
        string? left = null;
        try
        {
            Cutover.WaitAsync(() => Task.FromResult((left = Running()) is null), patience.Shutdown, patience.Poll, CancellationToken.None).GetAwaiter().GetResult();
        }
        catch (InvalidOperationException unseen)
        {
            return $"{unseen.Message} What cannot be seen to have stopped counts as running.";
        }

        return left;

        string? Running()
        {
            var running = accounts
                .Select(account => (Account: account, Processes: context.System.ProcessesOf(account)))
                .Where(found => found.Processes.Count > 0)
                .Select(found => $"{found.Account} (process {string.Join(", ", found.Processes)})")
                .ToList();
            return running.Count == 0 ? null : $"Something still runs as {string.Join(" and as ", running)}.";
        }
    }

    // The job definitions name the programs of a release by their place in it. A release that keeps them
    // elsewhere cannot be switched to or from by moving a link: its services would be started on files that are
    // not there.
    private static bool HasPrograms(InstallContext context, string version) =>
        new[] { Layout.DaemonProgram, Layout.CliProgram, Layout.WebProgram }
            .All(program => context.System.Stat(Path.Combine(context.Layout.ReleaseDirectory(version), program)).Kind == PathKind.File);

    private static bool Report(IOutput output, string claim, bool holds)
    {
        output.Outcome(holds ? "ok" : "FAILED", holds ? Tone.Good : Tone.Bad, claim);
        return holds;
    }

    private static async Task<bool> ReportAsync(InstallContext context, Service service, string claim, CancellationToken cancellationToken)
    {
        var asked = await Services.AskAsync(context, service, cancellationToken);
        if (asked.IsUp)
        {
            context.Output.Outcome("ok", Tone.Good, claim);
        }
        else
        {
            context.Output.Outcome("FAILED", Tone.Bad, claim, $"{asked.Saw}.", $"The check: {service.Check}, accepted only from the key of {service.Certificate}.");
        }

        return asked.IsUp;
    }

    private static byte[] Read(ISystem system, string path) => system.Stat(path).Kind == PathKind.File ? system.ReadFile(path) : [];
}
