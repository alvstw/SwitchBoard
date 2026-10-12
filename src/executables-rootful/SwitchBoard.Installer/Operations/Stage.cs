using SwitchBoard.Installer.Engine;
using SwitchBoard.Installer.Launchd;
using SwitchBoard.Installer.Steps;
using SwitchBoard.Output;

namespace SwitchBoard.Installer.Operations;

/// <summary>
/// Everything an installation puts on disk, in order, without touching what is running. After staging, the
/// machine holds a complete installation that nothing uses yet; the takeover is a separate, deliberate step.
/// </summary>
public static class Stage
{
    public static IReadOnlyList<IStep> Steps(InstallContext context)
    {
        var layout = context.Layout;
        var account = context.Settings.ServiceAccount;
        var webAccount = context.Settings.WebAccount;

        return
        [
            new PrivilegeStep(),
            new SettingsStep(),

            // Before anything from those locations is run or anything is written beneath them.
            new SafeLocationStep(),
            new BundleStep(),
            new ReleaseOrderStep(),
            new ControllerAddressStep(),
            new ServiceAccountStep(account, "the daemon runs as it"),
            new ServiceAccountStep(webAccount, "the web gateway runs as it"),

            new DirectoryStep(layout.Prefix, Layout.Root, Layout.Wheel, 755, "installation root"),
            new DirectoryStep(layout.Releases, Layout.Root, Layout.Wheel, 755, "releases"),
            new DirectoryStep(Path.GetDirectoryName(layout.EngineVersions)!, Layout.Root, Layout.Wheel, 755, "engine"),
            new DirectoryStep(layout.EngineVersions, Layout.Root, Layout.Wheel, 755, "engine binaries"),
            new DirectoryStep(layout.ConfigDirectory, Layout.Root, Layout.Wheel, 700, "configuration, root only"),
            new DirectoryStep(layout.EngineConfigDirectory, Layout.Root, Layout.Wheel, 700, "engine configuration, root only"),
            new DirectoryStep(layout.EngineHome, Layout.Root, Layout.Wheel, 700, "the engine's own state, root only"),
            new DirectoryStep(layout.RunDirectory, Layout.Root, Layout.Wheel, 755, "sockets"),

            // SECURITY INVARIANT: root alone can write the socket's directory; the service account may only
            // enter it. The engine sets the socket's mode by path after binding it, so whoever could write this
            // directory could aim that at another file.
            new DirectoryStep(layout.EngineRunDirectory, Layout.Root, account, 750, "controller socket, entered only by the service account"),

            // SECURITY INVARIANT: the directory a Mac keeps a served key in is its program's account's alone,
            // and has the one name the program takes it under. What is above it is root's, so the account can
            // empty that directory and can neither rename it nor put another in its place.
            new DirectoryStep(layout.DaemonRunDirectory, Layout.Root, account, 750, "what the daemon needs only while it runs, entered only by the service account"),
            new DirectoryStep(layout.DaemonKeyScratch, account, account, 700, "where this Mac keeps the daemon's key while the daemon runs, service account only"),
            new DirectoryStep(layout.WebRunDirectory, Layout.Root, webAccount, 750, "what the web gateway needs only while it runs, entered only by the web account"),
            new DirectoryStep(layout.WebKeyScratch, webAccount, webAccount, 700, "where this Mac keeps the web gateway's key while the web gateway runs, web account only"),
            new DirectoryStep(layout.DataDirectory, account, account, 700, "the daemon's database, service account only"),
            new DirectoryStep(layout.StateDirectory, Layout.Root, Layout.Wheel, 755, "installation record"),

            // SECURITY INVARIANT: a key is in a directory that root alone can write and that only its
            // program's own group can enter. The two programs have different groups, so neither can reach
            // the other's key, and no person's account can reach either.
            new DirectoryStep(layout.IdentityDirectory, Layout.Root, Layout.Wheel, 755, "the certificates the daemon and the web gateway serve with"),
            new DirectoryStep(layout.DaemonKeyDirectory, Layout.Root, account, 750, "the daemon's key, entered only by the service account"),
            new DirectoryStep(layout.DashboardKeyDirectory, Layout.Root, webAccount, 750, "the web gateway's key, entered only by the web account"),
            new DirectoryStep(layout.LogDirectory, Layout.Root, Layout.Wheel, 755, "logs"),
            new EmptyFileStep(layout.EngineLog, Layout.Root, Layout.Admin, 640),
            new EmptyFileStep(layout.DaemonLog, account, Layout.Admin, 640),
            new EmptyFileStep(layout.WebLog, webAccount, Layout.Admin, 640),

            // Each program rolls and caps a log of its own here. launchd's files beside them, above, take only
            // what a program says before it can log.
            new DirectoryStep(layout.DaemonLogDirectory, account, Layout.Admin, 750, "the daemon's own log, which it rolls and caps"),
            new DirectoryStep(layout.WebLogDirectory, webAccount, Layout.Admin, 750, "the web gateway's own log, which it rolls and caps"),

            new ReleaseStep(),
            new EngineBinaryStep(),
            new LinkStep(layout.CurrentEngine, installing => installing.EngineVersionName is { } name ? Path.Combine("versions", name) : null, "engine binary"),
            new EngineConfigStep(),
            new BaselineStep(),
            new EngineConfigValidationStep(),

            // What a job definition names is made before the definition is written.
            new IdentityStep(Identity.OfDaemon(context)),
            new IdentityStep(Identity.OfDashboard(context)),

            new SystemDirectoryStep(context.Settings.LaunchDaemonsDirectory, "launchd jobs"),
            new SystemDirectoryStep(Path.GetDirectoryName(layout.Wrapper)!, "operator command"),

            // Before the definitions of this release replace the ones the installed release is started with.
            new KeptDefinitionsStep(),
            new FileStep(layout.EnginePlist, installing => JobTemplates.EnginePlist(installing.Settings), Layout.Root, Layout.Wheel, 644, "engine job"),
            new FileStep(layout.DaemonPlist, installing => JobTemplates.DaemonPlist(installing.Settings, FormerControllerPort(installing)), Layout.Root, Layout.Wheel, 644, "daemon job"),
            new FileStep(layout.WebPlist, installing => JobTemplates.WebPlist(installing.Settings), Layout.Root, Layout.Wheel, 644, "web gateway job"),
            new FileStep(layout.Wrapper, installing => JobTemplates.Wrapper(installing.Settings), Layout.Root, Layout.Wheel, 755, "operator command"),
            new LinkStep(layout.CurrentRelease, installing => installing.Manifest is { } manifest ? Path.Combine("releases", manifest.Version) : null, "release"),
            new RecordStep(),

            // After the record: it no longer names a release that is deleted here.
            new RetainedReleasesStep(),
            new RetainedDefinitionsStep(),
        ];
    }

    /// <summary>Shows what staging would do. Changes nothing. False when something stands in the way.</summary>
    public static bool Plan(InstallContext context)
    {
        var acceptable = Inspect(context).All(state => state is not StepState.Blocked);
        SayWhatTheStepsDoNotShow(context);
        return acceptable;
    }

    // What is shown before anything is done is everything, and some of it is no step of staging: what an
    // upgrade makes again, and what an account has to do for itself because the installer never does it.
    private static void SayWhatTheStepsDoNotShow(InstallContext context)
    {
        var (layout, output) = (context.Layout, context.Output);
        output.Line("Beyond these steps:");

        if (context.ReadRecord() is { CutOverAt: not null } installed)
        {
            if (context.Manifest is { } offered && offered.Version != installed.Version)
            {
                output.Line($"  'upgrade' to release {offered.Version} also makes the daemon's key and certificate again, as with every release, and loads again the job of a program whose definition changed.");
            }

            if (Identities.Lapsing(context, Identity.OfDashboard(context)) is { } lapse)
            {
                output.Line($"  'upgrade' also makes the dashboard's key and certificate again: its certificate {lapse}. An account that trusts the old one has to trust the new one.");
            }
        }

        FormerStore.SayWhatAnUpgradeDoes(context);
        output.Line($"  The dashboard is served at {layout.DashboardAddress}. A browser accepts it once the account that opens it has run, as itself: {Layout.TrustWord}");
        output.Line("  The installer never reads or changes an account's trust settings. 'uninstall --purge' removes the dashboard's certificate, and an account that");
        output.Line($"  trusted it trusts it still. Before that, each such account runs: {Layout.UntrustWord}");
    }

    /// <summary>Reports every step's state as the machine is now. Changes nothing.</summary>
    public static IReadOnlyList<StepState> Inspect(InstallContext context)
    {
        var states = new List<StepState>();
        foreach (var step in Steps(context))
        {
            var state = step.Check(context);
            Report(context, step, state);
            states.Add(state);
        }

        return states;
    }

    /// <summary>Makes every step true, in order, stopping at the first that cannot be.</summary>
    public static bool Apply(InstallContext context)
    {
        foreach (var step in Steps(context))
        {
            var state = step.Check(context);
            Report(context, step, state);
            switch (state)
            {
                case StepState.Blocked:
                    return false;
                case StepState.Needed:
                    try
                    {
                        step.Apply(context);
                    }
                    catch (Exception failure) when (failure is InvalidOperationException or IOException or UnauthorizedAccessException)
                    {
                        context.Output.Line($"    This step failed: {failure.Message}");
                        return false;
                    }

                    // A step that says it is done must be able to see that it is.
                    if (step.Check(context) is not StepState.Satisfied and var after)
                    {
                        context.Output.Line($"    This step did not take effect: {Describe(after)}");
                        return false;
                    }

                    break;
            }
        }

        return true;
    }

    /// <summary>The loopback port the daemon keeps watching: where the engine's controller used to be.</summary>
    internal static int FormerControllerPort(InstallContext context) =>
        context.FormerTcpController is { } address && HttpEngineController.PortOf(address) is { } port
            ? port
            : context.Settings.EngineUiPort;

    private static void Report(InstallContext context, IStep step, StepState state)
    {
        var (word, tone) = state switch
        {
            StepState.Satisfied => ("ok", Tone.Good),
            StepState.Needed => ("change", Tone.Caution),
            _ => ("BLOCKED", Tone.Bad),
        };

        if (state is StepState.Satisfied)
        {
            context.Output.Outcome(word, tone, step.Title);
        }
        else
        {
            context.Output.Outcome(word, tone, step.Title, Describe(state));
        }
    }

    private static string Describe(StepState state) => state switch
    {
        StepState.Needed needed => needed.Change,
        StepState.Blocked blocked => blocked.Reason,
        _ => "nothing to do",
    };
}
