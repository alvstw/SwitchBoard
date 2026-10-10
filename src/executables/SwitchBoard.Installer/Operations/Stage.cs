using SwitchBoard.Installer.Engine;
using SwitchBoard.Installer.Launchd;
using SwitchBoard.Installer.Steps;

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
            new RuntimeStep(),
            new BundleStep(),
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
            new DirectoryStep(layout.DataDirectory, account, account, 700, "the daemon's database, service account only"),
            new DirectoryStep(layout.StateDirectory, Layout.Root, Layout.Wheel, 755, "installation record"),
            new DirectoryStep(layout.LogDirectory, Layout.Root, Layout.Wheel, 755, "logs"),
            new EmptyFileStep(layout.EngineLog, Layout.Root, Layout.Admin, 640),
            new EmptyFileStep(layout.DaemonLog, account, Layout.Admin, 640),
            new EmptyFileStep(layout.WebLog, webAccount, Layout.Admin, 640),

            new ReleaseStep(),
            new EngineBinaryStep(),
            new LinkStep(layout.CurrentEngine, installing => installing.EngineVersionName is { } name ? Path.Combine("versions", name) : null, "engine binary"),
            new EngineConfigStep(),
            new BaselineStep(),
            new EngineConfigValidationStep(),

            new SystemDirectoryStep(context.Settings.LaunchDaemonsDirectory, "launchd jobs"),
            new SystemDirectoryStep(Path.GetDirectoryName(layout.Wrapper)!, "operator command"),
            new FileStep(layout.EnginePlist, installing => JobTemplates.EnginePlist(installing.Settings), Layout.Root, Layout.Wheel, 644, "engine job"),
            new FileStep(layout.DaemonPlist, installing => JobTemplates.DaemonPlist(installing.Settings, FormerControllerPort(installing)), Layout.Root, Layout.Wheel, 644, "daemon job"),
            new FileStep(layout.WebPlist, installing => JobTemplates.WebPlist(installing.Settings), Layout.Root, Layout.Wheel, 644, "web gateway job"),
            new FileStep(layout.Wrapper, installing => JobTemplates.Wrapper(installing.Settings), Layout.Root, Layout.Wheel, 755, "operator command"),
            new LinkStep(layout.CurrentRelease, installing => installing.Manifest is { } manifest ? Path.Combine("releases", manifest.Version) : null, "release"),
            new RecordStep(),
        ];
    }

    /// <summary>Shows what staging would do. Changes nothing. False when something stands in the way.</summary>
    public static bool Plan(InstallContext context) => Inspect(context).All(state => state is not StepState.Blocked);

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
                        context.Output.WriteLine($"    This step failed: {failure.Message}");
                        return false;
                    }

                    // A step that says it is done must be able to see that it is.
                    if (step.Check(context) is not StepState.Satisfied and var after)
                    {
                        context.Output.WriteLine($"    This step did not take effect: {Describe(after)}");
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
        var mark = state switch
        {
            StepState.Satisfied => "ok     ",
            StepState.Needed => "change ",
            _ => "BLOCKED",
        };
        context.Output.WriteLine($"  {mark} {step.Title}");
        if (state is not StepState.Satisfied)
        {
            context.Output.WriteLine($"          {Describe(state)}");
        }
    }

    private static string Describe(StepState state) => state switch
    {
        StepState.Needed needed => needed.Change,
        StepState.Blocked blocked => blocked.Reason,
        _ => "nothing to do",
    };
}
