using System.CommandLine;
using SwitchBoard.Installer;
using SwitchBoard.Output;
using SwitchBoard.Installer.Engine;
using SwitchBoard.Installer.Hosting;
using SwitchBoard.Installer.Operations;

return await InstallerCli.RunAsync(args, Console.Out, Console.Error);

/// <summary>Command line of the installer. See local/design/installation.md.</summary>
public static class InstallerCli
{
    public static Task<int> RunAsync(string[] args, TextWriter output, TextWriter error) =>
        Create().Parse(args).InvokeAsync(new InvocationConfiguration { Output = output, Error = error });

    public static RootCommand Create()
    {
        var defaults = new InstallSettings();
        var bundle = new Option<string>("--bundle") { Description = "The release folder to install from. Defaults to the one this installer is in.", Recursive = true };
        var prefix = new Option<string>("--prefix") { Description = "Where SwitchBoard is installed.", DefaultValueFactory = _ => defaults.Prefix, Recursive = true };
        var labelPrefix = new Option<string>("--label-prefix") { Description = "Prefix of the launchd job labels.", DefaultValueFactory = _ => defaults.LabelPrefix, Recursive = true };
        var account = new Option<string>("--service-account") { Description = "Role account the daemon runs as.", DefaultValueFactory = _ => defaults.ServiceAccount, Recursive = true };
        var webAccount = new Option<string>("--web-account") { Description = "Role account the web gateway runs as.", DefaultValueFactory = _ => defaults.WebAccount, Recursive = true };
        var webPort = new Option<int>("--web-port") { Description = "Loopback port on which the dashboard is served.", DefaultValueFactory = _ => defaults.WebPort, Recursive = true };
        var apiPort = new Option<int>("--api-port") { Description = "Loopback port of the API.", DefaultValueFactory = _ => defaults.ApiPort, Recursive = true };
        var engineUiPort = new Option<int>("--engine-ui-port") { Description = "Loopback port on which the engine's own web UI can be opened.", DefaultValueFactory = _ => defaults.EngineUiPort, Recursive = true };
        var engineBinary = new Option<string?>("--engine-binary") { Description = "Engine binary to adopt: the file itself, with no link on the way to it. Defaults to the file that the engine root runs is running.", Recursive = true };
        var engineHome = new Option<string?>("--engine-home") { Description = "Engine home directory to adopt, with no link on the way to it. Defaults to that of the engine root runs.", Recursive = true };
        var sandbox = new Option<string?>("--sandbox-root") { Description = "Rehearse beneath this directory. Nothing privileged is done and nothing real is installed.", Recursive = true };

        InstallContext Context(ParseResult parse)
        {
            var settings = new InstallSettings
            {
                BundleDirectory = Path.GetFullPath(parse.GetValue(bundle) ?? DefaultBundleDirectory()),
                Prefix = parse.GetValue(prefix)!,
                LabelPrefix = parse.GetValue(labelPrefix)!,
                ServiceAccount = parse.GetValue(account)!,
                WebAccount = parse.GetValue(webAccount)!,
                WebPort = parse.GetValue(webPort),
                ApiPort = parse.GetValue(apiPort),
                EngineUiPort = parse.GetValue(engineUiPort),
                EngineBinary = parse.GetValue(engineBinary) is { } binary ? Path.GetFullPath(binary) : null,
                EngineHome = parse.GetValue(engineHome) is { } home ? Path.GetFullPath(home) : null,
                SandboxRoot = parse.GetValue(sandbox) is { } root ? Path.GetFullPath(root) : null,
            };

            // SECURITY INVARIANT: a program that runs as root writes plain text only, through the output library
            // every program shares. It carries no terminal library.
            var output = new PlainOutput(parse.InvocationConfiguration.Output);
            if (settings.SandboxRoot is not null)
            {
                output.Line($"REHEARSAL beneath {settings.SandboxRoot}: nothing privileged is done and nothing real is installed.");
            }

            return new InstallContext(settings, new MacSystem(settings.SandboxRoot), new HttpEngineController(), output, TimeProvider.System);
        }

        var root = new RootCommand("Installs SwitchBoard so that the engine, the daemon, and the dashboard's web gateway start at boot. Run 'plan' first; it changes nothing.");
        foreach (var option in new Option[] { bundle, prefix, labelPrefix, account, webAccount, apiPort, webPort, engineUiPort, engineBinary, engineHome, sandbox })
        {
            root.Options.Add(option);
        }

        var plan = new Command("plan", "Show what 'stage' would do, and what 'upgrade' and 'uninstall' do beyond that. Changes nothing.");
        plan.SetAction(parse => Stage.Plan(Context(parse)) ? 0 : 1);

        var stage = new Command("stage", "Install everything on disk without touching what is running.");
        stage.SetAction(parse =>
        {
            var context = Context(parse);
            if (!Stage.Apply(context))
            {
                return 1;
            }

            context.Output.Line(context.ReadRecord()?.CutOverAt is null
                ? "Staged. Nothing that is running was touched. When ready, run 'cutover'."
                : "Staged. Nothing that is running was touched: the daemon keeps running the release it was started on. To switch releases, use 'upgrade'.");
            return 0;
        });

        var upgrade = new Command("upgrade", $"Install this bundle's release beside the running one and restart the daemon and the web gateway on it, with a new key for the daemon. The engine is not touched. For an installation of release {Layout.OldestUpgradable} or later, and never to an older release than the one installed. With the release that is installed, it renews a certificate that is about to run out.");
        upgrade.SetAction(async (parse, cancellationToken) =>
        {
            var context = Context(parse);
            if (context.System.IsPrivileged && !Environment.IsPrivilegedProcess)
            {
                context.Output.Line("This needs root. Run it with sudo from an administrator account.");
                return 1;
            }

            return await Maintenance.UpgradeAsync(context, cancellationToken) ? 0 : 1;
        });

        var acceptWithoutBaseline = new Option<bool>("--accept-without-baseline") { Description = "Take over even though the old engine's settings could not be recorded for comparison." };
        var cutover = new Command("cutover", "Stop the hand-started engine and start the installed engine, the daemon, and the web gateway. Interrupts the network for a few seconds.");
        cutover.Options.Add(acceptWithoutBaseline);
        cutover.SetAction(async (parse, cancellationToken) =>
        {
            var context = Context(parse);
            if (context.System.IsPrivileged && !Environment.IsPrivilegedProcess)
            {
                context.Output.Line("This needs root. Run it with sudo from an administrator account.");
                return 1;
            }

            if (!context.System.IsPrivileged)
            {
                // A rehearsal starts and stops nothing, here as everywhere. What it waits for is real, so the
                // takeover can be tried from end to end by whoever stands in for launchd.
                context.Output.Line("In a rehearsal nothing starts the jobs. Start each one as its job definition says when it is named below,");
                context.Output.Line("or the takeover waits and then says that it did not come up. No engine on this machine is stopped.");
            }

            return await Cutover.RunAsync(context, parse.GetValue(acceptWithoutBaseline), cancellationToken) ? 0 : 1;
        });

        var verify = new Command("verify", "Check an installed system, on disk and as it runs. The daemon and the web gateway are accepted only by the keys made for them. Changes nothing.");
        verify.SetAction(async (parse, cancellationToken) => await Maintenance.VerifyAsync(Context(parse), cancellationToken) ? 0 : 1);

        var rollback = new Command("rollback", "Go back to the release that was installed before the current one, with the job definitions it was started with. Nothing older is kept.");
        rollback.SetAction(parse => RequireRoot(Context(parse), Maintenance.Rollback));

        var purge = new Option<bool>("--purge") { Description = "Also remove the database, the adopted configuration, the keys and certificates, the logs, and the two accounts." };
        var uninstall = new Command("uninstall", "Stop and remove the jobs. Keeps data and configuration unless --purge is given.");
        uninstall.Options.Add(purge);
        uninstall.SetAction(parse => RequireRoot(Context(parse), context => Maintenance.Uninstall(context, parse.GetValue(purge))));

        foreach (var command in new[] { plan, stage, cutover, verify, upgrade, rollback, uninstall })
        {
            root.Subcommands.Add(command);
        }

        return root;
    }

    private static int RequireRoot(InstallContext context, Func<InstallContext, bool> operation)
    {
        if (context.System.IsPrivileged && !Environment.IsPrivilegedProcess)
        {
            context.Output.Line("This needs root. Run it with sudo from an administrator account.");
            return 1;
        }

        return operation(context) ? 0 : 1;
    }

    // The installer ships in the release's "installer" directory, so the release is the directory above it.
    private static string DefaultBundleDirectory() =>
        Path.GetDirectoryName(AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar)) ?? AppContext.BaseDirectory;
}
