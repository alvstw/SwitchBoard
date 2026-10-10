using System.CommandLine;
using SwitchBoard.Installer;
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
        var dotnetRoot = new Option<string>("--dotnet-root") { Description = "Root-owned .NET installation the daemon runs on.", DefaultValueFactory = _ => defaults.DotnetRoot, Recursive = true };
        var engineBinary = new Option<string?>("--engine-binary") { Description = "Engine binary to adopt. Defaults to the engine that is running.", Recursive = true };
        var engineHome = new Option<string?>("--engine-home") { Description = "Engine home directory to adopt. Defaults to the running engine's.", Recursive = true };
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
                DotnetRoot = parse.GetValue(dotnetRoot)!,
                EngineBinary = parse.GetValue(engineBinary) is { } binary ? Path.GetFullPath(binary) : null,
                EngineHome = parse.GetValue(engineHome) is { } home ? Path.GetFullPath(home) : null,
                SandboxRoot = parse.GetValue(sandbox) is { } root ? Path.GetFullPath(root) : null,
            };

            if (settings.SandboxRoot is not null)
            {
                parse.InvocationConfiguration.Output.WriteLine($"REHEARSAL beneath {settings.SandboxRoot}: nothing privileged is done and nothing real is installed.");
            }

            return new InstallContext(settings, new MacSystem(settings.SandboxRoot), new HttpEngineController(), parse.InvocationConfiguration.Output, TimeProvider.System);
        }

        var root = new RootCommand("Installs SwitchBoard so that the engine, the daemon, and the dashboard's web gateway start at boot. Run 'plan' first; it changes nothing.");
        foreach (var option in new Option[] { bundle, prefix, labelPrefix, account, webAccount, apiPort, webPort, engineUiPort, dotnetRoot, engineBinary, engineHome, sandbox })
        {
            root.Options.Add(option);
        }

        var plan = new Command("plan", "Show what 'stage' would do. Changes nothing.");
        plan.SetAction(parse => Stage.Plan(Context(parse)) ? 0 : 1);

        var stage = new Command("stage", "Install everything on disk without touching what is running.");
        stage.SetAction(parse =>
        {
            var context = Context(parse);
            if (!Stage.Apply(context))
            {
                return 1;
            }

            context.Output.WriteLine(context.ReadRecord()?.CutOverAt is null
                ? "Staged. Nothing that is running was touched. When ready, run 'cutover'."
                : "Staged. Nothing that is running was touched: the daemon keeps running the release it was started on. To switch releases, use 'upgrade'.");
            return 0;
        });

        var upgrade = new Command("upgrade", "Install this bundle's release beside the running one and restart the daemon and the web gateway on it. The engine is not touched.");
        upgrade.SetAction(async (parse, cancellationToken) =>
        {
            var context = Context(parse);
            if (context.System.IsPrivileged && !Environment.IsPrivilegedProcess)
            {
                context.Output.WriteLine("This needs root. Run it with sudo from an administrator account.");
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
            if (!context.System.IsPrivileged)
            {
                context.Output.WriteLine("A rehearsal cannot take over the engine.");
                return 1;
            }

            if (!Environment.IsPrivilegedProcess)
            {
                context.Output.WriteLine("This needs root. Run it with sudo from an administrator account.");
                return 1;
            }

            return await Cutover.RunAsync(context, parse.GetValue(acceptWithoutBaseline), cancellationToken) ? 0 : 1;
        });

        var verify = new Command("verify", "Check an installed system. Changes nothing.");
        verify.SetAction(async (parse, cancellationToken) => await Maintenance.VerifyAsync(Context(parse), cancellationToken) ? 0 : 1);

        var rollback = new Command("rollback", "Go back to the release that was installed before the current one.");
        rollback.SetAction(parse => RequireRoot(Context(parse), Maintenance.Rollback));

        var purge = new Option<bool>("--purge") { Description = "Also remove the database, the adopted configuration, the logs, and the service account." };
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
            context.Output.WriteLine("This needs root. Run it with sudo from an administrator account.");
            return 1;
        }

        return operation(context) ? 0 : 1;
    }

    // The installer ships in the release's "installer" directory, so the release is the directory above it.
    private static string DefaultBundleDirectory() =>
        Path.GetDirectoryName(AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar)) ?? AppContext.BaseDirectory;
}
