using SwitchBoard.Installer.Engine;
using SwitchBoard.Installer.Hosting;
using SwitchBoard.Installer.Steps;
using SwitchBoard.Output;

namespace SwitchBoard.Installer.Operations;

/// <summary>
/// One of SwitchBoard's own two programs that launchd runs, with everything needed to start it, to ask
/// whether it is up, and to say what was seen when it is not.
/// </summary>
/// <param name="Name">What a person reads it as.</param>
/// <param name="Label">Its job's label.</param>
/// <param name="Definition">Its job definition.</param>
/// <param name="LaunchdFile">The file launchd writes what it says into, before it can log for itself.</param>
/// <param name="OwnLog">The directory it rolls its own log in.</param>
/// <param name="Certificate">The certificate whose key it has to present.</param>
/// <param name="Check">The check, as a person would write it.</param>
internal sealed record Service(string Name, string Label, string Definition, string LaunchdFile, string OwnLog, string Certificate, string Check)
{
    public static Service Daemon(InstallContext context) => new(
        "daemon",
        context.Layout.DaemonLabel,
        context.Layout.DaemonPlist,
        context.Layout.DaemonLog,
        context.Layout.DaemonLogDirectory,
        context.Layout.DaemonCertificate,
        $"GET https://127.0.0.1:{context.Settings.ApiPort}/health");

    public static Service WebGateway(InstallContext context) => new(
        "web gateway",
        context.Layout.WebLabel,
        context.Layout.WebPlist,
        context.Layout.WebLog,
        context.Layout.WebLogDirectory,
        context.Layout.DashboardCertificate,
        $"GET {context.Layout.DashboardAddress}/ and /health, asked of 127.0.0.1:{context.Settings.WebPort}");

    public bool IsTheDaemon(InstallContext context) => Label == context.Layout.DaemonLabel;
}

/// <summary>Asking whether the daemon and the web gateway are up, starting them again, and saying what was seen.</summary>
internal static class Services
{
    // How much of what a program said is read, and how much of that is shown.
    internal const int OutputBytesRead = 4096;
    internal const int OutputLinesShown = 12;
    internal const int LongestOutputLineShown = 300;
    private const string Tail = "/usr/bin/tail";

    // SECURITY INVARIANT: a program counts as up only by the key of the certificate the installer made for it.
    // The certificate is read from the installation, where only root can write it, at the moment of asking.
    // Without one there is nothing to bind to, and then nothing counts as the service.
    /// <summary>Asks once whether a service is up.</summary>
    public static Task<ServiceAnswer> AskAsync(InstallContext context, Service service, CancellationToken cancellationToken)
    {
        if (Identities.PinOf(context, service.Certificate) is not { } pin)
        {
            return Task.FromResult(ServiceAnswer.NotUp($"there is no certificate at {service.Certificate} to bind to, so nothing can be told to be the {service.Name}"));
        }

        return service.IsTheDaemon(context)
            ? context.Controller.DaemonIsHealthyAsync(context.Settings.ApiPort, pin, cancellationToken)
            : context.Controller.DashboardIsServedAsync(context.Settings.WebPort, pin, cancellationToken);
    }

    /// <summary>Asks until a service is up or the patience is spent, and hands back what was seen last.</summary>
    public static async Task<ServiceAnswer> WaitAsync(InstallContext context, Service service, CutoverPatience patience, CancellationToken cancellationToken)
    {
        var last = ServiceAnswer.NotUp("it was not asked");
        await Cutover.WaitAsync(async () => (last = await AskAsync(context, service, cancellationToken)).IsUp, patience.Startup, patience.Poll, cancellationToken);
        return last;
    }

    /// <summary>
    /// Has launchd take a job's definition up again: the job is unloaded and loaded from the file as it is now.
    /// Restarting a job's program does not do that. launchd reads a definition when a job is loaded, and the
    /// sockets it holds for a job are made then.
    /// </summary>
    public static async Task<CommandResult> LoadAgainAsync(InstallContext context, Service service, CutoverPatience patience, CancellationToken cancellationToken, ISet<string>? unloaded = null)
    {
        var system = context.System;
        if (system.JobIsLoaded(service.Label))
        {
            system.BootOutJob(service.Label);
            if (!await Cutover.WaitAsync(() => Task.FromResult(!system.JobIsLoaded(service.Label)), patience.Shutdown, patience.Poll, cancellationToken))
            {
                return new CommandResult(1, string.Empty, $"launchd did not unload {service.Label} within {patience.Shutdown.TotalSeconds:0} seconds.");
            }
            unloaded?.Add(service.Label);
        }

        return system.BootstrapJob(service.Definition);
    }

    /// <summary>
    /// Says what was seen of a program that did not come up: the check, the key it was held to, what answered
    /// instead, and the last of what the program itself said.
    /// </summary>
    public static void SayNotUp(InstallContext context, Service service, ServiceAnswer last)
    {
        var output = context.Output;
        var pin = Identities.PinOf(context, service.Certificate);
        output.Line($"  The check: {service.Check}, accepted only from the key of {service.Certificate}{(pin is { } bound ? $", {bound}" : string.Empty)}.");
        output.Line($"  What it saw last: {last.Saw}.");

        var said = LastOutput(context, service.LaunchdFile);
        if (said is null)
        {
            output.Line($"  {service.LaunchdFile}, which takes what the {service.Name} says before it can log, could not be read.");
        }
        else if (said.Count == 0)
        {
            output.Line($"  {service.LaunchdFile}, which takes what the {service.Name} says before it can log, is empty.");
        }
        else
        {
            output.Line($"  The last of {service.LaunchdFile}, which takes what the {service.Name} says before it can log:");
            foreach (var line in said)
            {
                output.Line("    " + line);
            }
        }

        output.Line($"  The {service.Name}'s own log is in {service.OwnLog}.");
    }

    // What a program wrote is its own words, and the account it runs as owns the file: it is read as input. A
    // bounded piece from its end is read by the system's own tool, a bounded number of lines of it are shown,
    // each cut to a length, and nothing in them steers a terminal.
    private static List<string>? LastOutput(InstallContext context, string path)
    {
        var system = context.System;
        if (system.Stat(path).Kind != PathKind.File)
        {
            return null;
        }

        var read = system.Run(Tail, "-c", OutputBytesRead.ToString(System.Globalization.CultureInfo.InvariantCulture), system.Locate(path));
        if (!read.Succeeded)
        {
            return null;
        }

        var lines = read.Output.Split('\n').ToList();
        if (read.Output.Length >= OutputBytesRead && lines.Count > 1)
        {
            // The piece began in the middle of a line.
            lines.RemoveAt(0);
        }

        return
        [
            .. lines
                .Where(line => !string.IsNullOrWhiteSpace(line))
                .TakeLast(OutputLinesShown)
                .Select(line => LinkFree.Plain(line.Length > LongestOutputLineShown ? line[..LongestOutputLineShown] + " [cut]" : line)),
        ];
    }
}
