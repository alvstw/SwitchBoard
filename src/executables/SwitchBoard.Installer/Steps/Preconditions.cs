using SwitchBoard.Installer.Hosting;
using SwitchBoard.Installer.Release;

namespace SwitchBoard.Installer.Steps;

internal sealed class PrivilegeStep : IStep
{
    public string Title => "Running with root's authority";

    public StepState Check(InstallContext context) =>
        !context.System.IsPrivileged || Environment.IsPrivilegedProcess
            ? StepState.Ok
            : new StepState.Blocked("This needs root. Run it with sudo from an administrator account.");

    public void Apply(InstallContext context)
    {
    }
}

internal sealed class SettingsStep : IStep
{
    public string Title => "Settings are plain enough to write into root-owned files";

    public StepState Check(InstallContext context) =>
        SettingsValidator.Validate(context.Settings) is { Count: > 0 } problems
            ? new StepState.Blocked(string.Join(" ", problems))
            : StepState.Ok;

    public void Apply(InstallContext context)
    {
    }
}

internal sealed class RuntimeStep : IStep
{
    private const string RequiredMajor = "10.";

    public string Title => "The root-owned .NET runtime is present";

    public StepState Check(InstallContext context)
    {
        var dotnet = context.Layout.Dotnet;
        if (!context.System.SourceExists(dotnet))
        {
            return new StepState.Blocked($"{dotnet} does not exist.");
        }

        var runtimes = context.System.Run(dotnet, "--list-runtimes").Output;
        var missing = new[] { "Microsoft.NETCore.App", "Microsoft.AspNetCore.App" }
            .Where(name => !runtimes.Split('\n').Any(line => line.StartsWith($"{name} {RequiredMajor}", StringComparison.Ordinal)))
            .ToList();

        return missing.Count == 0
            ? StepState.Ok
            : new StepState.Blocked($"The runtime at {context.Settings.DotnetRoot} lacks version 10 of: {string.Join(", ", missing)}.");
    }

    public void Apply(InstallContext context)
    {
    }
}

internal sealed class BundleStep : IStep
{
    private static readonly string[] RequiredFiles =
    [
        Layout.DaemonProgram, Layout.CliProgram, Layout.WebProgram, "dashboard/index.html",
    ];

    public string Title => "The release is exactly what its manifest says";

    public StepState Check(InstallContext context)
    {
        if (context.Manifest is not { } manifest)
        {
            return new StepState.Blocked($"There is no release to install: no {ReleaseManifest.FileName} in {context.Release.Description}.");
        }

        var problems = context.Release.Verify();
        if (problems.Count > 0)
        {
            return new StepState.Blocked("The release does not match its manifest: " + string.Join(" ", problems.Take(5)));
        }

        // Each job is given a program from the release. One that is not in the bundle would be a job that
        // launchd restarts for ever.
        var missing = RequiredFiles.Where(required => manifest.Files.All(file => file.Path != required)).ToList();
        return missing.Count == 0
            ? StepState.Ok
            : new StepState.Blocked("The release is incomplete. It lacks: " + string.Join(", ", missing) + ".");
    }

    public void Apply(InstallContext context)
    {
    }
}

/// <summary>
/// Refuses to install beneath anything that someone other than root could rearrange.
/// </summary>
// SECURITY INVARIANT: what is installed here is run as root at every boot. If any directory on the way to it
// were a symbolic link, or writable by someone else, that someone could decide what root runs.
internal sealed class SafeLocationStep : IStep
{
    public string Title => "Every directory above the installation belongs to root alone";

    public StepState Check(InstallContext context)
    {
        if (!context.System.IsPrivileged)
        {
            return StepState.Ok;
        }

        var locations = new[]
        {
            context.Settings.Prefix, context.Settings.LaunchDaemonsDirectory, context.Settings.LogDirectory,
            Path.GetDirectoryName(context.Settings.WrapperPath)!, context.Settings.DotnetRoot,
        };

        foreach (var location in locations)
        {
            for (var directory = location; !string.IsNullOrEmpty(directory); directory = Path.GetDirectoryName(directory))
            {
                var info = context.System.Stat(directory);
                if (!info.Exists)
                {
                    continue;
                }

                if (info.Kind != PathKind.Directory)
                {
                    return new StepState.Blocked($"{directory} is not a real directory.");
                }

                if (!IsRootsAlone(info))
                {
                    return new StepState.Blocked($"{directory} is owned by {info.Owner ?? "an unknown account"} with mode {info.Mode}; it must be root's and writable by root only.");
                }
            }
        }

        // The installer is about to run this as root, to ask which runtimes it has.
        var dotnet = context.System.Stat(context.Layout.Dotnet);
        if (dotnet.Exists && (dotnet.Kind != PathKind.File || !IsRootsAlone(dotnet)))
        {
            return new StepState.Blocked($"{context.Layout.Dotnet} must be a file that only root can change.");
        }

        return StepState.Ok;
    }

    public void Apply(InstallContext context)
    {
    }

    private static bool IsRootsAlone(PathInfo info) =>
        info.Owner == Layout.Root && info.Mode is { } mode && !IsWritableByOthers(mode);

    // The mode is written as octal digits; the second and third are the group's and everyone else's.
    internal static bool IsWritableByOthers(int mode) => ((mode / 10 % 10) & 2) != 0 || ((mode % 10) & 2) != 0;
}
