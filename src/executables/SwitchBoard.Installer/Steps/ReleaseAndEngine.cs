using System.Text;
using SwitchBoard.Installer.Engine;
using SwitchBoard.Installer.Hosting;
using SwitchBoard.Installer.Release;

namespace SwitchBoard.Installer.Steps;

/// <summary>Writes the release's daemon, CLI, web gateway, and dashboard into their own immutable, versioned directory.</summary>
internal sealed class ReleaseStep : IStep
{
    // Only these parts of a release are installed. Its documents are for reading, and the installer is run from
    // the release folder; it does not install itself.
    private static readonly string[] InstalledParts = ["daemon/", "cli/", "web/", "dashboard/"];

    public string Title => "This release is installed in its own versioned directory";

    public StepState Check(InstallContext context)
    {
        if (context.Manifest is not { } manifest)
        {
            return new StepState.Needed("install the release, once it is verified");
        }

        var target = context.Layout.ReleaseDirectory(manifest.Version);
        if (context.System.Stat(target).Kind != PathKind.Directory)
        {
            return new StepState.Needed($"install {manifest.Version} into {target}");
        }

        // An installed release is never modified. If it differs from the bundle of the same version, something
        // is wrong, and overwriting it would hide that.
        var differing = Installed(manifest).FirstOrDefault(file =>
            context.System.Stat(Path.Combine(target, file.Path)).Kind != PathKind.File
            || ReleaseManifest.Hash(context.System.ReadFile(Path.Combine(target, file.Path))) != file.Sha256.ToLowerInvariant());

        return differing is null
            ? StepState.Ok
            : new StepState.Blocked($"{target} already exists and differs from this release at {differing.Path}. A release with other content needs another version.");
    }

    public void Apply(InstallContext context)
    {
        var manifest = context.Manifest!;
        var target = context.Layout.ReleaseDirectory(manifest.Version);
        var staging = target + ".installing";

        context.System.Delete(staging);
        context.System.CreateDirectory(staging, Layout.Root, Layout.Wheel, 755);
        foreach (var file in Installed(manifest))
        {
            EnsureParents(context.System, staging, file.Path);
            var content = context.Release.Read(file.Path);

            // The release was verified as a whole a moment ago; each file is checked again as it is written, so
            // what is installed is what was verified even if its source changed in between.
            if (ReleaseManifest.Hash(content) != file.Sha256.ToLowerInvariant())
            {
                throw new InvalidOperationException($"{file.Path} changed while it was being installed.");
            }

            context.System.WriteFile(Path.Combine(staging, file.Path), content, Layout.Root, Layout.Wheel, file.Executable ? 755 : 644);
        }

        context.System.WriteFile(Path.Combine(staging, ReleaseManifest.FileName), manifest.ToJson(), Layout.Root, Layout.Wheel, 644);

        // The directory appears under its final name only when it is complete.
        context.System.Move(staging, target);
    }

    private static IEnumerable<ManifestFile> Installed(ReleaseManifest manifest) =>
        manifest.Files.Where(file => InstalledParts.Any(part => file.Path.StartsWith(part, StringComparison.Ordinal)));

    private static void EnsureParents(ISystem system, string root, string relativePath)
    {
        var directory = root;
        foreach (var segment in relativePath.Split('/')[..^1])
        {
            directory = Path.Combine(directory, segment);
            if (system.Stat(directory).Kind != PathKind.Directory)
            {
                system.CreateDirectory(directory, Layout.Root, Layout.Wheel, 755);
            }
        }
    }
}

/// <summary>Installs a root-owned copy of the engine binary, named after its own hash.</summary>
// SECURITY INVARIANT: root never runs the engine from where it was found. That file belongs to whoever
// installed it, so the copy made here, which only root can change, is the one the job runs.
internal sealed class EngineBinaryStep : IStep
{
    public string Title => "A root-owned copy of the engine binary is installed";

    public StepState Check(InstallContext context)
    {
        if (context.EngineBinarySource is not { } source)
        {
            // An earlier run may already have installed one.
            if (context.ReadRecord() is { } record && context.System.Stat(context.Layout.EngineBinary).Exists)
            {
                context.EngineVersionName = record.EngineVersionDirectory;
                context.EngineSha256 = record.EngineSha256;
                return StepState.Ok;
            }

            return new StepState.Blocked(context.RunningEngines.Count switch
            {
                0 => "No engine is running and none was named. Pass --engine-binary.",
                1 => "An engine is running, but which file it runs could not be seen. Pass --engine-binary.",
                _ => "More than one engine is running. Name the one to adopt with --engine-binary and --engine-home.",
            });
        }

        if (!context.System.SourceExists(source))
        {
            return new StepState.Blocked($"The engine binary {source} does not exist.");
        }

        var hash = ReleaseManifest.Hash(context.System.ReadSourceFile(source));
        context.EngineSha256 = hash;
        context.EngineVersionName = hash[..16];

        var installed = Path.Combine(context.Layout.EngineVersionDirectory(context.EngineVersionName), Layout.EngineBinaryName);
        return context.System.Stat(installed).Is(PathKind.File, Layout.Root, Layout.Wheel, 755)
            && ReleaseManifest.Hash(context.System.ReadFile(installed)) == hash
            ? StepState.Ok
            : new StepState.Needed($"copy {source} (sha256 {hash[..16]}...) to {installed}");
    }

    public void Apply(InstallContext context)
    {
        var directory = context.Layout.EngineVersionDirectory(context.EngineVersionName!);
        context.System.CreateDirectory(directory, Layout.Root, Layout.Wheel, 755);
        context.System.WriteFile(
            Path.Combine(directory, Layout.EngineBinaryName),
            context.System.ReadSourceFile(context.EngineBinarySource!),
            Layout.Root,
            Layout.Wheel,
            755);
    }
}

/// <summary>
/// Adopts the owner's working engine configuration, taking ownership of exactly one thing in it: how the engine's
/// controller is reachable.
/// </summary>
internal sealed class EngineConfigStep : IStep
{
    public string Title => "The engine's configuration is adopted with its controller closed";

    public StepState Check(InstallContext context)
    {
        var target = context.Layout.EngineConfig;
        if (context.System.Stat(target).Kind == PathKind.File)
        {
            // SECURITY INVARIANT: an adopted configuration is checked every time, not trusted because it was
            // closed once. If it opens a controller of its own again, the installation stops.
            return ControllerLockdown.OpensController(Encoding.UTF8.GetString(context.System.ReadFile(target)))
                ? new StepState.Blocked($"{target} opens a controller of its own. SwitchBoard owns that setting; remove it from the file.")
                : StepState.Ok;
        }

        if (context.EngineHomeSource is not { } home)
        {
            return new StepState.Blocked("Where the running engine keeps its configuration could not be seen. Pass --engine-home.");
        }

        var source = Path.Combine(home, Layout.EngineConfigName);
        if (!context.System.SourceExists(source))
        {
            return new StepState.Blocked($"There is no {Layout.EngineConfigName} in {home}.");
        }

        // Tried here, before anything is written, so a file that cannot be handled safely stops the plan.
        try
        {
            var closing = ControllerLockdown.Apply(Encoding.UTF8.GetString(context.System.ReadSourceFile(source)));

            // The address is asked again after the takeover, to see that nothing answers there any more.
            if (closing.TcpController is { } address && HttpEngineController.PortOf(address) is null)
            {
                return new StepState.Blocked($"{source} names a controller address without a port that can be read.");
            }

            return new StepState.Needed($"adopt {source}, switching off {closing.ClosedLines.Count} line(s) of controller settings");
        }
        catch (ControllerLockdownException refusal)
        {
            return new StepState.Blocked($"{source} cannot be adopted as it is. {refusal.Message}");
        }
    }

    public void Apply(InstallContext context)
    {
        var home = context.EngineHomeSource!;
        var original = Encoding.UTF8.GetString(context.System.ReadSourceFile(Path.Combine(home, Layout.EngineConfigName)));

        var lockdown = ControllerLockdown.Apply(original);
        context.Lockdown = lockdown;

        context.Output.WriteLine(lockdown.ClosedLines.Count == 0
            ? "    The configuration opened no controller of its own; nothing in it was changed."
            : "    Switched off in the adopted copy (the original file is untouched):");
        foreach (var line in lockdown.ClosedLines)
        {
            // The secret's own line is named but not printed.
            context.Output.WriteLine("      " + (line.TrimStart().StartsWith("secret", StringComparison.Ordinal) ? "secret: [not shown]" : line));
        }

        context.System.WriteFile(context.Layout.EngineConfig, Encoding.UTF8.GetBytes(lockdown.Text), Layout.Root, Layout.Wheel, 600);

        EngineState.Copy(context, home, EngineState.Files);
        CopyEngineUiFiles(context, home, lockdown.UiDirectory);
    }

    // The engine UI's files stay with the engine, which serves them through its Unix socket to SwitchBoard's
    // gateway whenever someone opens it. Only a plain directory inside the engine's home is copied.
    private static void CopyEngineUiFiles(InstallContext context, string home, string? uiDirectory)
    {
        if (string.IsNullOrEmpty(uiDirectory)
            || Path.IsPathRooted(uiDirectory)
            || uiDirectory.Split('/', '\\').Any(segment => segment is "" or "." or ".."))
        {
            return;
        }

        var source = Path.Combine(home, uiDirectory);
        foreach (var file in context.System.ListSourceFiles(source))
        {
            var relative = Path.GetRelativePath(source, file);
            var target = Path.Combine(context.Layout.EngineHome, uiDirectory, relative);
            var directory = context.Layout.EngineHome;
            foreach (var segment in Path.Combine(uiDirectory, relative).Split(Path.DirectorySeparatorChar)[..^1])
            {
                directory = Path.Combine(directory, segment);
                if (context.System.Stat(directory).Kind != PathKind.Directory)
                {
                    context.System.CreateDirectory(directory, Layout.Root, Layout.Wheel, 700);
                }
            }

            context.System.WriteFile(target, context.System.ReadSourceFile(file), Layout.Root, Layout.Wheel, 600);
        }
    }
}

/// <summary>The engine's own state files, copied so the adopted engine starts where the old one stopped.</summary>
internal static class EngineState
{
    /// <summary>What the engine remembers between runs: the selected proxies and its address assignments.</summary>
    public const string Memory = "cache.db";

    public static readonly string[] Files = [Memory, "Country.mmdb", "geoip.metadb", "GeoIP.dat", "GeoSite.dat", "ASN.mmdb"];

    public static void Copy(InstallContext context, string home, IReadOnlyList<string> names)
    {
        foreach (var name in names)
        {
            var file = Path.Combine(home, name);
            if (context.System.SourceExists(file) && !Directory.Exists(file))
            {
                context.System.WriteFile(Path.Combine(context.Layout.EngineHome, name), context.System.ReadSourceFile(file), Layout.Root, Layout.Wheel, 600);
            }
        }
    }
}

/// <summary>Has the installed engine binary itself confirm that it accepts the adopted configuration.</summary>
internal sealed class EngineConfigValidationStep : IStep
{
    public string Title => "The installed engine accepts the adopted configuration";

    public StepState Check(InstallContext context)
    {
        if (!context.System.Stat(context.Layout.EngineConfig).Exists || !context.System.Stat(context.Layout.EngineBinary).Exists)
        {
            return new StepState.Needed("have the engine check the configuration, once both are installed");
        }

        var test = Test(context);
        return test.Succeeded
            ? StepState.Ok
            : new StepState.Blocked("The engine rejects the adopted configuration: " + Last(test.Output + test.Error));
    }

    public void Apply(InstallContext context)
    {
        var test = Test(context);
        if (!test.Succeeded)
        {
            throw new InvalidOperationException("The engine rejects the adopted configuration: " + Last(test.Output + test.Error));
        }
    }

    private static CommandResult Test(InstallContext context) => context.System.Run(
        context.System.Locate(context.Layout.EngineBinary),
        "-t",
        "-d",
        context.System.Locate(context.Layout.EngineHome),
        "-f",
        context.System.Locate(context.Layout.EngineConfig));

    private static string Last(string text) =>
        string.Join(" | ", text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).TakeLast(3));
}

/// <summary>
/// Reads, from the engine as it runs today, the settings that must be the same after the takeover.
/// </summary>
internal sealed class BaselineStep : IStep
{
    public string Title => "The running engine's settings are recorded as the baseline";

    public StepState Check(InstallContext context) =>
        context.System.Stat(context.Layout.Baseline).Kind == PathKind.File
        || context.BaselineUnavailable

        // After the takeover there is no engine "as it ran before" left to ask.
        || context.ReadRecord()?.CutOverAt is not null
            ? StepState.Ok
            : new StepState.Needed("ask the running engine for its settings and record them");

    public void Apply(InstallContext context)
    {
        if (context.FormerTcpController is not { } address)
        {
            context.Output.WriteLine("    The adopted configuration opened no TCP controller, so the running engine cannot be asked. No baseline was recorded.");
            context.BaselineUnavailable = true;
            return;
        }

        // The old controller's secret is known only while the configuration is being adopted. It is used here,
        // once, and is never written anywhere.
        var configs = context.Controller.ReadConfigsOverTcpAsync(address, context.Lockdown?.Secret, CancellationToken.None).GetAwaiter().GetResult();
        if (configs is not { } reported)
        {
            context.Output.WriteLine($"    The running engine did not answer at {address}. No baseline was recorded.");
            context.BaselineUnavailable = true;
            return;
        }

        var baseline = new Dictionary<string, string>(EngineFingerprint.Read(reported), StringComparer.Ordinal);
        context.System.WriteFile(
            context.Layout.Baseline,
            System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(baseline, InstallerJsonContext.Default.DictionaryStringString),
            Layout.Root,
            Layout.Wheel,
            644);
    }
}

/// <summary>Writes down what was installed, so a later run, a rollback, or an uninstall knows.</summary>
internal sealed class RecordStep : IStep
{
    public string Title => "The installation is recorded";

    public StepState Check(InstallContext context) =>
        context.ReadRecord() is { } record
        && record.Version == context.Manifest?.Version
        && record.EngineVersionDirectory == context.EngineVersionName
            ? StepState.Ok
            : new StepState.Needed($"write {context.Layout.InstallRecord}");

    public void Apply(InstallContext context)
    {
        var earlier = context.ReadRecord();
        var running = context.RunningEngines.Count == 1 ? context.RunningEngines[0] : null;
        var version = context.Manifest!.Version;

        var record = new InstallRecord(
            version,
            earlier is not null && earlier.Version != version ? earlier.Version : earlier?.PreviousVersion,
            context.EngineVersionName!,
            context.EngineSha256!,
            context.EngineHomeSource ?? earlier?.AdoptedEngineHome,
            context.EngineBinarySource ?? earlier?.AdoptedEngineProgram,
            running?.Arguments ?? earlier?.AdoptedEngineArguments ?? [],
            context.FormerTcpController,
            earlier?.StagedAt ?? context.Time.GetUtcNow(),
            earlier?.EngineTakenOverAt,
            earlier?.CutOverAt);

        context.System.WriteFile(context.Layout.InstallRecord, record.ToJson(), Layout.Root, Layout.Wheel, 644);
    }
}
