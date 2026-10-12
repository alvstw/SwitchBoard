using System.Text;
using SwitchBoard.Installer.Engine;
using SwitchBoard.Installer.Hosting;
using SwitchBoard.Installer.Release;
using SwitchBoard.Output;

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

/// <summary>What the installer says whenever it will not copy something it met where the old engine keeps its files.</summary>
internal static class Adoption
{
    public const string Rule = "Root copies only a regular file that has one name, and follows no symbolic link on the way to it.";
}

/// <summary>The engine binary that root runs, held to the hash that was taken of it when it was staged.</summary>
internal static class InstalledEngine
{
    private const int NameLength = 16;

    // SECURITY INVARIANT: root runs the engine only as the copy that staging made and hashed. The file the
    // job runs is hashed again wherever it is checked and before the installer itself runs it or has it
    // started, and a file that is no longer that copy is said, and is not run.
    /// <summary>
    /// What is wrong with the installed engine binary, or null when it is the copy that was hashed.
    /// <paramref name="hashed"/> is that hash, or its beginning, which is the name of the copy's directory.
    /// </summary>
    public static string? Difference(InstallContext context, string? hashed)
    {
        var path = context.Layout.EngineBinary;
        if (hashed is not { Length: >= NameLength })
        {
            return $"No hash is recorded for {path}, so root does not run it.";
        }

        if (context.System.Stat(path).Kind != PathKind.File)
        {
            return $"{path} is not there as a file.";
        }

        var found = ReleaseManifest.Hash(context.System.ReadFile(path));
        return found.StartsWith(hashed, StringComparison.OrdinalIgnoreCase)
            ? null
            : $"{path} is not the engine binary that was staged: its SHA-256 begins {found[..NameLength]}, and what was hashed at staging begins {hashed[..NameLength]}. "
                + "Root does not run a file it did not hash. 'stage' with --engine-binary, naming the engine binary that was adopted, installs the copy again.";
    }

    /// <summary>The name of the directory the engine's link selects, which is the beginning of its binary's hash.</summary>
    public static string? SelectedName(InstallContext context) =>
        context.System.Stat(context.Layout.CurrentEngine).LinkTarget is { } target ? Path.GetFileName(target) : null;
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
            // An earlier run may already have installed one. It is hashed again: what was recorded then is
            // what root runs now, or this says that it is not.
            if (context.ReadRecord() is { } record && context.System.Stat(context.Layout.EngineBinary).Exists)
            {
                if (InstalledEngine.Difference(context, record.EngineSha256) is { } difference)
                {
                    return new StepState.Blocked(difference);
                }

                context.EngineVersionName = record.EngineVersionDirectory;
                context.EngineSha256 = record.EngineSha256;
                return StepState.Ok;
            }

            return new StepState.Blocked((context.AdoptableEngines.Count, context.EnginesOfOtherAccounts.Count) switch
            {
                (0, 0) => "No engine is running and none was named. Pass --engine-binary.",
                (0, _) => $"No engine runs as root. {RunningEngine.Describe(context.EnginesOfOtherAccounts)} "
                    + "A process of another account is not adopted for its name: say which engine to adopt with --engine-binary and --engine-home.",
                (1, _) => "An engine is running, but which file it runs could not be seen. Pass --engine-binary.",
                _ => "More than one engine is running. Name the one to adopt with --engine-binary and --engine-home.",
            });
        }

        switch (context.System.ReadForAdoption(source, AdoptionLimits.Default.FileBytes))
        {
            case Adopted.Content content:
                var hash = ReleaseManifest.Hash(content.Bytes);
                context.EngineSha256 = hash;
                context.EngineVersionName = hash[..16];

                var installed = Path.Combine(context.Layout.EngineVersionDirectory(context.EngineVersionName), Layout.EngineBinaryName);
                return context.System.Stat(installed).Is(PathKind.File, Layout.Root, Layout.Wheel, 755)
                    && ReleaseManifest.Hash(context.System.ReadFile(installed)) == hash
                    ? StepState.Ok
                    : new StepState.Needed($"copy {source} (sha256 {hash[..16]}...) to {installed}");

            case Adopted.Missing:
                return new StepState.Blocked($"The engine binary {source} does not exist.");

            case Adopted.Refused refused:
                return new StepState.Blocked($"The engine binary is not adopted. {refused.Met} {Adoption.Rule} Name the file itself with --engine-binary.");

            default:
                return new StepState.Blocked($"The engine binary {source} is held locked by another process.");
        }
    }

    public void Apply(InstallContext context)
    {
        // Read once more, through a descriptor of its own, and written only if it is still what the plan
        // showed: the bytes that are installed are the bytes whose hash names their directory.
        var source = context.EngineBinarySource!;
        if (context.System.ReadForAdoption(source, AdoptionLimits.Default.FileBytes) is not Adopted.Content content
            || ReleaseManifest.Hash(content.Bytes) != context.EngineSha256)
        {
            throw new InvalidOperationException($"{source} changed while it was being installed.");
        }

        var directory = context.Layout.EngineVersionDirectory(context.EngineVersionName!);
        context.System.CreateDirectory(directory, Layout.Root, Layout.Wheel, 755);
        context.System.WriteFile(Path.Combine(directory, Layout.EngineBinaryName), content.Bytes, Layout.Root, Layout.Wheel, 755);
    }
}

/// <summary>Refuses a controller outside this Mac before adopting a configuration.</summary>
internal sealed class ControllerAddressStep : IStep
{
    public string Title => "The configured controller address is on this Mac";

    public StepState Check(InstallContext context)
    {
        if (context.System.Stat(context.Layout.EngineConfig).Kind == PathKind.File)
        {
            return StepState.Ok;
        }

        string? address = context.FormerTcpController;
        if (address is null && context.EngineHomeSource is { } home
            && context.System.ReadForAdoption(Path.Combine(home, Layout.EngineConfigName), AdoptionLimits.Default.ConfigurationBytes) is Adopted.Content configuration)
        {
            try
            {
                address = ControllerLockdown.Apply(Encoding.UTF8.GetString(configuration.Bytes)).TcpController;
            }
            catch (ControllerLockdownException)
            {
                // The configuration step says what could not be read; nothing from it can be asked yet.
                return StepState.Ok;
            }
        }

        // SECURITY INVARIANT: when adopting a configuration, a nonlocal controller stops staging before any
        // account or file is made.
        return address is not null && context.Controller.TcpAddressRefusal(address) is { } refusal
            ? new StepState.Blocked(refusal)
            : StepState.Ok;
    }

    public void Apply(InstallContext context) => throw new InvalidOperationException("A refused controller address cannot be installed.");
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
            return new StepState.Blocked(context.AdoptableEngines.Count == 0 && context.EnginesOfOtherAccounts.Count > 0
                ? $"{RunningEngine.Describe(context.EnginesOfOtherAccounts)} Its configuration is not adopted for its name. Pass --engine-home."
                : "Where the running engine keeps its configuration could not be seen. Pass --engine-home.");
        }

        var source = Path.Combine(home, Layout.EngineConfigName);
        switch (context.System.ReadForAdoption(source, AdoptionLimits.Default.ConfigurationBytes))
        {
            case Adopted.Content configuration:
                return Plan(context, home, source, configuration.Bytes);

            case Adopted.Missing:
                return new StepState.Blocked($"There is no {Layout.EngineConfigName} in {home}.");

            case Adopted.Refused refused:
                return new StepState.Blocked($"The configuration is not adopted. {refused.Met} {Adoption.Rule}");

            default:
                return new StepState.Blocked($"{source} is held locked by another process.");
        }
    }

    // Tried here, before anything is written, so that what cannot be handled safely stops the plan.
    private static StepState Plan(InstallContext context, string home, string source, byte[] configuration)
    {
        try
        {
            var closing = ControllerLockdown.Apply(Encoding.UTF8.GetString(configuration));

            // The address is asked again after the takeover, to see that nothing answers there any more.
            if (closing.TcpController is { } address && HttpEngineController.PortOf(address) is null)
            {
                return new StepState.Blocked($"{source} names a controller address without a port that can be read.");
            }

            // The engine's own files beside it decide how the installed engine behaves, so one that root will
            // not copy stops the plan: leaving it out would be a guess at what the engine does without it.
            foreach (var name in EngineState.Files)
            {
                if (context.System.ReadForAdoption(Path.Combine(home, name), AdoptionLimits.Default.FileBytes) is Adopted.Refused refused)
                {
                    return new StepState.Blocked($"The engine's {name} is not adopted. {refused.Met} {Adoption.Rule}");
                }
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
        var source = Path.Combine(home, Layout.EngineConfigName);
        if (context.System.ReadForAdoption(source, AdoptionLimits.Default.ConfigurationBytes) is not Adopted.Content configuration)
        {
            throw new InvalidOperationException($"{source} is no longer a file that root copies. {Adoption.Rule}");
        }

        var lockdown = ControllerLockdown.Apply(Encoding.UTF8.GetString(configuration.Bytes));
        context.Lockdown = lockdown;

        context.Output.Line(lockdown.ClosedLines.Count == 0
            ? "    The configuration opened no controller of its own; nothing in it was changed."
            : "    Switched off in the adopted copy (the original file is untouched):");
        foreach (var line in lockdown.ClosedLines)
        {
            // The secret's own line is named but not printed.
            context.Output.Line("      " + (line.TrimStart().StartsWith("secret", StringComparison.Ordinal) ? "secret: [not shown]" : line));
        }

        foreach (var name in EngineState.Files)
        {
            switch (EngineState.Copy(context, home, name))
            {
                case Adopted.Refused refused:
                    throw new InvalidOperationException($"The engine's {name} is not adopted. {refused.Met} {Adoption.Rule}");

                // The engine that is adopted is running, and for as long as it runs it holds what it remembers
                // locked for itself. That file is not read around its lock: a copy taken while the engine writes
                // may be one it cannot open. It is taken at the takeover, once that engine has stopped. With no
                // engine running, as in a rehearsal, it is copied here.
                case Adopted.Held when name == EngineState.Memory:
                    context.Output.Line($"    The running engine holds its {EngineState.Memory}, which is what it remembers. It is copied at the takeover, once that engine has stopped.");
                    break;

                case Adopted.Held:
                    throw new InvalidOperationException($"The engine's {name} is held locked by another process.");
            }
        }

        CopyEngineUiFiles(context, home, lockdown.UiDirectory);

        // Written last: the adopted configuration is what says that this step is done. A run that stopped at
        // something it would not copy has written none, and the next run starts the adoption again.
        context.System.WriteFile(context.Layout.EngineConfig, Encoding.UTF8.GetBytes(lockdown.Text), Layout.Root, Layout.Wheel, 600);
    }

    // The engine UI's files stay with the engine, which serves them through its Unix socket to SwitchBoard's
    // gateway whenever someone opens it. Only a plain directory inside the engine's home is copied.
    //
    // SECURITY INVARIANT: what is copied here is served to whoever opens the engine UI, without its secret. A
    // link in that directory, to a file only root can read, would be served the same way. Each file is read
    // without following a link. The engine works without its UI, so what is not copied is said and left out.
    private static void CopyEngineUiFiles(InstallContext context, string home, string? uiDirectory)
    {
        if (string.IsNullOrEmpty(uiDirectory)
            || Path.IsPathRooted(uiDirectory)
            || uiDirectory.Split('/', '\\').Any(segment => segment is "" or "." or ".."))
        {
            return;
        }

        var left = 0;
        foreach (var entry in context.System.ReadTreeForAdoption(Path.Combine(home, uiDirectory), AdoptionLimits.Default))
        {
            switch (entry.What)
            {
                case Adopted.Content content:
                    // A name is one part of a path and is never taken apart: only the separator the system
                    // itself forbids in a name divides what was read into directories.
                    var directory = context.Layout.EngineHome;
                    var parts = Path.Combine(uiDirectory, entry.RelativePath).Split(Path.DirectorySeparatorChar);
                    foreach (var part in parts[..^1])
                    {
                        directory = Path.Combine(directory, part);
                        if (context.System.Stat(directory).Kind != PathKind.Directory)
                        {
                            context.System.CreateDirectory(directory, Layout.Root, Layout.Wheel, 700);
                        }
                    }

                    context.System.WriteFile(Path.Combine(directory, parts[^1]), content.Bytes, Layout.Root, Layout.Wheel, 600);
                    break;

                case Adopted.Refused refused:
                    context.Output.Line($"    Not copied into the engine UI's files: {refused.Met}");
                    left++;
                    break;

                case Adopted.Held:
                    context.Output.Line($"    Not copied into the engine UI's files: {Path.Combine(home, uiDirectory, entry.RelativePath)} is held locked by another process.");
                    left++;
                    break;
            }
        }

        if (left > 0)
        {
            context.Output.Line($"    {Adoption.Rule} The engine runs without what was left out; only its own web UI may lack it.");
        }
    }
}

/// <summary>The engine's own state files, copied so the adopted engine starts where the old one stopped.</summary>
internal static class EngineState
{
    /// <summary>What the engine remembers between runs: the selected proxies and its address assignments.</summary>
    public const string Memory = "cache.db";

    public static readonly string[] Files = [Memory, "Country.mmdb", "geoip.metadb", "GeoIP.dat", "GeoSite.dat", "ASN.mmdb"];

    /// <summary>Copies one of them if it is a file root copies, and says what it met either way.</summary>
    public static Adopted Copy(InstallContext context, string home, string name)
    {
        var met = context.System.ReadForAdoption(Path.Combine(home, name), AdoptionLimits.Default.FileBytes);
        if (met is Adopted.Content content)
        {
            context.System.WriteFile(Path.Combine(context.Layout.EngineHome, name), content.Bytes, Layout.Root, Layout.Wheel, 600);
        }

        return met;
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

        // Root is about to run this file. It is run only while it is still the copy that its directory, named
        // after the hash taken at staging, says it is.
        if (InstalledEngine.Difference(context, InstalledEngine.SelectedName(context)) is { } difference)
        {
            return new StepState.Blocked(difference);
        }

        var test = Test(context);
        return test.Succeeded
            ? StepState.Ok
            : new StepState.Blocked("The engine rejects the adopted configuration: " + Last(test.Output + test.Error));
    }

    public void Apply(InstallContext context)
    {
        if (InstalledEngine.Difference(context, InstalledEngine.SelectedName(context)) is { } difference)
        {
            throw new InvalidOperationException(difference);
        }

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
            context.Output.Line("    The adopted configuration opened no TCP controller, so the running engine cannot be asked. No baseline was recorded.");
            context.BaselineUnavailable = true;
            return;
        }

        // The old controller's secret is used here once, while adopting. It is kept only in the switched-off
        // line of the adopted configuration, root's alone; it is never shown, logged, or recorded elsewhere.
        var configs = context.Controller.ReadConfigsOverTcpAsync(address, context.Lockdown?.Secret, CancellationToken.None).GetAwaiter().GetResult();
        if (configs is not { } reported)
        {
            context.Output.Line($"    The running engine did not answer at {address}. No baseline was recorded.");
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
        var running = context.AdoptableEngines is [var only] ? only : null;
        var version = context.Manifest!.Version;

        var record = new InstallRecord(
            version,
            ReleaseBefore(earlier, version),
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

    /// <summary>The release that 'rollback' goes back to once <paramref name="version"/> is the current one.</summary>
    internal static string? ReleaseBefore(InstallRecord? earlier, string version) =>
        earlier is not null && earlier.Version != version ? earlier.Version : earlier?.PreviousVersion;
}

/// <summary>
/// Deletes the releases that nothing uses any more. 'rollback' goes back one release and to nothing older, so
/// an installation keeps the current release and the one before, and every other one it installed is removed
/// in the run that stops using it.
/// </summary>
// SECURITY INVARIANT: only what the installer itself made is deleted: a real directory, root's, directly in
// the releases directory, whose own manifest names it. Anything else found there is left as it is. A link is
// never one of them, and the deletion follows none.
internal sealed class RetainedReleasesStep : IStep
{
    public string Title => "Only the current release and the one before are kept";

    public StepState Check(InstallContext context) =>
        Unused(context) is { Count: > 0 } unused
            ? new StepState.Needed($"delete {string.Join(", ", unused.Select(context.Layout.ReleaseDirectory))}: 'rollback' goes back one release, and to nothing older")
            : StepState.Ok;

    public void Apply(InstallContext context)
    {
        foreach (var directory in Unused(context).Select(context.Layout.ReleaseDirectory))
        {
            context.System.Delete(directory);
            context.Output.Line($"    Removed {directory}.");
        }
    }

    /// <summary>The installed releases that are neither the one this run selects nor the one before it.</summary>
    internal static IReadOnlyList<string> Unused(InstallContext context)
    {
        if (context.Manifest is not { } manifest)
        {
            return [];
        }

        var before = RecordStep.ReleaseBefore(context.ReadRecord(), manifest.Version);
        return
        [
            .. context.System.ListDirectory(context.Layout.Releases)
                .Where(name => name != manifest.Version && name != before && IsOneTheInstallerMade(context, name)),
        ];
    }

    private static bool IsOneTheInstallerMade(InstallContext context, string name)
    {
        var directory = context.Layout.ReleaseDirectory(name);
        var manifest = Path.Combine(directory, ReleaseManifest.FileName);
        if (!ReleaseManifest.IsSafeVersion(name)
            || !context.System.Stat(directory).Is(PathKind.Directory, Layout.Root, Layout.Wheel, 755)
            || context.System.Stat(manifest).Kind != PathKind.File)
        {
            return false;
        }

        try
        {
            return ReleaseManifest.Parse(context.System.ReadFile(manifest)) is { Version: { } version } && version == name;
        }
        catch (Exception unreadable) when (unreadable is System.Text.Json.JsonException or InvalidDataException)
        {
            return false;
        }
    }
}
