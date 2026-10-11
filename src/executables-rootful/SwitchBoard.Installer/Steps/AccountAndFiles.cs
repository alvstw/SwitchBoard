using SwitchBoard.Installer.Hosting;

namespace SwitchBoard.Installer.Steps;

internal sealed class ServiceAccountStep(string name, string purpose) : IStep
{
    public string Title => $"The account and group {name} exist ({purpose})";

    public StepState Check(InstallContext context)
    {
        var (group, user) = (context.System.GroupExists(name), context.System.UserExists(name));
        return (group, user) switch
        {
            (true, true) => StepState.Ok,
            (false, false) => new StepState.Needed($"create group and role account {name}"),

            // Half an account is not something this installer made; it will not guess how to complete it.
            _ => new StepState.Blocked($"Only one of the group and the user named {name} exists. Remove it or choose another name."),
        };
    }

    public void Apply(InstallContext context)
    {
        var id = context.System.NextFreeRoleId();
        context.System.CreateGroup(name, id);
        context.System.CreateRoleAccount(name, id);
    }
}

internal sealed class DirectoryStep(string path, string owner, string group, int mode, string purpose) : IStep
{
    public string Title => $"{path} is {owner}:{group} {mode} ({purpose})";

    public StepState Check(InstallContext context)
    {
        var info = context.System.Stat(path);
        if (info.Kind is PathKind.File or PathKind.SymbolicLink)
        {
            return new StepState.Blocked($"{path} exists and is not a directory.");
        }

        return info.Is(PathKind.Directory, owner, group, mode)
            ? StepState.Ok
            : new StepState.Needed(info.Exists ? $"set ownership and mode of {path}" : $"create {path}");
    }

    public void Apply(InstallContext context) => context.System.CreateDirectory(path, owner, group, mode);
}

/// <summary>
/// A system directory the installation writes one file into. It is created where it is missing and otherwise
/// left exactly as it is: whether it is safe to write into was settled before anything was done.
/// </summary>
internal sealed class SystemDirectoryStep(string path, string purpose) : IStep
{
    public string Title => $"{path} exists ({purpose})";

    public StepState Check(InstallContext context) => context.System.Stat(path).Kind switch
    {
        PathKind.Directory => StepState.Ok,
        PathKind.Missing => new StepState.Needed($"create {path}"),
        _ => new StepState.Blocked($"{path} exists and is not a directory."),
    };

    public void Apply(InstallContext context) => context.System.CreateDirectory(path, Layout.Root, Layout.Wheel, 755);
}

/// <summary>A file whose whole content the installer decides, such as a job definition.</summary>
internal sealed class FileStep(string path, Func<InstallContext, byte[]> content, string owner, string group, int mode, string purpose) : IStep
{
    public string Title => $"{path} is current ({purpose})";

    public StepState Check(InstallContext context)
    {
        var info = context.System.Stat(path);
        if (info.Kind is PathKind.Directory or PathKind.SymbolicLink)
        {
            return new StepState.Blocked($"{path} exists and is not a regular file.");
        }

        return info.Is(PathKind.File, owner, group, mode) && context.System.ReadFile(path).AsSpan().SequenceEqual(content(context))
            ? StepState.Ok
            : new StepState.Needed(info.Exists ? $"replace {path}" : $"write {path}");
    }

    public void Apply(InstallContext context) => context.System.WriteFile(path, content(context), owner, group, mode);
}

/// <summary>A file that must exist with the right owner but whose content is not the installer's, such as a log.</summary>
internal sealed class EmptyFileStep(string path, string owner, string group, int mode) : IStep
{
    public string Title => $"{path} exists as {owner}:{group} {mode}";

    public StepState Check(InstallContext context)
    {
        var info = context.System.Stat(path);
        return info.Kind == PathKind.File && info.Owner == owner && info.Group == group && info.Mode == mode
            ? StepState.Ok
            : info.Kind is PathKind.Directory or PathKind.SymbolicLink
                ? new StepState.Blocked($"{path} exists and is not a regular file.")
                : new StepState.Needed($"create {path}");
    }

    public void Apply(InstallContext context)
    {
        // An existing log is kept; only its ownership is put right.
        var existing = context.System.Stat(path).Kind == PathKind.File ? context.System.ReadFile(path) : [];
        context.System.WriteFile(path, existing, owner, group, mode);
    }
}

/// <summary>A symbolic link that selects one of several installed versions.</summary>
internal sealed class LinkStep(string path, Func<InstallContext, string?> target, string purpose) : IStep
{
    public string Title => $"{path} selects the {purpose}";

    public StepState Check(InstallContext context)
    {
        var wanted = target(context);
        var info = context.System.Stat(path);
        if (info.Kind is PathKind.File or PathKind.Directory)
        {
            return new StepState.Blocked($"{path} exists and is not a symbolic link.");
        }

        return wanted is null ? new StepState.Needed($"point {path} at the {purpose}, once it is installed")
            : info.LinkTarget == wanted ? StepState.Ok
            : new StepState.Needed($"point {path} at {wanted}");
    }

    public void Apply(InstallContext context) =>
        context.System.ReplaceLink(path, target(context) ?? throw new InvalidOperationException($"The {purpose} is not installed."));
}
