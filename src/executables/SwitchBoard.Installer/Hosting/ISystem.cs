namespace SwitchBoard.Installer.Hosting;

public enum PathKind
{
    Missing,
    File,
    Directory,
    SymbolicLink,
}

/// <param name="Mode">Permission bits as an octal number, for example 750.</param>
public sealed record PathInfo(PathKind Kind, string? Owner, string? Group, int? Mode, string? LinkTarget)
{
    public static PathInfo Missing { get; } = new(PathKind.Missing, null, null, null, null);

    public bool Exists => Kind != PathKind.Missing;

    public bool Is(PathKind kind, string owner, string group, int mode) =>
        Kind == kind && Owner == owner && Group == group && Mode == mode;
}

public sealed record CommandResult(int ExitCode, string Output, string Error)
{
    public bool Succeeded => ExitCode == 0;
}

/// <summary>
/// Everything the installer does to the machine goes through here: there is exactly one place that touches the
/// filesystem, changes ownership, creates an account, drives launchd, or starts a program. That is what lets a
/// plan be shown before it is applied, and an installation be rehearsed in a sandbox.
/// </summary>
public interface ISystem
{
    /// <summary>Whether this is the real machine with root's authority. False in a sandbox rehearsal.</summary>
    bool IsPrivileged { get; }

    // Files that the installer installs.
    PathInfo Stat(string path);

    IReadOnlyList<string> ListDirectory(string path);

    byte[] ReadFile(string path);

    void CreateDirectory(string path, string owner, string group, int mode);

    /// <summary>Writes a file under a temporary name and renames it into place, so it is never seen half written.</summary>
    void WriteFile(string path, byte[] content, string owner, string group, int mode);

    /// <summary>Points a symbolic link at a new target in one step.</summary>
    void ReplaceLink(string path, string target);

    void Move(string from, string to);

    void Delete(string path);

    // Files that the installer is given: the bundle, and the engine being adopted.
    bool SourceExists(string path);

    byte[] ReadSourceFile(string path);

    IReadOnlyList<string> ListSourceFiles(string directory);

    // Accounts.
    bool GroupExists(string name);

    bool UserExists(string name);

    /// <summary>The first identifier in the role-account range that no user and no group uses.</summary>
    int NextFreeRoleId();

    void CreateGroup(string name, int id);

    void CreateRoleAccount(string name, int id);

    void DeleteAccountAndGroup(string name);

    // launchd, in the system domain.
    bool JobIsLoaded(string label);

    CommandResult BootstrapJob(string plistPath);

    CommandResult BootOutJob(string label);

    CommandResult RestartJob(string label);

    // Processes.
    bool ProcessIsRunning(int processId);

    void Terminate(int processId);

    /// <summary>Starts a program and does not wait for it. Used only to bring the old engine back on rollback.</summary>
    void StartDetached(string program, string workingDirectory, IReadOnlyList<string> arguments);

    /// <summary>Runs a program that only reports, by absolute path with an argument list and no shell.</summary>
    CommandResult Run(string program, params string[] arguments);

    /// <summary>Translates an installed path to where it really is. Identity on the real machine.</summary>
    string Locate(string path);
}
