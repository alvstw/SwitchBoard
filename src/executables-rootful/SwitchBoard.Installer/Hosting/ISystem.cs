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
/// What root met where it was asked to adopt a file from a place that an account other than root can write.
/// Callers decide by the type: nothing is copied but <see cref="Content"/>.
/// </summary>
public abstract record Adopted
{
    /// <summary>A regular file known by one name, read through the same descriptor on which that was seen.</summary>
    public sealed record Content(byte[] Bytes) : Adopted;

    public sealed record Missing : Adopted;

    /// <summary>Another process holds the file locked for itself. It is not read around that lock.</summary>
    public sealed record Held : Adopted;

    /// <summary>Something root does not copy. <paramref name="Met"/> says what was met, by name.</summary>
    public sealed record Refused(string Met) : Adopted;
}

/// <param name="RelativePath">Where it is beneath the directory that was asked for, with <c>/</c> between its parts. Empty for the directory itself.</param>
public sealed record AdoptedEntry(string RelativePath, Adopted What);

/// <summary>
/// How much root reads from a place another account can write: a file's size, and for a directory how many
/// files and directories, how many bytes in all, and how deep. They are sized for an engine and its files on
/// one person's Mac.
/// </summary>
public sealed record AdoptionLimits(long FileBytes, long ConfigurationBytes, int TreeEntries, long TreeBytes, int TreeDepth)
{
    private const long Megabyte = 1024 * 1024;

    public static AdoptionLimits Default { get; } = new(256 * Megabyte, 16 * Megabyte, 5_000, 256 * Megabyte, 16);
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

    /// <summary>
    /// Writes a file under a temporary name and renames it into place, so it is never seen half written. Until
    /// it has its owner and group it is its creator's alone, so it is never readable by anyone who may not
    /// read it when it is done, and it is never written through a link.
    /// </summary>
    void WriteFile(string path, byte[] content, string owner, string group, int mode);

    /// <summary>Points a symbolic link at a new target in one step.</summary>
    void ReplaceLink(string path, string target);

    void Move(string from, string to);

    /// <summary>
    /// Removes a file, a link, or a directory with everything in it. A link is removed and never followed, and
    /// nothing outside the directory that was named is touched, whatever is put in the way while it runs.
    /// </summary>
    void Delete(string path);

    // Files that the installer is given by the administrator: the release.
    bool SourceExists(string path);

    byte[] ReadSourceFile(string path);

    IReadOnlyList<string> ListSourceFiles(string directory);

    // Files that the installer adopts from where an account other than root can write: the old engine's.

    /// <summary>
    /// Reads a file to adopt it. No symbolic link is followed, in the file or in any directory on the way, and
    /// only a regular file known by one name and no larger than <paramref name="limit"/> is read.
    /// </summary>
    Adopted ReadForAdoption(string path, long limit);

    /// <summary>
    /// Reads every file beneath a directory to adopt it, by the same rule for each. What is not read is in the
    /// answer as what was met. A directory that is not there is an empty answer.
    /// </summary>
    IReadOnlyList<AdoptedEntry> ReadTreeForAdoption(string directory, AdoptionLimits limits);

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

    /// <summary>The processes that run as an account, by either of its two user ids. None in a rehearsal.</summary>
    IReadOnlyList<int> ProcessesOf(string account);

    void Terminate(int processId);

    // SECURITY INVARIANT: this is the only way the installer starts a program, and it waits for it. Nothing
    // here starts a program and leaves it running: what runs after the installer has ended is a job of launchd.
    /// <summary>Runs a program that only reports, by absolute path with an argument list and no shell.</summary>
    CommandResult Run(string program, params string[] arguments);

    /// <summary>Translates an installed path to where it really is. Identity on the real machine.</summary>
    string Locate(string path);
}
