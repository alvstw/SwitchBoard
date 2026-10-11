using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;

namespace SwitchBoard.Installer.Hosting;

/// <summary>
/// The real machine. Given a sandbox root it becomes a rehearsal: every path the installer would create is
/// created beneath that root instead, and anything that needs root or changes how the system runs (ownership,
/// accounts, launchd, signals) is noted but not done.
/// </summary>
public sealed class MacSystem(string? sandboxRoot = null) : ISystem
{
    private const string Dscl = "/usr/bin/dscl";
    private const string Launchctl = "/bin/launchctl";
    private const string Ps = "/bin/ps";
    private const int FirstRoleId = 300;
    private const int LastRoleId = 400;

    /// <summary>What a file's name ends in while it is being written, beside where it is renamed to.</summary>
    internal const string Unfinished = ".installing";

    private const UnixFileMode ForItsOwner = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;

    private static readonly CommandResult Rehearsed = new(0, string.Empty, string.Empty);

    // What a rehearsal pretends: it is kept in the sandbox, so a later command sees what an earlier one "did".
    private readonly RehearsalLedger _ledger = RehearsalLedger.Load(sandboxRoot);

    public bool IsPrivileged => sandboxRoot is null;

    /// <summary>What a rehearsal would have done with root's authority, in order.</summary>
    public List<string> Rehearsal { get; } = [];

    public string Locate(string path) => sandboxRoot is null ? path : Path.Join(sandboxRoot, path);

    public PathInfo Stat(string path)
    {
        var real = Locate(path);
        var link = new FileInfo(real).LinkTarget;
        var kind = link is not null ? PathKind.SymbolicLink
            : Directory.Exists(real) ? PathKind.Directory
            : File.Exists(real) ? PathKind.File
            : PathKind.Missing;
        if (kind == PathKind.Missing)
        {
            return PathInfo.Missing;
        }

        if (!IsPrivileged)
        {
            // A rehearsal cannot change ownership, so it reports what the installer asked for.
            return _ledger.Ownership.TryGetValue(path, out var asked)
                ? new PathInfo(kind, asked.Owner, asked.Group, asked.Mode, link)
                : new PathInfo(kind, null, null, null, link);
        }

        // Ownership is not exposed by the base class library. The system's stat reports it for the path itself,
        // without following a symbolic link.
        var stat = Run("/usr/bin/stat", "-f", "%Su %Sg %Lp", real);
        var fields = stat.Output.Trim().Split(' ');
        return stat.Succeeded && fields.Length == 3 && int.TryParse(fields[2], NumberStyles.None, CultureInfo.InvariantCulture, out var mode)
            ? new PathInfo(kind, fields[0], fields[1], mode, link)
            : new PathInfo(kind, null, null, null, link);
    }

    public IReadOnlyList<string> ListDirectory(string path) =>
        Directory.Exists(Locate(path))
            ? [.. Directory.EnumerateFileSystemEntries(Locate(path)).Select(Path.GetFileName).OfType<string>().Order(StringComparer.Ordinal)]
            : [];

    public byte[] ReadFile(string path) => File.ReadAllBytes(Locate(path));

    public void CreateDirectory(string path, string owner, string group, int mode)
    {
        Directory.CreateDirectory(Locate(path));
        Own(path, owner, group, mode);
    }

    public void WriteFile(string path, byte[] content, string owner, string group, int mode)
    {
        var real = Locate(path);
        var temporary = real + Unfinished;
        File.Delete(temporary);
        Place(temporary, real, content, ToFileMode(mode), () => Chown(temporary, owner, group));
        _ledger.Own(path, owner, group, mode);
    }

    // SECURITY INVARIANT: a file is created only if nothing is there, so it is never written through a link or
    // through something left in its place, and it never exists with wider permissions than its final ones. It
    // is made for its owner alone. Whoever creates it is not yet who it is for, and its group is at first the
    // directory's: so it is given its owner and group next, and its mode for a group and for everyone else
    // only after that. Then it is renamed into place, which replaces a name and follows nothing. A key written
    // this way is at no moment readable by anyone who may not read it when it is done.
    /// <summary>
    /// Writes a file under a temporary name and moves it into place. <paramref name="giveToItsOwner"/> is
    /// called while the file is still its creator's alone.
    /// </summary>
    internal static void Place(string temporary, string final, byte[] content, UnixFileMode mode, Action giveToItsOwner)
    {
        using (var stream = new FileStream(temporary, new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, UnixCreateMode = mode & ForItsOwner }))
        {
            stream.Write(content);
        }

        giveToItsOwner();
        File.SetUnixFileMode(temporary, mode);
        File.Move(temporary, final, overwrite: true);
    }

    public void ReplaceLink(string path, string target)
    {
        // A link is replaced by creating its successor beside it and renaming over it. The system call does that
        // in one step and follows neither link, which the class library's own move does not promise.
        var real = Locate(path);
        var temporary = real + ".switching";
        File.Delete(temporary);
        File.CreateSymbolicLink(temporary, target);
        if (Native.Rename(temporary, real) != 0)
        {
            var error = Marshal.GetLastPInvokeError();
            File.Delete(temporary);
            throw new IOException($"{path} could not be pointed at {target} (error {error}).");
        }
    }

    public void Move(string from, string to)
    {
        Directory.Move(Locate(from), Locate(to));
        _ledger.Move(from, to);
    }

    public void Delete(string path)
    {
        // SECURITY INVARIANT: root deletes by descriptor and follows no link. Some of what an installation
        // holds belongs to an account that is not root's, and whoever runs as that account could swap a
        // directory for a link while a deletion by name is on its way down.
        LinkFree.Remove(Locate(path));
        _ledger.Forget(path);
    }

    public bool SourceExists(string path) => File.Exists(path) || Directory.Exists(path);

    public byte[] ReadSourceFile(string path) => File.ReadAllBytes(path);

    public IReadOnlyList<string> ListSourceFiles(string directory) =>
        Directory.Exists(directory) ? [.. Directory.EnumerateFiles(directory, "*", SearchOption.AllDirectories).Order(StringComparer.Ordinal)] : [];

    public Adopted ReadForAdoption(string path, long limit) => LinkFree.Read(path, limit);

    public IReadOnlyList<AdoptedEntry> ReadTreeForAdoption(string directory, AdoptionLimits limits) => LinkFree.ReadTree(directory, limits);

    public bool GroupExists(string name) =>
        _ledger.Has("group:" + name) || Run(Dscl, ".", "-read", "/Groups/" + name, "PrimaryGroupID").Succeeded;

    public bool UserExists(string name) =>
        _ledger.Has("user:" + name) || Run(Dscl, ".", "-read", "/Users/" + name, "UniqueID").Succeeded;

    public int NextFreeRoleId()
    {
        var used = new HashSet<int>();
        foreach (var (records, attribute) in new[] { ("/Users", "UniqueID"), ("/Groups", "PrimaryGroupID") })
        {
            var listing = Run(Dscl, ".", "-list", records, attribute);
            if (!listing.Succeeded)
            {
                throw new InvalidOperationException($"The directory service could not list {records}. {listing.Error.Trim()}");
            }

            foreach (var line in listing.Output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                if (int.TryParse(line.Split(' ', StringSplitOptions.RemoveEmptyEntries)[^1], NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var id))
                {
                    used.Add(id);
                }
            }
        }

        return Enumerable.Range(FirstRoleId, LastRoleId - FirstRoleId + 1).Cast<int?>().FirstOrDefault(id => !used.Contains(id!.Value))
            ?? throw new InvalidOperationException($"No identifier between {FirstRoleId} and {LastRoleId} is free for the service account.");
    }

    public void CreateGroup(string name, int id)
    {
        var record = "/Groups/" + name;
        Privileged("create group " + name, () =>
        {
            Require(Run(Dscl, ".", "-create", record));
            Require(Run(Dscl, ".", "-create", record, "PrimaryGroupID", id.ToString(CultureInfo.InvariantCulture)));
            Require(Run(Dscl, ".", "-create", record, "RealName", "SwitchBoard"));
            Require(Run(Dscl, ".", "-create", record, "Password", "*"));
        });
        _ledger.Note("group:" + name, exists: true);
    }

    public void CreateRoleAccount(string name, int id)
    {
        // A role account: no password, no shell, no home, hidden from the login window.
        var record = "/Users/" + name;
        var number = id.ToString(CultureInfo.InvariantCulture);
        Privileged("create role account " + name, () =>
        {
            Require(Run(Dscl, ".", "-create", record));
            Require(Run(Dscl, ".", "-create", record, "UniqueID", number));
            Require(Run(Dscl, ".", "-create", record, "PrimaryGroupID", number));
            Require(Run(Dscl, ".", "-create", record, "UserShell", "/usr/bin/false"));
            Require(Run(Dscl, ".", "-create", record, "NFSHomeDirectory", "/var/empty"));
            Require(Run(Dscl, ".", "-create", record, "RealName", "SwitchBoard"));
            Require(Run(Dscl, ".", "-create", record, "Password", "*"));
            Require(Run(Dscl, ".", "-create", record, "IsHidden", "1"));
        });
        _ledger.Note("user:" + name, exists: true);
    }

    public void DeleteAccountAndGroup(string name)
    {
        Privileged("delete role account and group " + name, () =>
        {
            Run(Dscl, ".", "-delete", "/Users/" + name);
            Run(Dscl, ".", "-delete", "/Groups/" + name);
        });
        _ledger.Note("user:" + name, exists: false);
        _ledger.Note("group:" + name, exists: false);
    }

    public bool JobIsLoaded(string label) =>
        IsPrivileged ? Run(Launchctl, "print", "system/" + label).Succeeded : _ledger.Has("job:" + label);

    public CommandResult BootstrapJob(string plistPath)
    {
        if (IsPrivileged)
        {
            return Run(Launchctl, "bootstrap", "system", plistPath);
        }

        // A job that is loaded is a fact that holds or does not. Loading it is an event as well: a job that is
        // unloaded and loaded again at once, which is how a changed definition is taken up, is loaded before
        // and after. So each load is numbered, and whoever stands in for launchd starts the job's program
        // again, from its definition as it is then, at every new number.
        Rehearsal.Add("launchctl bootstrap system " + plistPath);
        var label = Path.GetFileNameWithoutExtension(plistPath);
        _ledger.Note("job:" + label, exists: true);
        _ledger.Count("load:" + label);
        return Rehearsed;
    }

    public CommandResult BootOutJob(string label)
    {
        if (IsPrivileged)
        {
            return Run(Launchctl, "bootout", "system/" + label);
        }

        Rehearsal.Add("launchctl bootout system/" + label);
        _ledger.Note("job:" + label, exists: false);
        return Rehearsed;
    }

    public CommandResult RestartJob(string label)
    {
        if (IsPrivileged)
        {
            return Run(Launchctl, "kickstart", "-k", "system/" + label);
        }

        Rehearsal.Add("launchctl kickstart -k system/" + label);
        _ledger.Count("restart:" + label);
        return Rehearsed;
    }

    public bool ProcessIsRunning(int processId) =>
        IsPrivileged && Run("/bin/kill", "-0", processId.ToString(CultureInfo.InvariantCulture)).Succeeded;

    public IReadOnlyList<int> ProcessesOf(string account)
    {
        // A rehearsal created no account, and names no process of the machine it happens to be run on.
        if (!IsPrivileged)
        {
            return [];
        }

        // An account the system does not know has no process. One it knows is looked for by its number, which
        // is what a process carries.
        var known = Run("/usr/bin/id", "-u", account);
        if (!known.Succeeded)
        {
            return [];
        }

        var listing = Run(Ps, "-axo", "pid=,uid=,ruid=");
        return listing.Succeeded && long.TryParse(known.Output.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var userId)
            ? ProcessesWith(listing.Output, userId)
            : throw new InvalidOperationException($"The processes of {account} could not be listed. {listing.Error.Trim()}");
    }

    /// <summary>
    /// The processes that carry a user id, in a listing of process, user id, and real user id. A line that
    /// cannot be read stops it: a process that could not be seen is not one that is known to be gone.
    /// </summary>
    internal static IReadOnlyList<int> ProcessesWith(string listing, long userId)
    {
        var found = new List<int>();
        foreach (var line in listing.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var fields = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (fields.Length != 3
                || !int.TryParse(fields[0], NumberStyles.None, CultureInfo.InvariantCulture, out var processId)
                || !long.TryParse(fields[1], NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var effective)
                || !long.TryParse(fields[2], NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var real))
            {
                throw new InvalidOperationException($"The list of processes could not be read at '{line}'.");
            }

            if (effective == userId || real == userId)
            {
                found.Add(processId);
            }
        }

        return found;
    }

    public void Terminate(int processId) =>
        Privileged($"terminate process {processId}", () => Run("/bin/kill", "-TERM", processId.ToString(CultureInfo.InvariantCulture)));

    public CommandResult Run(string program, params string[] arguments)
    {
        var start = Describe(program, arguments);
        start.RedirectStandardOutput = true;
        start.RedirectStandardError = true;

        using var process = Process.Start(start) ?? throw new InvalidOperationException($"{program} could not be started.");
        var output = process.StandardOutput.ReadToEndAsync();
        var error = process.StandardError.ReadToEndAsync();
        process.WaitForExit();
        return new CommandResult(process.ExitCode, output.GetAwaiter().GetResult(), error.GetAwaiter().GetResult());
    }

    // SECURITY INVARIANT: programs are started by absolute path, with an argument list and no shell, and with an
    // environment that holds nothing but a fixed search path. Nothing the installer was given can become part of
    // a command line that a shell would interpret, and nothing in the invoking environment reaches a child.
    private static ProcessStartInfo Describe(string program, IReadOnlyList<string> arguments)
    {
        if (!Path.IsPathRooted(program))
        {
            throw new ArgumentException($"'{program}' is not an absolute path.", nameof(program));
        }

        var start = new ProcessStartInfo(program) { UseShellExecute = false };
        foreach (var argument in arguments)
        {
            start.ArgumentList.Add(argument);
        }

        start.Environment.Clear();
        start.Environment["PATH"] = "/usr/bin:/bin:/usr/sbin:/sbin";
        return start;
    }

    private void Own(string path, string owner, string group, int mode)
    {
        var real = Locate(path);
        File.SetUnixFileMode(real, ToFileMode(mode));
        Chown(real, owner, group);
        _ledger.Own(path, owner, group, mode);
    }

    private void Chown(string realPath, string owner, string group)
    {
        if (IsPrivileged)
        {
            Require(Run("/usr/sbin/chown", "-h", $"{owner}:{group}", realPath));
        }
    }

    private void Privileged(string description, Action action)
    {
        if (IsPrivileged)
        {
            action();
        }
        else
        {
            Rehearsal.Add(description);
        }
    }

    private static void Require(CommandResult result)
    {
        if (!result.Succeeded)
        {
            throw new InvalidOperationException($"A system command failed with exit code {result.ExitCode}. {result.Error.Trim()}");
        }
    }

    private static UnixFileMode ToFileMode(int octalMode) =>
        (UnixFileMode)Convert.ToInt32(octalMode.ToString(CultureInfo.InvariantCulture), 8);
}

/// <summary>
/// What a rehearsal cannot really do, written down instead: who would own each path, and which accounts and jobs
/// would exist. On the real machine it holds nothing and writes nothing.
/// </summary>
internal sealed class RehearsalLedger
{
    private const string FileName = ".switchboard-rehearsal";

    private readonly string? _file;
    private readonly HashSet<string> _facts = new(StringComparer.Ordinal);

    private RehearsalLedger(string? file) => _file = file;

    public Dictionary<string, (string Owner, string Group, int Mode)> Ownership { get; } = new(StringComparer.Ordinal);

    public static RehearsalLedger Load(string? sandboxRoot)
    {
        var ledger = new RehearsalLedger(sandboxRoot is null ? null : Path.Combine(sandboxRoot, FileName));
        if (ledger._file is null || !File.Exists(ledger._file))
        {
            return ledger;
        }

        foreach (var line in File.ReadAllLines(ledger._file))
        {
            var fields = line.Split('\t');
            if (fields is ["own", var path, var owner, var group, var mode] && int.TryParse(mode, NumberStyles.None, CultureInfo.InvariantCulture, out var bits))
            {
                ledger.Ownership[path] = (owner, group, bits);
            }
            else if (fields is ["fact", var fact])
            {
                ledger._facts.Add(fact);
            }
        }

        return ledger;
    }

    public bool Has(string fact) => _facts.Contains(fact);

    public void Note(string fact, bool exists)
    {
        if (exists ? _facts.Add(fact) : _facts.Remove(fact))
        {
            Save();
        }
    }

    /// <summary>
    /// Writes down that something was asked for once more. A job that is loaded is a fact that holds or does
    /// not; a restart is an event, so each one is numbered, and whoever stands in for launchd can see a new one.
    /// </summary>
    public void Count(string what)
    {
        _facts.Add($"{what}#{_facts.Count(fact => fact.StartsWith(what + "#", StringComparison.Ordinal)) + 1}");
        Save();
    }

    public void Own(string path, string owner, string group, int mode)
    {
        Ownership[path] = (owner, group, mode);
        Save();
    }

    public void Move(string from, string to)
    {
        foreach (var moved in Beneath(from))
        {
            Ownership[to + moved[from.Length..]] = Ownership[moved];
            Ownership.Remove(moved);
        }

        Save();
    }

    public void Forget(string path)
    {
        foreach (var removed in Beneath(path))
        {
            Ownership.Remove(removed);
        }

        Save();
    }

    private List<string> Beneath(string path) =>
        [.. Ownership.Keys.Where(key => key == path || key.StartsWith(path + "/", StringComparison.Ordinal))];

    private void Save()
    {
        if (_file is null || !Directory.Exists(Path.GetDirectoryName(_file)))
        {
            return;
        }

        File.WriteAllLines(
            _file,
            Ownership.OrderBy(entry => entry.Key, StringComparer.Ordinal)
                .Select(entry => string.Join('\t', "own", entry.Key, entry.Value.Owner, entry.Value.Group, entry.Value.Mode.ToString(CultureInfo.InvariantCulture)))
                .Concat(_facts.Order(StringComparer.Ordinal).Select(fact => "fact\t" + fact)));
    }
}
