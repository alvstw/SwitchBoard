using System.Globalization;
using SwitchBoard.Installer.Hosting;

namespace SwitchBoard.Installer.Engine;

/// <summary>An engine process that is running now and was not started by SwitchBoard's own job.</summary>
/// <param name="Arguments">Everything after the program name, as the process was started.</param>
/// <param name="Account">The account the process runs as, as the system names it.</param>
/// <param name="RunsAsRoot">Whether root started it and it still runs as root: both of its user ids are root's.</param>
public sealed record RunningEngine(int ProcessId, string Program, IReadOnlyList<string> Arguments, string? WorkingDirectory, string Account, bool RunsAsRoot)
{
    private const string RootUserId = "0";

    /// <summary>The engine's home directory: its <c>-d</c> argument, resolved against where it was started.</summary>
    public string? Home
    {
        get
        {
            var index = Arguments.ToList().IndexOf("-d");
            if (index < 0 || index + 1 >= Arguments.Count)
            {
                return null;
            }

            var home = Arguments[index + 1];
            return Path.IsPathRooted(home) ? Path.GetFullPath(home)
                : WorkingDirectory is null ? null
                : Path.GetFullPath(Path.Combine(WorkingDirectory, home));
        }
    }

    /// <summary>
    /// Finds the engine by looking at what is running. This is what makes the installation generic: nobody has
    /// to say where the existing engine keeps its files, because as root the installer can see for itself.
    /// </summary>
    // SECURITY INVARIANT: a process is found with the account it runs as, because its name proves nothing:
    // any account can start a program called by the engine's name. Only one that root started and that runs as
    // root can be the engine this Mac depends on, and only such a one is adopted without being named. What it
    // was started from, and on which configuration, becomes what root runs at every boot.
    public static IReadOnlyList<RunningEngine> Discover(ISystem system, string excludingProgram)
    {
        // Asked for the program alone and last, each line is a process number, its two user ids, its account,
        // and one path, however many spaces the path contains. Splitting a whole command line into words could
        // not tell a path from its arguments.
        var listing = system.Run("/bin/ps", "-axo", "pid=,uid=,ruid=,user=,comm=");
        if (!listing.Succeeded)
        {
            return [];
        }

        var found = new List<RunningEngine>();
        foreach (var line in listing.Output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (line.Split(' ', 5, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries) is not [var id, var effective, var real, var account, var program]
                || !int.TryParse(id, NumberStyles.None, CultureInfo.InvariantCulture, out var processId))
            {
                continue;
            }

            // SwitchBoard's own engine is neither something to adopt nor something to stop.
            if (Path.GetFileName(program) != Layout.EngineBinaryName || program == excludingProgram)
            {
                continue;
            }

            // A user id that cannot be read is not root's.
            found.Add(new RunningEngine(
                processId,
                program,
                ArgumentsOf(system, processId, program),
                WorkingDirectoryOf(system, processId),
                account,
                RunsAsRoot: effective == RootUserId && real == RootUserId));
        }

        return found;
    }

    /// <summary>
    /// Says what was found, for an engine that is not adopted because of who runs it. Whoever started the
    /// process chose what it is called, so nothing in that name steers the terminal it is said on.
    /// </summary>
    public static string Describe(IEnumerable<RunningEngine> engines) => string.Join(
        " ",
        engines.Select(engine => engine.RunsAsRoot
            ? $"Process {engine.ProcessId}, {LinkFree.Plain(engine.Program)}, runs as root."
            : $"Process {engine.ProcessId}, {LinkFree.Plain(engine.Program)}, runs as {LinkFree.Plain(engine.Account)}, not as root."));

    /// <summary>The file the process is really running, whatever name it was started by.</summary>
    public string? ResolveProgram(ISystem system)
    {
        // The system knows which file it is: a process has its own executable mapped, and that is named as the
        // file itself, with no link on the way. The name a process was started by may be bare, or a link to the
        // file, which is not followed when the file is adopted. Only root may ask this about a process that
        // runs as root; where the system does not say, a full path the process was started by is all there is.
        var mapped = system.Run("/usr/sbin/lsof", "-a", "-p", ProcessId.ToString(CultureInfo.InvariantCulture), "-d", "txt", "-Fn");
        return mapped.Output.Split('\n')
            .Where(line => line.StartsWith('n'))
            .Select(line => line[1..])
            .FirstOrDefault(path => Path.IsPathRooted(path) && Path.GetFileName(path) == Layout.EngineBinaryName)
            ?? (Path.IsPathRooted(Program) ? Program : null);
    }

    // Arguments are told apart by spaces, which is all the system offers. One that itself contains a space is
    // read wrongly, and the installation then stops at a home it cannot find rather than adopting the wrong one.
    private static string[] ArgumentsOf(ISystem system, int processId, string program)
    {
        var command = system.Run("/bin/ps", "-o", "command=", "-p", processId.ToString(CultureInfo.InvariantCulture)).Output.Trim();
        var arguments = command.StartsWith(program, StringComparison.Ordinal)
            ? command[program.Length..]
            : command[Math.Max(command.IndexOf(' ', StringComparison.Ordinal), 0)..];
        return arguments.Split(' ', StringSplitOptions.RemoveEmptyEntries);
    }

    private static string? WorkingDirectoryOf(ISystem system, int processId)
    {
        // Only root can see where another account's process was started; without it the answer is unknown.
        var result = system.Run("/usr/sbin/lsof", "-a", "-p", processId.ToString(CultureInfo.InvariantCulture), "-d", "cwd", "-Fn");
        return result.Output.Split('\n').FirstOrDefault(line => line.StartsWith('n'))?[1..] is { Length: > 0 } directory ? directory : null;
    }
}
