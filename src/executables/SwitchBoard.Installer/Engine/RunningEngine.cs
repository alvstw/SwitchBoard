using System.Globalization;
using SwitchBoard.Installer.Hosting;

namespace SwitchBoard.Installer.Engine;

/// <summary>An engine process that is running now and was not started by SwitchBoard's own job.</summary>
/// <param name="Arguments">Everything after the program name, as the process was started.</param>
public sealed record RunningEngine(int ProcessId, string Program, IReadOnlyList<string> Arguments, string? WorkingDirectory)
{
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
    public static IReadOnlyList<RunningEngine> Discover(ISystem system, string excludingProgram)
    {
        // Asked for the program alone, each line is a process number and one path, however many spaces the path
        // contains. Splitting a whole command line into words could not tell a path from its arguments.
        var listing = system.Run("/bin/ps", "-axo", "pid=,comm=");
        if (!listing.Succeeded)
        {
            return [];
        }

        var found = new List<RunningEngine>();
        foreach (var line in listing.Output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var separator = line.IndexOf(' ', StringComparison.Ordinal);
            if (separator <= 0 || !int.TryParse(line[..separator], NumberStyles.None, CultureInfo.InvariantCulture, out var processId))
            {
                continue;
            }

            // SwitchBoard's own engine is neither something to adopt nor something to stop.
            var program = line[(separator + 1)..].Trim();
            if (Path.GetFileName(program) != Layout.EngineBinaryName || program == excludingProgram)
            {
                continue;
            }

            found.Add(new RunningEngine(processId, program, ArgumentsOf(system, processId, program), WorkingDirectoryOf(system, processId)));
        }

        return found;
    }

    /// <summary>The file the process is really running, whatever name it was started by.</summary>
    public string? ResolveProgram(ISystem system)
    {
        if (Path.IsPathRooted(Program))
        {
            return Program;
        }

        // Started by bare name, so the name says nothing about which file it is. The system knows: a process
        // has its own executable mapped. Only root may ask this about a process that runs as root.
        var mapped = system.Run("/usr/sbin/lsof", "-a", "-p", ProcessId.ToString(CultureInfo.InvariantCulture), "-d", "txt", "-Fn");
        return mapped.Output.Split('\n')
            .Where(line => line.StartsWith('n'))
            .Select(line => line[1..])
            .FirstOrDefault(path => Path.IsPathRooted(path) && Path.GetFileName(path) == Layout.EngineBinaryName);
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
