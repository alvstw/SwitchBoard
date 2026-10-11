#:property RestorePackagesWithLockFile=false

// The repository's checks, whole and in order: what a change is held to before it is said to be done.
//
//   dotnet run --file tools/check.cs
//
//   1. dotnet restore SwitchBoard.slnx --locked-mode
//        Exactly the packages the lock files record: one that differs stops it here.
//   2. dotnet build SwitchBoard.slnx --no-restore
//        Warnings are errors, so this is the compiler's and the analyzers' whole verdict.
//   3. dotnet test SwitchBoard.slnx --no-build
//        Every test. They hold the generated handler code to what the modules generate now, so nothing else
//        checks that.
//   4. dotnet format SwitchBoard.slnx --verify-no-changes --no-restore
//   5. npm ci, in dashboard
//        Exactly the packages its lock file records, and none of their install scripts: dashboard/.npmrc.
//   6. npm run check, in dashboard
//        Types, lint, tests, and the build, each with its warnings as errors.
//
// It stops at the first step that fails, and says which, and how long each step took. It takes no option, and
// so none that leaves a step out: what passes here has passed all six.
//
// It runs each step as this machine would run it, and hides nothing from it. A build runner says that it is one,
// with CI, and the repository's build then restores from the lock files alone and maps its paths: that is how
// the checks are meant to run there, so it is left as it is. The release tool is the one that takes that word
// away, because a release has to be the same wherever it is built.
//
// It leaves with 0 when every step passed, 1 when one failed, and 2 when it was asked wrongly.

using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;

const string Usage = "Usage: dotnet run --file tools/check.cs";

if (args.Length > 0)
{
    Console.Error.WriteLine($"This takes nothing, and was given '{args[0]}'. No option leaves a check out.");
    Console.Error.WriteLine();
    Console.Error.WriteLine(Usage);
    return 2;
}

// Where the repository is: two directories above this file, which .NET names to a file-based program it starts.
// The path the compiler writes into a program for its own source is not asked: where CI is set, as on a build
// runner, the build maps source paths, and that one reads "/_/tools/check.cs".
if (AppContext.GetData("EntryPointFilePath") is not string startedFrom || !File.Exists(startedFrom)
    || Path.GetDirectoryName(Path.GetDirectoryName(Path.GetFullPath(startedFrom))) is not { } repository
    || !File.Exists(Path.Combine(repository, "SwitchBoard.slnx")))
{
    Console.Error.WriteLine("This tool cannot tell where the repository is: .NET did not name the file it was started from, or that file is not in the repository's tools directory. Run it as: dotnet run --file tools/check.cs");
    return 1;
}

var dashboard = Path.Combine(repository, "dashboard");
(string Name, string Directory, string Program, string[] Arguments)[] steps =
[
    ("Restore, from the lock files alone", repository, "dotnet", ["restore", "SwitchBoard.slnx", "--locked-mode"]),
    ("Build, with warnings as errors", repository, "dotnet", ["build", "SwitchBoard.slnx", "--no-restore"]),
    ("Test", repository, "dotnet", ["test", "SwitchBoard.slnx", "--no-build"]),
    ("Format, changing nothing", repository, "dotnet", ["format", "SwitchBoard.slnx", "--verify-no-changes", "--no-restore"]),
    ("Dashboard: install, from its lock file alone", dashboard, "npm", ["ci"]),
    ("Dashboard: check", dashboard, "npm", ["run", "check"]),
];

var took = new List<(string Name, TimeSpan Time, bool Passed)>();
var whole = Stopwatch.StartNew();
for (var number = 1; number <= steps.Length; number++)
{
    var (name, directory, program, arguments) = steps[number - 1];
    Console.WriteLine($"==> {number} of {steps.Length}: {name}");
    Console.WriteLine($"    {program} {string.Join(' ', arguments)}{(directory == repository ? string.Empty : ", in " + Path.GetRelativePath(repository, directory))}");

    var clock = Stopwatch.StartNew();
    var left = Run(directory, program, arguments);
    took.Add((name, clock.Elapsed, left == 0));
    if (left != 0)
    {
        Console.WriteLine();
        Said(took);
        Console.Error.WriteLine($"FAILED at step {number} of {steps.Length}, {name}: {program} {string.Join(' ', arguments)} left with {(left < 0 ? "no exit code, because it could not be started" : left.ToString(CultureInfo.InvariantCulture))}. The steps after it were not run.");
        return 1;
    }

    Console.WriteLine();
}

Said(took);
Console.WriteLine($"PASSED: all {steps.Length} checks, in {Shown(whole.Elapsed)}.");
return 0;

// Each step that was run, with whether it passed and how long it took.
static void Said(List<(string Name, TimeSpan Time, bool Passed)> took)
{
    foreach (var (name, time, passed) in took)
    {
        Console.WriteLine($"  {(passed ? "ok     " : "FAILED ")} {Shown(time),7}  {name}");
    }
}

static string Shown(TimeSpan time) =>
    string.Create(CultureInfo.InvariantCulture, $"{(int)time.TotalMinutes}:{time.Seconds:00}.{time.Milliseconds / 100}");

// Runs a program in a directory, with this program's own environment whole, and lets it write where this writes.
// What it left with, or less than nothing when it could not be started.
static int Run(string workingDirectory, string program, string[] arguments)
{
    var start = new ProcessStartInfo(program) { WorkingDirectory = workingDirectory, UseShellExecute = false };
    foreach (var argument in arguments)
    {
        start.ArgumentList.Add(argument);
    }

    try
    {
        using var process = Process.Start(start);
        if (process is null)
        {
            Console.Error.WriteLine($"{program} could not be started.");
            return -1;
        }

        process.WaitForExit();
        return process.ExitCode;
    }
    catch (Win32Exception notStarted)
    {
        Console.Error.WriteLine($"{program} could not be started: {notStarted.Message}");
        return -1;
    }
}
