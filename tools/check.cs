#:property RestorePackagesWithLockFile=false

// Run every Next check, in order, from the repository containing this file.
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Text.RegularExpressions;

const string Solution = "SwitchBoard.slnx";
const string LicenseFile = "LICENSE";
const string NoticeFile = "NOTICE";
const string ThirdPartyNotice = "release/documents/THIRD-PARTY-LICENSES.md";

if (args.Length != 0)
{
    Console.Error.WriteLine("Usage: dotnet run --file tools/check.cs");
    return 2;
}

if (AppContext.GetData("EntryPointFilePath") is not string file ||
    Path.GetDirectoryName(Path.GetDirectoryName(Path.GetFullPath(file))) is not { } repository ||
    !File.Exists(Path.Combine(repository, Solution)))
{
    Console.Error.WriteLine($"Cannot locate {Solution} above the tools directory.");
    return 1;
}

(string Name, Action Check)[] steps =
[
    ("Locked restore", () => Dotnet("restore", Solution, "--locked-mode")),
    ("Build", () => Dotnet("build", Solution, "--no-restore")),
    ("Test", () => Dotnet("test", Solution, "--no-build", "--verbosity", "minimal")),
    ("Format", () => Dotnet("format", Solution, "--verify-no-changes", "--no-restore")),
    ("Source hygiene", () => CheckSources(Path.Combine(repository, "src"))),
    ("License and notices", () => CheckLicenses(repository)),
    ("Dashboard install", () => Npm("ci", "--no-audit", "--no-fund")),
    ("Dashboard check", () => Npm("run", "check")),
];

var results = new List<(string Name, TimeSpan Time, bool Passed)>();
var whole = Stopwatch.StartNew();
foreach (var (name, check) in steps)
{
    Console.WriteLine($"==> {results.Count + 1} of {steps.Length}: {name}");
    var clock = Stopwatch.StartNew();
    try
    {
        check();
        results.Add((name, clock.Elapsed, true));
    }
    catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or Win32Exception)
    {
        results.Add((name, clock.Elapsed, false));
        Console.Error.WriteLine($"FAILED at {name}: {error.Message}");
        break;
    }
}

foreach (var (name, time, passed) in results)
{
    Console.WriteLine($"  {(passed ? "ok" : "FAILED"),-6} {Shown(time),7}  {name}");
}

var success = results[^1].Passed;
Console.WriteLine($"{(success ? "PASSED" : "FAILED")}: ran {results.Count} of {steps.Length} checks in {Shown(whole.Elapsed)}.");
return success ? 0 : 1;

static string Shown(TimeSpan time) =>
    string.Create(CultureInfo.InvariantCulture, $"{(int)time.TotalMinutes}:{time.Seconds:00}.{time.Milliseconds / 100}");

void Dotnet(params string[] arguments)
{
    Console.WriteLine($"    dotnet {string.Join(' ', arguments)}");
    var start = new ProcessStartInfo("dotnet") { WorkingDirectory = repository, UseShellExecute = false };
    foreach (var argument in arguments)
    {
        start.ArgumentList.Add(argument);
    }

    using var process = Process.Start(start) ?? throw new IOException("Could not start dotnet.");
    process.WaitForExit();
    if (process.ExitCode != 0)
    {
        throw new IOException($"dotnet {arguments[0]} exited with {process.ExitCode}.");
    }
}

void Npm(params string[] arguments)
{
    Console.WriteLine($"    npm {string.Join(' ', arguments)}");
    var start = new ProcessStartInfo("npm")
    {
        WorkingDirectory = Path.Combine(repository, "dashboard"),
        UseShellExecute = false,
    };
    foreach (var argument in arguments)
    {
        start.ArgumentList.Add(argument);
    }

    using var process = Process.Start(start) ?? throw new IOException("Could not start npm.");
    process.WaitForExit();
    if (process.ExitCode != 0)
    {
        throw new IOException($"npm {arguments[0]} exited with {process.ExitCode}.");
    }
}

static void CheckSources(string directory)
{
    foreach (var path in Directory.EnumerateFileSystemEntries(directory))
    {
        var attributes = File.GetAttributes(path);
        if (attributes.HasFlag(FileAttributes.Directory) && Path.GetFileName(path) is "bin" or "obj")
        {
            continue;
        }

        if (attributes.HasFlag(FileAttributes.ReparsePoint))
        {
            throw new InvalidDataException($"Cannot check a symbolic link in the source tree: {path}");
        }

        if (attributes.HasFlag(FileAttributes.Directory))
        {
            CheckSources(path);
            continue;
        }

        var pattern = Path.GetExtension(path) switch
        {
            ".cs" => @"#\s*pragma\s+warning\b|SuppressMessage|\bDateTime(?:Offset)?\s*\.\s*(?:UtcNow|Now)\b",
            ".csproj" => @"(?i)\bNoWarn\b",
            _ => null,
        };
        if (pattern is null)
        {
            continue;
        }

        var source = File.ReadAllText(path);
        var match = Regex.Match(source, pattern);
        if (match.Success)
        {
            var line = source.AsSpan(0, match.Index).Count('\n') + 1;
            throw new InvalidDataException($"{path}:{line} contains {match.Value}.");
        }
    }
}

static void CheckLicenses(string repository)
{
    var licensePath = Path.Combine(repository, LicenseFile);
    if (!File.Exists(licensePath))
    {
        throw new InvalidDataException($"{LicenseFile} is missing.");
    }

    var licenseText = File.ReadAllText(licensePath);
    if (!licenseText.Contains("Apache License", StringComparison.Ordinal) ||
        !licenseText.Contains("Version 2.0", StringComparison.Ordinal) ||
        licenseText.Contains("AGENTS.md", StringComparison.OrdinalIgnoreCase))
    {
        throw new InvalidDataException($"{LicenseFile} is not a valid Apache-2.0 license or names repository instructions.");
    }

    var noticePath = Path.Combine(repository, NoticeFile);
    if (!File.Exists(noticePath))
    {
        throw new InvalidDataException($"{NoticeFile} is missing.");
    }

    var noticeText = File.ReadAllText(noticePath);
    if (string.IsNullOrWhiteSpace(noticeText) ||
        noticeText.Contains("AGENTS.md", StringComparison.OrdinalIgnoreCase))
    {
        throw new InvalidDataException($"{NoticeFile} is empty or names repository instructions.");
    }

    var thirdPartyPath = Path.Combine(repository, ThirdPartyNotice);
    if (!File.Exists(thirdPartyPath) || File.ReadAllText(thirdPartyPath).Contains("AGENTS.md", StringComparison.OrdinalIgnoreCase))
    {
        throw new InvalidDataException($"{ThirdPartyNotice} is missing or names the repository instructions.");
    }
}
