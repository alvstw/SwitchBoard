#:project ../src/executables/SwitchBoard.Installer/SwitchBoard.Installer.csproj
#:property RestorePackagesWithLockFile=false

// Builds a release: one zip that unpacks into a folder of five parts and the documents for a first-time user.
//
//   dotnet run --file tools/bundle.cs -- --version <name> [--runtime osx-arm64|osx-x64] [--output <directory>]
//                                        [--engine-binary <file>] [--skip-verification]
//
//   switchboard-<version>-<runtime>/
//     installer/   switchboard-install      the installer; run from the folder, never installed
//     daemon/      SwitchBoard.Daemon       the API
//     cli/         switchboard              the command that issues access tokens
//     web/         SwitchBoard.WebGateway   serves the dashboard and passes its requests to the daemon
//     dashboard/                            the dashboard: the web page's files
//     *.md, manifest.json
//
// Each of the four programs is published as a single executable for the root-owned .NET runtime. The dashboard is
// built from its locked packages. The manifest lists every file's hash.
//
// Before the zip is kept, tools/verify-release.cs unzips it, has its installer install it into a sandbox, and runs
// every program in it against a real engine on test ports. A release that does not pass is not kept.
//
// It only builds. Nothing is installed, and nothing outside the output directory is kept. Without --output that
// directory is local/releases, which Git ignores.

using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using SwitchBoard.Installer;
using SwitchBoard.Installer.Hosting;
using SwitchBoard.Installer.Release;

[assembly: SupportedOSPlatform("macos")]

var repository = Path.GetDirectoryName(Path.GetDirectoryName(SourcePath())!)!;
var version = Option("--version");
var runtime = Option("--runtime") ?? RuntimeInformation.RuntimeIdentifier;

// Releases are kept in the private, Git-ignored store beside the records that describe them.
var output = Path.GetFullPath(Option("--output") ?? Path.Combine(repository, "local", "releases"));

if (version is null || !ReleaseManifest.IsSafeVersion(version))
{
    Console.Error.WriteLine("Name the release with --version <name>, using letters, digits, dots, and dashes.");
    return 1;
}

if (runtime is not ("osx-arm64" or "osx-x64"))
{
    Console.Error.WriteLine($"'{runtime}' is not a kind of Mac this can be built for. Use osx-arm64 or osx-x64.");
    return 1;
}

var name = $"switchboard-{version}-{runtime}";
var release = Path.Combine(output, name + ".zip");
Directory.CreateDirectory(output);
if (File.Exists(release) || File.Exists(Path.Combine(output, name)) || Directory.Exists(Path.Combine(output, name)))
{
    Console.Error.WriteLine($"{name} already exists in {output}. A release is never rebuilt under the same version; choose another.");
    return 1;
}

var work = Directory.CreateTempSubdirectory("switchboard-build-").FullName;
try
{
    var folder = Path.Combine(work, name);

    // SECURITY INVARIANT: a release is built from exactly the package graph the lock files record. The restore
    // runs once, in locked mode, and fails if any lock file is out of date; nothing is restored again after it.
    Console.WriteLine("Restoring from the lock files...");
    if (Run(repository, "dotnet", "restore", "SwitchBoard.slnx", "--nologo", "--verbosity", "quiet", "-p:RestoreLockedMode=true") != 0)
    {
        Console.Error.WriteLine("The locked restore failed. Run 'dotnet restore' and review the changed lock files.");
        return 1;
    }

    // Each program is published as one executable that runs on the root-owned .NET runtime. Nothing in a release
    // is started through "dotnet".
    foreach (var (project, part) in new[]
    {
        ("SwitchBoard.Installer", "installer"), ("SwitchBoard.Daemon", "daemon"), ("SwitchBoard.Cli", "cli"), ("SwitchBoard.WebGateway", "web"),
    })
    {
        Console.WriteLine($"Publishing {project}...");
        if (Run(
            repository,
            "dotnet",
            "publish", Path.Combine("src", "executables", project), "--configuration", "Release", "--runtime", runtime, "--self-contained", "false",
            "--no-restore", "--output", Path.Combine(folder, part), "--nologo", "--verbosity", "quiet",
            "-p:PublishSingleFile=true", "-p:EnableSingleFileAnalyzer=false", "-p:DebugType=none", "-p:DebugSymbols=false", "-p:GenerateDocumentationFile=false",
            "-p:SatelliteResourceLanguages=en", $"-p:InformationalVersion={version}") != 0)
        {
            Console.Error.WriteLine($"Publishing {project} failed.");
            return 1;
        }
    }

    // The dashboard is built from exactly the packages its lock file records, with no install script run, and
    // its own checks have to pass first: types, lint, tests, and a build that fails on any warning.
    Console.WriteLine("Building the dashboard...");
    var dashboard = Path.Combine(repository, "dashboard");
    if (Run(dashboard, "npm", "ci", "--silent") != 0 || Run(dashboard, "npm", "run", "--silent", "check") != 0)
    {
        Console.Error.WriteLine("Building the dashboard failed.");
        return 1;
    }

    CopyDirectory(Path.Combine(dashboard, "dist"), Path.Combine(folder, "dashboard"));

    // What does not belong in an installed system: a developer's settings, a file for a web server this never
    // runs behind, the index of static assets that only a development host reads, and Finder's own notes.
    foreach (var unwanted in new[] { "appsettings.Development.json", "web.config", "*.staticwebassets.endpoints.json", ".DS_Store" }
        .SelectMany(pattern => Directory.EnumerateFiles(folder, pattern, SearchOption.AllDirectories))
        .ToList())
    {
        File.Delete(unwanted);
    }

    // The documents a first-time user reads sit at the top of the folder, with this release's version and name
    // filled in so that every command in them can be copied as it stands.
    foreach (var document in Directory.EnumerateFiles(Path.Combine(repository, "deploy", "bundle"), "*.md"))
    {
        var text = File.ReadAllText(document)
            .Replace("@VERSION@", version, StringComparison.Ordinal)
            .Replace("@RELEASE@", name, StringComparison.Ordinal);
        if (Regex.Match(text, "@[A-Z_]+@") is { Success: true } leftover)
        {
            Console.Error.WriteLine($"{Path.GetFileName(document)} contains a word the bundle tool does not know: {leftover.Value}.");
            return 1;
        }

        File.WriteAllText(Path.Combine(folder, Path.GetFileName(document)), text);
    }

    var manifest = ReleaseManifest.Describe(version, folder, IsExecutable);
    File.WriteAllBytes(Path.Combine(folder, ReleaseManifest.FileName), manifest.ToJson());

    // Read back the way the installer will read it.
    var problems = new DirectoryReleaseSource(new MacSystem(), folder).Verify();
    if (problems.Count > 0)
    {
        Console.Error.WriteLine("The release does not verify against its own manifest: " + string.Join(" ", problems));
        return 1;
    }

    // Zipped with the system's own tool, which keeps the permission that makes a program runnable and, with -X,
    // nothing else the file system attaches to a file.
    var zipped = Path.Combine(work, name + ".zip");
    if (Run(work, "/usr/bin/zip", "-r", "-X", "-q", zipped, name, "-x", "*.DS_Store") != 0)
    {
        Console.Error.WriteLine("The zip could not be written.");
        return 1;
    }

    // SECURITY INVARIANT: a release is kept only if it has been seen to work: unzipped, installed into a sandbox
    // by its own installer, every program in it started and exercised against a real engine on test ports.
    if (args.Contains("--skip-verification"))
    {
        Console.WriteLine("NOT VERIFIED: --skip-verification was given. Do not hand this zip to anyone.");
    }
    else
    {
        Console.WriteLine("Verifying the release...");
        string[] verification = ["run", "--file", Path.Combine(repository, "tools", "verify-release.cs"), "--", zipped];
        if (Option("--engine-binary") is { } engine)
        {
            verification = [.. verification, "--engine-binary", engine];
        }

        if (Run(repository, "dotnet", verification) != 0)
        {
            Console.Error.WriteLine("The release did not pass verification and was not kept.");
            return 1;
        }
    }

    File.Copy(zipped, release);

    Console.WriteLine();
    Console.WriteLine($"Version   {version}");
    Console.WriteLine($"For       {runtime}");
    Console.WriteLine($"Holds     {manifest.Files.Count} files: the five parts and the documents");
    Console.WriteLine($"Zip       {release}");
    Console.WriteLine($"Size      {new FileInfo(release).Length / 1024.0 / 1024.0:F1} MB");
    Console.WriteLine($"SHA-256   {Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(release)))}");
    return 0;
}
finally
{
    Directory.Delete(work, recursive: true);
}

string? Option(string option) =>
    Array.IndexOf(args, option) is var index and >= 0 && index + 1 < args.Length ? args[index + 1] : null;

// The programs and the native libraries they load are files that can be run. Nothing else is.
static bool IsExecutable(string path) =>
    path is Layout.InstallerProgram or Layout.DaemonProgram or Layout.CliProgram or Layout.WebProgram || path.EndsWith(".dylib", StringComparison.Ordinal);

static string SourcePath([CallerFilePath] string path = "") => path;

static void CopyDirectory(string from, string to)
{
    foreach (var file in Directory.EnumerateFiles(from, "*", SearchOption.AllDirectories))
    {
        var target = Path.Combine(to, Path.GetRelativePath(from, file));
        Directory.CreateDirectory(Path.GetDirectoryName(target)!);
        File.Copy(file, target);
    }
}

static int Run(string workingDirectory, string program, params string[] arguments)
{
    var start = new ProcessStartInfo(program) { WorkingDirectory = workingDirectory, UseShellExecute = false };
    foreach (var argument in arguments)
    {
        start.ArgumentList.Add(argument);
    }

    using var process = Process.Start(start) ?? throw new InvalidOperationException($"{program} could not be started.");
    process.WaitForExit();
    return process.ExitCode;
}
