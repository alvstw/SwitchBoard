#:property RestorePackagesWithLockFile=false

// Runs SwitchBoard's programs in a clean Linux container, with Podman, the way they are meant to run: the engine as
// real root with a tunnel, the daemon and the web gateway each under an account of its own.
//
//   dotnet run --file tools/container-check.cs [-- --engine-image <image>]
//
// It exists because two things cannot be tried on a developer's Mac without root: starting the programs as their
// own accounts, and seeing that those accounts can reach exactly what they should. In a container this process is
// root, so both can be done for real, and the operating system, not SwitchBoard, enforces the answers.
//
// What it does not check: the installer and launchd. Those are macOS's, and macOS cannot run in a container. The
// programs are built here for Linux from the same sources; they are not the files of a macOS release.

using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

var repository = Path.GetDirectoryName(Path.GetDirectoryName(SourcePath())!)!;
var runtime = RuntimeInformation.OSArchitecture == Architecture.Arm64 ? "linux-arm64" : "linux-x64";
var engineImage = Array.IndexOf(args, "--engine-image") is var index and >= 0 && index + 1 < args.Length ? args[index + 1] : null;
var work = Directory.CreateTempSubdirectory("switchboard-container-").FullName;
var image = "localhost/switchboard-check:" + Path.GetFileName(work).ToLowerInvariant();

try
{
    // Publishing for another system changes what a restore produces. It is done in a copy, so the repository's own
    // lock files and build output are left exactly as they are.
    var copy = Path.Combine(work, "repo");
    string[] left = ["bin", "obj", "node_modules", "local", ".git", "dist", ".idea"];
    foreach (var file in Directory.EnumerateFiles(repository, "*", new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = FileAttributes.None })
        .Where(file => !Path.GetRelativePath(repository, file).Split(Path.DirectorySeparatorChar).Any(left.Contains)))
    {
        var target = Path.Combine(copy, Path.GetRelativePath(repository, file));
        Directory.CreateDirectory(Path.GetDirectoryName(target)!);
        File.Copy(file, target);
    }

    var context = Path.Combine(work, "context");
    foreach (var (project, part) in new[] { ("SwitchBoard.Daemon", "daemon"), ("SwitchBoard.Cli", "cli"), ("SwitchBoard.WebGateway", "web") })
    {
        Console.WriteLine($"Publishing {project} for {runtime}...");
        if (Run(copy, "dotnet", "publish", Path.Combine("src", "executables", project), "--configuration", "Release", "--runtime", runtime, "--self-contained", "false",
                "--output", Path.Combine(context, "payload", part), "--nologo", "--verbosity", "quiet",
                "-p:PublishSingleFile=true", "-p:EnableSingleFileAnalyzer=false", "-p:DebugType=none", "-p:DebugSymbols=false", $"-p:RuntimeIdentifiers={runtime}") != 0)
        {
            return 1;
        }
    }

    Console.WriteLine("Building the dashboard...");
    var dashboard = Path.Combine(repository, "dashboard");
    if (Run(dashboard, "npm", "ci", "--silent") != 0 || Run(dashboard, "npm", "run", "--silent", "build") != 0)
    {
        return 1;
    }

    foreach (var file in Directory.EnumerateFiles(Path.Combine(dashboard, "dist"), "*", SearchOption.AllDirectories))
    {
        var target = Path.Combine(context, "payload", "dashboard", Path.GetRelativePath(Path.Combine(dashboard, "dist"), file));
        Directory.CreateDirectory(Path.GetDirectoryName(target)!);
        File.Copy(file, target);
    }

    foreach (var file in new[] { "Containerfile", "check.sh" })
    {
        File.Copy(Path.Combine(repository, "tools", "container-check", file), Path.Combine(context, file));
    }

    Console.WriteLine("Building the container image...");
    string[] build = engineImage is null ? ["build", "--quiet", "--tag", image, context] : ["build", "--quiet", "--build-arg", $"ENGINE_IMAGE={engineImage}", "--tag", image, context];
    if (Run(work, "podman", build) != 0)
    {
        Console.Error.WriteLine("The image could not be built. Is Podman running, and can it reach the registries?");
        return 1;
    }

    // The engine makes a tunnel device, which needs the right to administer the container's own network and the
    // device node. Both are confined to the container.
    Console.WriteLine("Running the checks in a container...");
    return Run(work, "podman", "run", "--rm", "--cap-add", "NET_ADMIN", "--device", "/dev/net/tun", image);
}
finally
{
    Run(work, "podman", "rmi", "--force", image);
    Directory.Delete(work, recursive: true);
}

static string SourcePath([CallerFilePath] string path = "") => path;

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
