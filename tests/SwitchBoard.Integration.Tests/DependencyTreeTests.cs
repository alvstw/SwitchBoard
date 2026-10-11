using System.Text.Json;
using System.Text.RegularExpressions;
using SwitchBoard.CodeGen;

namespace SwitchBoard.Integration.Tests;

/// <summary>
/// A program that runs as root has a dependency tree of its own, and it is as small as it can be. Nothing the
/// rest of the product takes on can reach a root process, and nothing else is built on a root program. The one
/// thing both sides share is the foundation: libraries that depend on nothing at all. The installer uses both
/// of them, the output library and the transport library. These tests read the project files and the lock
/// files, which record what a build really resolves.
/// </summary>
public sealed partial class DependencyTreeTests
{
    private static readonly string Root = GeneratedPipeline.FindRepositoryRoot(AppContext.BaseDirectory);

    // SECURITY INVARIANT: every program that runs as root, and every package it may depend on, directly or
    // through another package. A new root program, or a new package for one, is added here on purpose.
    private static readonly Dictionary<string, string[]> Rootful = new()
    {
        ["SwitchBoard.Installer"] = ["System.CommandLine"],
    };

    // What compiles a program to native code: the compiler, the linker that removes what is not used, and the
    // compiler's own files for each kind of Mac. They are in the lock file of a native program, pinned by hash
    // like any package, and take part in its build only. The runtime that is compiled into the program comes
    // from a pack that no lock file records; tools/release-inputs.json holds its hash.
    private static readonly string[] NativeCompiler =
        ["Microsoft.DotNet.ILCompiler", "Microsoft.NET.ILLink.Tasks", "runtime.osx-arm64.Microsoft.DotNet.ILCompiler", "runtime.osx-x64.Microsoft.DotNet.ILCompiler"];

    // The programs a person types commands into that do not run as root.
    private static readonly string[] CommandLinePrograms = ["SwitchBoard.Cli"];

    private const string Parser = "System.CommandLine";
    private const string Terminal = "Spectre.Console";

    [GeneratedRegex(@"(?<![A-Za-z])Console\.(Out\.|Error\.)?Write")]
    private static partial Regex WritesPastTheTerminalLibrary();

    /// <summary>Everything that can be started: the projects a release publishes.</summary>
    private static List<string> Programs() => ProjectFiles()
        .Select(file => file.Replace(Path.DirectorySeparatorChar, '/'))
        .Where(file => file.Contains("/src/executables/", StringComparison.Ordinal) || file.Contains("/src/executables-rootful/", StringComparison.Ordinal))
        .Select(file => Path.GetFileNameWithoutExtension(file))
        .ToList();

    private static string ProjectDirectory(string project) =>
        Path.GetDirectoryName(ProjectFiles().Single(file => Path.GetFileNameWithoutExtension(file) == project))!;

    /// <summary>The libraries every program may use, root or not, by the name a lock file gives them.</summary>
    private static List<string> Foundation() =>
        Directory.GetDirectories(Path.Combine(Root, "src", "foundation")).Select(directory => Path.GetFileName(directory)!).ToList();

    private static IEnumerable<string> ProjectFiles() =>
        Directory.EnumerateFiles(Path.Combine(Root, "src"), "*.csproj", SearchOption.AllDirectories)
            .Where(file => !file.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal)
                && !file.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", StringComparison.Ordinal));

    /// <summary>Everything a project's lock file holds, across every runtime it is published for, as name and kind.</summary>
    private static List<(string Name, string Kind)> Locked(string projectDirectory)
    {
        using var document = JsonDocument.Parse(File.ReadAllText(Path.Combine(projectDirectory, "packages.lock.json")));
        return document.RootElement.GetProperty("dependencies").EnumerateObject()
            .SelectMany(framework => framework.Value.EnumerateObject())
            .Select(entry => (entry.Name, entry.Value.GetProperty("type").GetString()!))
            .Distinct()
            .ToList();
    }

    [Fact]
    public void The_programs_that_run_as_root_are_exactly_the_ones_declared()
    {
        var declared = ProjectFiles()
            .Where(file => File.ReadAllText(file).Contains("<RunsAsRoot>true</RunsAsRoot>", StringComparison.Ordinal))
            .Select(file => Path.GetFileNameWithoutExtension(file))
            .Order(StringComparer.Ordinal);

        Assert.Equal(Rootful.Keys.Order(StringComparer.Ordinal), declared);

        // They are kept together and apart from everything else, so that the line is one a person can see.
        Assert.Equal(
            Rootful.Keys.Order(StringComparer.Ordinal),
            Directory.GetDirectories(Path.Combine(Root, "src", "executables-rootful")).Select(directory => Path.GetFileName(directory)!).Order(StringComparer.Ordinal));
    }

    [Fact]
    public void A_program_that_runs_as_root_depends_only_on_the_foundation_and_on_its_listed_packages()
    {
        Assert.All(Rootful, program =>
        {
            var project = File.ReadAllText(Path.Combine(ProjectDirectory(program.Key), program.Key + ".csproj"));
            var referenced = Regex.Matches(project, "<ProjectReference Include=\"([^\"]+)\"").Select(match => match.Groups[1].Value).ToList();
            Assert.NotEmpty(referenced);
            Assert.All(referenced, reference => Assert.Contains("/foundation/", reference, StringComparison.Ordinal));

            // Each one it names is a library of the foundation that is there, and its lock file says the same.
            Assert.All(referenced, reference => Assert.Contains(Path.GetFileNameWithoutExtension(reference), Foundation()));
            Assert.Equal(
                referenced.Select(reference => Path.GetFileNameWithoutExtension(reference)).Order(StringComparer.OrdinalIgnoreCase),
                Locked(ProjectDirectory(program.Key)).Where(entry => entry.Kind == "Project").Select(entry => entry.Name).Order(StringComparer.OrdinalIgnoreCase),
                StringComparer.OrdinalIgnoreCase);

            var locked = Locked(ProjectDirectory(program.Key));
            Assert.All(
                locked.Where(entry => entry.Kind == "Project"),
                entry => Assert.Contains(entry.Name, Foundation(), StringComparer.OrdinalIgnoreCase));

            // Minimal means exactly the list: nothing more arrives through a package of a package. A program
            // that is compiled to native code has, beside it, exactly what compiles it.
            var native = project.Contains("<PublishAot>true</PublishAot>", StringComparison.Ordinal);
            Assert.Equal(
                program.Value.Concat(native ? NativeCompiler : []).Order(StringComparer.Ordinal),
                locked.Where(entry => entry.Kind != "Project").Select(entry => entry.Name).Order(StringComparer.Ordinal));
        });
    }

    // SECURITY INVARIANT: what a root program shares with everything else depends on nothing: no package and no
    // other project. Otherwise the foundation would be a way into the root tree.
    [Fact]
    public void The_foundation_depends_on_nothing()
    {
        var foundation = Foundation();
        Assert.NotEmpty(foundation);

        Assert.All(foundation, library =>
        {
            var directory = Path.Combine(Root, "src", "foundation", library);
            var project = File.ReadAllText(Path.Combine(directory, library + ".csproj"));
            Assert.DoesNotContain("<PackageReference", project, StringComparison.Ordinal);
            Assert.DoesNotContain("<ProjectReference", project, StringComparison.Ordinal);
            Assert.Empty(Locked(directory));
        });
    }

    // A root program shows everything through the output library and writes to nothing around it.
    [Fact]
    public void A_program_that_runs_as_root_writes_only_through_the_common_output()
    {
        Assert.All(Rootful.Keys, program =>
        {
            var sources = Directory.EnumerateFiles(ProjectDirectory(program), "*.cs", SearchOption.AllDirectories)
                .Where(file => !file.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal)
                    && !file.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", StringComparison.Ordinal))
                .ToList();
            Assert.NotEmpty(sources);
            Assert.Contains(sources, file => File.ReadAllText(file).Contains("new PlainOutput(", StringComparison.Ordinal));
            Assert.All(sources, file =>
            {
                var text = File.ReadAllText(file);
                Assert.False(text.Contains(".WriteLine(", StringComparison.Ordinal) || WritesPastTheTerminalLibrary().IsMatch(text), $"{Path.GetRelativePath(Root, file)} writes around the common output.");
            });
        });
    }

    [Fact]
    public void A_program_that_runs_as_root_pins_its_packages_apart_from_everything_else()
    {
        Assert.All(Rootful, program =>
        {
            var own = Path.Combine(ProjectDirectory(program.Key), "Directory.Packages.props");
            Assert.True(File.Exists(own), $"{program.Key} has no package list of its own.");

            var pinned = Regex.Matches(File.ReadAllText(own), "<PackageVersion Include=\"([^\"]+)\"").Select(match => match.Groups[1].Value);
            Assert.Equal(program.Value.Order(StringComparer.Ordinal), pinned.Order(StringComparer.Ordinal));
        });
    }

    [Fact]
    public void Nothing_in_the_product_is_built_on_a_program_that_runs_as_root()
    {
        var others = ProjectFiles().Where(file => !Rootful.ContainsKey(Path.GetFileNameWithoutExtension(file))).ToList();
        Assert.True(others.Count >= 18, "The other projects were not found.");

        Assert.All(others, file =>
        {
            var text = File.ReadAllText(file);
            Assert.All(Rootful.Keys, rootful => Assert.DoesNotContain(rootful + ".csproj", text, StringComparison.Ordinal));

            var projects = Locked(Path.GetDirectoryName(file)!).Where(entry => entry.Kind == "Project").Select(entry => entry.Name);
            Assert.All(Rootful.Keys, rootful => Assert.DoesNotContain(rootful, projects, StringComparer.OrdinalIgnoreCase));
        });
    }

    // SECURITY INVARIANT: everything a release is built from is pinned. Packages are pinned by the lock files.
    // The packs the SDK fetches for a named kind of Mac are not in them: each is asked for at one exact version,
    // and a natively compiled program has the runtime from one of them inside it. Their hashes are recorded in
    // tools/release-inputs.json, which the release tool holds a build to. This holds the record to what is
    // fetched today, so that a new version of .NET is recorded on purpose and not found out at a release.
    [Fact]
    public void Every_pack_fetched_outside_the_lock_files_for_a_release_has_its_hash_recorded()
    {
        using var record = JsonDocument.Parse(File.ReadAllText(Path.Combine(Root, "tools", "release-inputs.json")));
        var recorded = record.RootElement.EnumerateObject().ToDictionary(entry => entry.Name, entry => entry.Value.GetString()!, StringComparer.Ordinal);
        Assert.All(recorded, entry =>
        {
            Assert.Matches(@"^[A-Za-z0-9.\-]+/\d+\.\d+\.\d+$", entry.Key);
            Assert.Equal(64, Convert.FromBase64String(entry.Value).Length);
        });

        var fetched = Programs()
            .SelectMany(program =>
            {
                using var assets = JsonDocument.Parse(File.ReadAllText(Path.Combine(ProjectDirectory(program), "obj", "project.assets.json")));
                return assets.RootElement.GetProperty("project").GetProperty("frameworks").EnumerateObject()
                    .Where(framework => framework.Value.TryGetProperty("downloadDependencies", out _))
                    .SelectMany(framework => framework.Value.GetProperty("downloadDependencies").EnumerateArray())
                    .Select(download => $"{download.GetProperty("name").GetString()}/{download.GetProperty("version").GetString()!.Trim('[', ']').Split(',')[0].Trim()}")
                    .ToList();
            })
            .Distinct(StringComparer.Ordinal)
            .Order(StringComparer.Ordinal)
            .ToList();
        Assert.NotEmpty(fetched);

        // Each way: nothing fetched that is not recorded, and nothing recorded that is no longer fetched.
        Assert.Equal(fetched, recorded.Keys.Order(StringComparer.Ordinal));
    }

    // A program is published as native code when its own project file says so, and the release tool reads it
    // there. Which programs are native is written here on purpose: each one has the .NET runtime compiled into
    // it, and each one's edges are tried again by the release verification on the file a release ships.
    [Fact]
    public void The_programs_published_as_native_code_are_the_ones_named_here()
    {
        var native = Programs()
            .Where(program => File.ReadAllText(Path.Combine(ProjectDirectory(program), program + ".csproj")).Contains("<PublishAot>true</PublishAot>", StringComparison.Ordinal))
            .Order(StringComparer.Ordinal);

        Assert.Equal(["SwitchBoard.Installer", "SwitchBoard.WebGateway"], native);

        var tool = File.ReadAllText(Path.Combine(Root, "tools", "release.cs"));
        Assert.Contains("<PublishAot>true</PublishAot>", tool, StringComparison.Ordinal);

        // No program of a release needs a .NET runtime on the Mac. One that is not native has the runtime inside
        // its own file and is compiled ahead of time, and its project file says so, so that the one restore of
        // a release fetches the compiler for it; the release tool publishes it that way and no other.
        var selfContained = Programs()
            .Where(program => File.ReadAllText(Path.Combine(ProjectDirectory(program), program + ".csproj")).Contains("<PublishReadyToRun>true</PublishReadyToRun>", StringComparison.Ordinal))
            .Order(StringComparer.Ordinal);
        Assert.Equal(["SwitchBoard.Cli", "SwitchBoard.Daemon"], selfContained);
        Assert.Contains("\"--self-contained\", \"true\", \"-p:PublishSingleFile=true\", \"-p:PublishReadyToRun=true\"", tool, StringComparison.Ordinal);
        Assert.DoesNotContain("\"--self-contained\", \"false\"", tool, StringComparison.Ordinal);
        Assert.DoesNotContain("PublishTrimmed", tool, StringComparison.Ordinal);
        Assert.Contains("as native code", File.ReadAllText(Path.Combine(Root, "tools", "release", "verification.cs")), StringComparison.Ordinal);
    }

    [Fact]
    public void A_root_process_never_carries_the_terminal_library()
    {
        Assert.All(Rootful.Keys, project => Assert.DoesNotContain(Locked(ProjectDirectory(project)), entry => entry.Name.StartsWith(Terminal, StringComparison.Ordinal)));
        Assert.All(Rootful.Values, packages => Assert.DoesNotContain(packages, package => package.StartsWith(Terminal, StringComparison.Ordinal)));
    }

    [Fact]
    public void A_command_line_program_parses_with_the_parser_and_writes_through_the_terminal_library()
    {
        Assert.All(CommandLinePrograms, program =>
        {
            var direct = Locked(ProjectDirectory(program)).Where(entry => entry.Kind == "Direct").Select(entry => entry.Name).ToList();
            Assert.Contains(Parser, direct);
            Assert.Contains(Terminal, direct);

            // Everything shown goes through the common output. On a terminal one class draws it, the only one
            // that names the terminal library; anywhere else it is the plain output every program shares.
            // Nothing writes to the console around that.
            var sources = Directory.EnumerateFiles(ProjectDirectory(program), "*.cs", SearchOption.AllDirectories)
                .Where(file => !file.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal)
                    && !file.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", StringComparison.Ordinal))
                .ToList();
            Assert.NotEmpty(sources);
            Assert.All(sources, file => Assert.False(WritesPastTheTerminalLibrary().IsMatch(File.ReadAllText(file)), $"{Path.GetRelativePath(Root, file)} writes to the console directly."));
            Assert.Equal(
                ["SpectreOutput.cs"],
                sources.Where(file => File.ReadAllText(file).Contains(Terminal, StringComparison.Ordinal)).Select(file => Path.GetFileName(file)));
        });
    }

    // Every program with a command line uses the same parser, the root ones included. Only the terminal library
    // stops at the line between the two trees.
    [Fact]
    public void Every_program_with_a_command_line_uses_the_same_parser()
    {
        Assert.All(CommandLinePrograms.Concat(Rootful.Where(program => program.Value.Contains(Parser)).Select(program => program.Key)), program =>
            Assert.Contains(Locked(ProjectDirectory(program)), entry => entry.Name == Parser && entry.Kind == "Direct"));
        Assert.Contains("SwitchBoard.Installer", Rootful.Where(program => program.Value.Contains(Parser)).Select(program => program.Key));
    }
}
