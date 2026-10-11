using System.Diagnostics;
using System.Text.RegularExpressions;
using SwitchBoard.CodeGen;

namespace SwitchBoard.Integration.Tests;

/// <summary>
/// The guard is the CheckModuleBoundaries target in Directory.Build.targets. Before anything compiles it reads
/// where a project is, what it is named, and what it references, and it stops the build with a code of its own
/// for each line a project file crosses. ArchitectureTests checks the same lines again in the compiled code.
/// These tests run the real target on a miniature source tree in a temporary directory, so that what the guard
/// refuses and what it lets through is proven without a real project file being touched.
/// </summary>
public sealed partial class BoundaryGuardTests
{
    private const string Target = "CheckModuleBoundaries";

    private const string OutputLibrary = "SwitchBoard.Output";
    private const string Kernel = "SwitchBoard.Kernel";
    private const string PlatformContracts = "SwitchBoard.Platform.Contracts";
    private const string PlatformAbstractions = "SwitchBoard.Platform.Abstractions";
    private const string PlatformDomain = "SwitchBoard.Platform.Domain";
    private const string PlatformApplication = "SwitchBoard.Platform.Application";
    private const string PlatformPersistence = "SwitchBoard.Platform.Persistence";
    private const string NetworkContracts = "SwitchBoard.Network.Contracts";
    private const string NetworkApplication = "SwitchBoard.Network.Application";
    private const string MihomoEngineUi = "SwitchBoard.Network.Mihomo.WebUi";
    private const string Composition = "SwitchBoard.Composition";
    private const string Daemon = "SwitchBoard.Daemon";
    private const string Cli = "SwitchBoard.Cli";
    private const string Installer = "SwitchBoard.Installer";
    private const string CodeGenerator = "SwitchBoard.CodeGen";
    private const string PlatformTests = "SwitchBoard.Platform.Tests";

    // What a reference to a private project is marked with so that it stops at the project that makes it, and
    // what a reference is when nothing marks it.
    private const string Compile = "compile";
    private const string? Unmarked = null;

    // A check starts the build engine, which takes about half a second. A few at a time keep the class to a few
    // seconds without crowding the test classes that run beside it.
    private const int Concurrency = 4;

    private static readonly string Root = GeneratedPipeline.FindRepositoryRoot(AppContext.BaseDirectory);

    // The miniature tree. The rules go by where a project is and by what it is named, so each project sits where
    // the real tree has it, and the two that the rules know by a property carry that property.
    private static readonly Dictionary<string, (string Place, string Properties)> Tree = new(StringComparer.Ordinal)
    {
        [OutputLibrary] = ("src/foundation", string.Empty),
        [Kernel] = ("src/platform", string.Empty),
        [PlatformContracts] = ("src/platform", string.Empty),
        [PlatformAbstractions] = ("src/platform", string.Empty),
        [PlatformDomain] = ("src/platform", string.Empty),
        [PlatformApplication] = ("src/platform", string.Empty),
        [PlatformPersistence] = ("src/platform", string.Empty),
        [NetworkContracts] = ("src/modules/Network", string.Empty),
        [NetworkApplication] = ("src/modules/Network", string.Empty),
        [MihomoEngineUi] = ("src/modules/Network", string.Empty),
        [Composition] = ("src/composition", string.Empty),
        [Daemon] = ("src/executables", string.Empty),
        [Cli] = ("src/executables", string.Empty),
        [Installer] = ("src/executables-rootful", "<RunsAsRoot>true</RunsAsRoot>"),
        [CodeGenerator] = ("tools", string.Empty),
        [PlatformTests] = ("tests/platform", "<IsTestProject>true</IsTestProject>"),
    };

    // One project file for each line that can be crossed, with the code of that line. The codes are compared
    // exactly: a missing one would mean the build lets the crossing through, and one too many that a rule
    // reaches further than it says. The guard reports every rule a project breaks, so one too many would show.
    private static readonly Case[] Refused =
    [
        new("A program reaches a private project.", Daemon, PlatformPersistence, Compile, ["SB1002"]),
        new("A module reaches into the platform's private handlers.", NetworkApplication, PlatformApplication, Compile, ["SB1002"]),
        new("A tool reaches a private project.", CodeGenerator, PlatformDomain, Compile, ["SB1002"]),
        new("The platform references a module.", PlatformApplication, NetworkContracts, Unmarked, ["SB1003"]),
        new("A public face references something private.", PlatformAbstractions, PlatformDomain, Compile, ["SB1004"]),
        new("The foundation references anything at all.", OutputLibrary, Kernel, Unmarked, ["SB1005"]),
        new("A program that runs as root references something outside the foundation.", Installer, Kernel, Unmarked, ["SB1006"]),
        new("A program is built on another program.", Daemon, Cli, Unmarked, ["SB1007"]),
        new("Composition is built on a program.", Composition, Daemon, Unmarked, ["SB1007"]),
        new("A module names composition.", NetworkApplication, Composition, Unmarked, ["SB1008"]),
        new("A reference to a private project would pass through.", Composition, PlatformDomain, Unmarked, ["SB1009"]),
        new("A project in a module's folder is not named for the module.", "SwitchBoard.Wrong", null, Unmarked, ["SB1001"], Place: "src/modules/Network"),

        // A project is known by where it is, never by what it says of itself or by how a path is spelled.
        // Each of these got past an earlier form of the guard.
        new("A path in another case reaches the same folder on a Mac.", Daemon, PlatformPersistence, Compile, ["SB1002"], Respell: true),
        new("A path in another case does not hide a program.", Daemon, Cli, Unmarked, ["SB1007"], Respell: true),
        new("A project that calls itself a test is not one.", Daemon, PlatformPersistence, Compile, ["SB1002"], Properties: "<IsTestProject>true</IsTestProject>"),
        new("A project that calls itself a test still marks what is private.", Composition, PlatformDomain, Unmarked, ["SB1009"], Properties: "<IsTestProject>true</IsTestProject>"),
        new("Composition is the project of that name in its own place.", Composition, PlatformPersistence, Compile, ["SB1002"], Place: "tools"),
        new("A module that takes the platform's name is not the platform.", "SwitchBoard.Platform.Extra", PlatformPersistence, Compile, ["SB1002"], Place: "src/modules/Platform"),
        new("Every rule a project breaks is reported.", Daemon, PlatformPersistence, Unmarked, ["SB1002", "SB1009"]),
        new("The one exception is for the program in its own place, not for its namesake.", Daemon, MihomoEngineUi, Compile, ["SB1002"], Place: "tools"),
        new("A program under src/executables-rootful runs as root whether or not it says so.", "SwitchBoard.Quiet", Kernel, Unmarked, ["SB1006"], Place: "src/executables-rootful"),
        new("Nothing given on the command line stands in for what the rules go by.", Daemon, PlatformPersistence, Compile, ["SB1002"], Forced: true),

        // Two ways to reach what is private without referencing it. Neither leaves a reference to a private
        // assembly in what is compiled, so the build is the only place either is seen.
        new("A program is built on a test, which may reference everything private.", Daemon, PlatformTests, Unmarked, ["SB1010"]),
        new("An owner is built on a test.", PlatformApplication, PlatformTests, Unmarked, ["SB1010"]),
        new("A program compiles a private project's source files as its own.", Daemon, null, Unmarked, ["SB1011"],
            Items: "<Compile Include=\"../../platform/SwitchBoard.Platform.Domain/Access/AccessToken.cs\" />"),
        new("A path in another case does not hide a borrowed source file.", Daemon, null, Unmarked, ["SB1011"],
            Items: "<Compile Include=\"../../PLATFORM/SwitchBoard.Platform.Domain/Access/AccessToken.cs\" />"),
    ];

    // What the design allows. Each stands beside a crossing above: the same reference from a project that may
    // make it, or the same project referencing something it may.
    private static readonly Case[] Allowed =
    [
        new("Tests may reference private projects.", PlatformTests, PlatformPersistence, Unmarked, []),
        new("A module may use the platform's public face.", NetworkApplication, PlatformAbstractions, Unmarked, []),
        new("Composition may reference private projects.", Composition, PlatformApplication, Compile, []),
        new("The one exception that the targets file writes down.", Daemon, MihomoEngineUi, Compile, []),
        new("A program that runs as root may use the foundation.", Installer, OutputLibrary, Unmarked, []),
        new("An owner's own projects may reference its private ones.", PlatformApplication, PlatformDomain, Compile, []),
        new("A tool may be built on a program.", CodeGenerator, Cli, Unmarked, []),
        new("A test may be built on a test.", PlatformTests, PlatformTests, Unmarked, [], Place: "tests/modules/Network", Named: "SwitchBoard.Network.Tests"),
        new("A project compiles what is in its own folder, at any depth.", Daemon, null, Unmarked, [], Items: "<Compile Include=\"Endpoints/Health.cs\" />"),

        // What a package brings to be compiled, as the test SDK does, is in the package cache. Where that shares
        // no folder with the repository, the build engine gives its place as a whole path, and it is still
        // nobody's source here.
        new("A source file outside the repository is not the repository's, wherever the two are.", PlatformTests, null, Unmarked, [],
            Items: "<Compile Include=\"/usr/share/switchboard-no-such-place/packages/a/build/Program.cs\" />"),
        new("Nor is one that is reached by climbing out of the repository.", PlatformTests, null, Unmarked, [],
            Items: "<Compile Include=\"../../../../switchboard-no-such-place/Program.cs\" />"),
    ];

    [GeneratedRegex(@"error (?<code>SB\d{4})")]
    private static partial Regex Refusal();

    // The build is the first thing that stops a project file from crossing a line, before anything compiles. A
    // rule that no longer fired would let the crossing through and say nothing; this fails instead.
    [Fact]
    public Task A_project_file_that_crosses_a_line_stops_the_build() => GuardGivesAsync(Refused);

    // A guard that refused everything would pass the test above. It also has to let through what the design
    // allows, or the only way to build would be to work around it.
    [Fact]
    public Task A_project_file_that_keeps_to_the_lines_is_let_through() => GuardGivesAsync(Allowed);

    private static async Task GuardGivesAsync(Case[] cases)
    {
        var scratch = Directory.CreateTempSubdirectory("switchboard-boundaries-").FullName;
        try
        {
            // Every case has a tree of its own, so that no case sees a reference another one made.
            var projects = cases.Select((given, index) => (File: Plant(Path.Combine(scratch, $"case-{index + 1}"), given), given.Forced)).ToList();

            // The checks are separate processes that share nothing, so they run beside each other. One that
            // has started is left to finish, whatever happens to another.
            var verdicts = new Verdict[cases.Length];
            await Parallel.ForEachAsync(
                Enumerable.Range(0, cases.Length),
                new ParallelOptions { MaxDegreeOfParallelism = Concurrency },
                async (index, _) => verdicts[index] = await CheckAsync(projects[index].File, projects[index].Forced));

            var wrong = cases.Zip(verdicts, Disagreement).Where(text => text.Length > 0).ToList();
            Assert.True(wrong.Count == 0, string.Join("\n", wrong));
        }
        finally
        {
            Directory.Delete(scratch, recursive: true);
        }
    }

    /// <summary>What is wrong with the verdict on a case, with all the build wrote, or nothing when it is the expected one.</summary>
    private static string Disagreement(Case given, Verdict verdict)
    {
        var edge = $"{given.Project} -> {given.Reference ?? "nothing"}";
        if (!verdict.Codes.SetEquals(given.Codes))
        {
            var gave = string.Join(", ", verdict.Codes.Order(StringComparer.Ordinal));
            return $"{edge}: {given.Why} Expected [{string.Join(", ", given.Codes)}], and the guard gave [{gave}].\n{verdict.Said}";
        }

        // A run that fails for a reason of its own gives no code either. Without this, a case that expects none
        // would pass when the target had not run at all.
        return verdict.Stopped == (given.Codes.Length > 0)
            ? string.Empty
            : $"{edge}: {given.Why} The build {(verdict.Stopped ? "stopped" : "went on")}, which is not what the codes say.\n{verdict.Said}";
    }

    /// <summary>Plants the tree for one case under a root of its own, and returns the project file the case is about.</summary>
    private static string Plant(string root, Case given)
    {
        Directory.CreateDirectory(root);

        // The rules are the real ones, copied as they are. The empty props file ends the search for one further
        // up, so that nothing above the temporary directory has a say in what a scratch project is.
        var targets = Path.Combine(root, "Directory.Build.targets");
        File.Copy(Path.Combine(Root, "Directory.Build.targets"), targets);
        File.WriteAllText(Path.Combine(root, "Directory.Build.props"), "<Project />");

        // Guards the cases against passing vacuously: without the target, nothing would be refused.
        Assert.Contains($"<Target Name=\"{Target}\"", File.ReadAllText(targets), StringComparison.Ordinal);

        var files = Tree.ToDictionary(
            project => project.Key,
            project => Write(root, project.Value.Place, project.Key, project.Value.Properties, string.Empty),
            StringComparer.Ordinal);

        // The project the case is about is written last, over the one the tree has, with its one reference
        // written the way a real project file writes it: as a path from its own folder.
        var name = given.Named ?? given.Project;
        var (place, properties) = given.Place is null ? Tree[given.Project] : (given.Place, string.Empty);
        properties += given.Properties;
        var reference = string.Empty;
        if (given.Reference is not null)
        {
            var own = Path.Combine(root, place, name);
            var path = Path.GetRelativePath(own, files[given.Reference]);
            if (given.Respell)
            {
                // The folders are named in lower case. Written in upper case they are the same folders wherever
                // the file system does not tell the two apart, and the guard reads the path, not the disk. The
                // path goes by way of the root, so that the folders it has to recognise are all in it.
                var folder = Tree[given.Reference].Place.ToUpperInvariant();
                path = Path.Combine(Path.GetRelativePath(own, root), folder, given.Reference, given.Reference + ".csproj");
                Assert.NotEqual(Tree[given.Reference].Place, folder);
            }

            var mark = given.PrivateAssets is null ? string.Empty : $" PrivateAssets=\"{given.PrivateAssets}\"";
            reference = $"<ItemGroup><ProjectReference Include=\"{path}\"{mark} /></ItemGroup>";
        }

        var items = given.Items.Length == 0 ? string.Empty : $"<ItemGroup>{given.Items}</ItemGroup>";
        return Write(root, place, name, properties, reference + items);
    }

    private static string Write(string root, string place, string name, string properties, string items)
    {
        var file = Path.Combine(root, place, name, name + ".csproj");
        Directory.CreateDirectory(Path.GetDirectoryName(file)!);
        File.WriteAllText(
            file,
            $"<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><TargetFramework>net10.0</TargetFramework>{properties}</PropertyGroup>{items}</Project>");
        return file;
    }

    private static async Task<Verdict> CheckAsync(string project, bool forced)
    {
        // The target reads the project file and nothing else, so it runs alone, with no restore and no compile.
        // It starts in the repository, where global.json picks the SDK the solution itself is built with.
        var start = new ProcessStartInfo("dotnet")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            WorkingDirectory = Root,
        };
        start.ArgumentList.Add("msbuild");
        start.ArgumentList.Add(project);
        start.ArgumentList.Add($"-t:{Target}");
        start.ArgumentList.Add("-nologo");
        start.ArgumentList.Add("-v:q");
        if (forced)
        {
            // Each of these once decided a rule, or still names something a project could say of itself.
            foreach (var property in new[] { "_BoundaryIsTest=True", "_BoundaryIsComposition=true", "_BoundaryExceptions=x", "_BoundaryOwnOwner=platform", "IsTestProject=true" })
            {
                start.ArgumentList.Add("-p:" + property);
            }
        }

        using var process = Process.Start(start) ?? throw new InvalidOperationException("The build did not start.");
        var output = process.StandardOutput.ReadToEndAsync();
        var error = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();

        var said = $"{await output}\n{await error}";
        var codes = Refusal().Matches(said).Select(match => match.Groups["code"].Value).ToHashSet(StringComparer.Ordinal);
        return new Verdict(process.ExitCode != 0, codes, said);
    }

    /// <summary>
    /// One state of one project file, and the codes the guard is expected to give it. The project is one of the
    /// tree's, or a new one when a place is given, and the reference is the only one it has. A case may add
    /// properties or items to the project, give it another name, spell the path of its reference in another
    /// case, or have properties forced on the command line.
    /// </summary>
    private sealed record Case(
        string Why,
        string Project,
        string? Reference,
        string? PrivateAssets,
        string[] Codes,
        string? Place = null,
        string Properties = "",
        bool Respell = false,
        string Items = "",
        bool Forced = false,
        string? Named = null);

    /// <summary>What one run of the target came to: whether it stopped the build, the codes it gave, and all it wrote.</summary>
    private sealed record Verdict(bool Stopped, HashSet<string> Codes, string Said);
}
