using System.Text.RegularExpressions;
using SwitchBoard.CodeGen;

namespace SwitchBoard.Integration.Tests;

/// <summary>
/// AGENTS.md is the standing agreement for anyone who changes this repository, and it is short: it holds what
/// binds every kind of work. What binds one kind of work is in a guide under guides/, which AGENTS.md indexes.
/// These tests tie what both name to what the repository has, and hold the arrangement itself, so that neither
/// can drift from the code, and the file every agent reads cannot quietly grow back.
/// </summary>
public sealed partial class AgentGuideTests
{
    /// <summary>
    /// The most lines the file every agent reads may have. Raising it is a decision, not a fix: it was raised
    /// once, from 240, when the owner had the layout at a glance and how a design is settled put into it, and
    /// once more, from 270, when the owner had the line between the backend and the frontend put into it.
    /// </summary>
    private const int MostLines = 290;

    private static readonly string Root = GeneratedPipeline.FindRepositoryRoot(AppContext.BaseDirectory);

    private static readonly string Guide = File.ReadAllText(Path.Combine(Root, "AGENTS.md"));

    /// <summary>Every guide, by its path as AGENTS.md writes it.</summary>
    private static readonly IReadOnlyDictionary<string, string> Guides = Directory
        .GetFiles(Path.Combine(Root, "guides"), "*.md")
        .ToDictionary(file => $"guides/{Path.GetFileName(file)}", File.ReadAllText, StringComparer.Ordinal);

    /// <summary>The file every agent reads and all the guides, as one text.</summary>
    private static readonly string Everything = string.Join('\n', Guides.OrderBy(guide => guide.Key, StringComparer.Ordinal).Select(guide => guide.Value).Prepend(Guide));

    [GeneratedRegex("`([^`\n]+)`")]
    private static partial Regex Quoted();

    [GeneratedRegex(@"(?<owner>[A-Z][A-Za-z]+): (?<names>[A-Z][A-Za-z]+(?:, [A-Z][A-Za-z]+)*)\.")]
    private static partial Regex Contexts();

    [GeneratedRegex(@"--(?:project|startup-project|file) (?<target>[^\s`]+)")]
    private static partial Regex CommandTarget();

    [GeneratedRegex(@"`(guides/[a-z-]+\.md)`")]
    private static partial Regex GuideName();

    private static bool Exists(string path) =>
        File.Exists(Path.Combine(Root, path)) || Directory.Exists(Path.Combine(Root, path));

    /// <summary>A section of one text: from its heading to the next heading of the same level, or to the end.</summary>
    private static string Section(string heading, string text, string where)
    {
        var from = $"\n{text}";
        var start = from.IndexOf($"\n# {heading}\n", StringComparison.Ordinal);
        Assert.True(start >= 0, $"{where} has no section '{heading}'.");

        var end = from.IndexOf("\n# ", start + 1, StringComparison.Ordinal);
        return end < 0 ? from[start..] : from[start..end];
    }

    private static string Section(string heading) => Section(heading, Guide, "AGENTS.md");

    private static string GuideSection(string guide, string heading)
    {
        Assert.True(Guides.ContainsKey(guide), $"There is no {guide}.");
        return Section(heading, Guides[guide], guide);
    }

    // ---- the file every agent reads ----------------------------------------------------------------------------

    // The principles and the practice are what the rest follows from; the pattern of the model, who owns what,
    // and the words bind every change; and the last two sections are the index and what keeps it honest. None
    // of them may quietly disappear.
    [Theory]
    [InlineData("How To Read This")]
    [InlineData("Design Principles")]
    [InlineData("Design First, With The Owner")]
    [InlineData("Every Change")]
    [InlineData("Ground Rules")]
    [InlineData("Domain-Driven Design")]
    [InlineData("Ownership, Responsibility, And Boundaries")]
    [InlineData("Backend And Frontend")]
    [InlineData("Words")]
    [InlineData("Guides")]
    [InlineData("Keeping The Guides True")]
    public void The_file_every_agent_reads_keeps_each_of_its_sections(string heading)
    {
        var section = Section(heading).Replace("\n1. ", "\n- ", StringComparison.Ordinal).Replace("\n| ", "\n- ", StringComparison.Ordinal);

        Assert.Contains("\n- ", section, StringComparison.Ordinal);
    }

    // It holds what binds every kind of work and nothing else. What binds one kind of work goes in a guide,
    // which is read when the work reaches it. Without a limit the file grows back a rule at a time.
    [Fact]
    public void The_file_every_agent_reads_stays_short()
    {
        var lines = Guide.Split('\n');

        Assert.True(lines.Length <= MostLines, $"AGENTS.md has {lines.Length} lines; its limit is {MostLines}. Move what binds one kind of work into its guide.");
        Assert.All(lines, line => Assert.True(line.Length <= 120, $"A line of AGENTS.md is {line.Length} characters long: {line[..Math.Min(60, line.Length)]}..."));
    }

    // Rules the owner asked for by name, to stand where every agent reads them.
    [Fact]
    public void The_rules_the_owner_asked_for_by_name_are_in_the_file_every_agent_reads()
    {
        var principles = Section("Design Principles");

        Assert.Contains("**Always confirm with the owner before releasing a new version.**", Section("Ground Rules"), StringComparison.Ordinal);
        Assert.Contains("Commit only when the owner asks.", Section("Ground Rules"), StringComparison.Ordinal);
        Assert.Contains("**The files of a GitHub release are built on GitHub's runner and nowhere else.**", Section("Ground Rules"), StringComparison.Ordinal);
        Assert.Contains("**The command line is concise.**", Section("Every Change"), StringComparison.Ordinal);
        Assert.Contains("**Release notes are two.**", Section("Every Change"), StringComparison.Ordinal);
        Assert.Contains("**The `switchboard` command is concise.**", Guides["guides/user.md"], StringComparison.Ordinal);
        Assert.Contains("1. **Domain-driven design is the first-class design principle.**", principles, StringComparison.Ordinal);
        Assert.Contains("**Depend on a rootful process as little as possible.**", principles, StringComparison.Ordinal);
        Assert.Contains("good physical boundaries and good security boundaries", principles, StringComparison.Ordinal);
        Assert.Contains("**Everything on the machine has one owner, a way to recover, and a clean handoff.**", principles, StringComparison.Ordinal);
        Assert.Contains("**A security boundary is designed and coded defensively.**", principles, StringComparison.Ordinal);
        Assert.Contains("**An important system-level component is written to perform.**", principles, StringComparison.Ordinal);
        Assert.Contains("**Design comes first, and is finalized with the owner.**", principles, StringComparison.Ordinal);
        Assert.Contains("**Security is valued very highly in this service.**", principles, StringComparison.Ordinal);
        Assert.Contains("**SwitchBoard owns the engine and all it does, and gives its own abstraction of it.**", principles, StringComparison.Ordinal);
        Assert.Contains("**What SwitchBoard makes on a Mac it manages, and nothing of its own lingers or grows without a bound.**", principles, StringComparison.Ordinal);
        Assert.Contains("has a retention or a rolling window, and a cap", principles, StringComparison.Ordinal);
        Assert.Contains("where data is not critical, losing a little", principles, StringComparison.Ordinal);
        Assert.Contains("Where the data is not critical, a little of it may be lost to save a write", Guides["guides/performance.md"], StringComparison.Ordinal);
        Assert.Contains("`AGENTS.md` is never part of a release in any form", Section("Ground Rules"), StringComparison.Ordinal);
        Assert.StartsWith("This is a macOS-only app: nothing is designed, written, or guarded for another system.", Guide, StringComparison.Ordinal);
        Assert.Contains("**Ask the owner what is the owner's**", Section("Design First, With The Owner"), StringComparison.Ordinal);
        Assert.Contains("**The backend and the frontend are two kinds of work, and no concept of one leaks into the other.**", principles, StringComparison.Ordinal);
        Assert.Contains("**A concept stays on its side of the line.**", Section("Backend And Frontend"), StringComparison.Ordinal);
        Assert.Contains("**The line between them is the API**", Section("Backend And Frontend"), StringComparison.Ordinal);
        Assert.Contains("**At a security boundary, design and code defensively.**", Section("Ownership, Responsibility, And Boundaries"), StringComparison.Ordinal);
    }

    // The owner: "do not include AGENTS.md in the release in any way". A release is made from the programs, the
    // dashboard, and what is under release/. None of it may hold the file, a copy of it, or its name; the release
    // verification asks the same of the release itself.
    [Fact]
    public void Nothing_a_release_is_made_from_holds_or_names_the_file_every_agent_reads()
    {
        string[] shipped = ["release", Path.Combine("dashboard", "src"), Path.Combine("dashboard", "index.html")];
        var files = shipped
            .Select(place => Path.Combine(Root, place))
            .SelectMany(place => File.Exists(place) ? [place] : Directory.EnumerateFiles(place, "*", SearchOption.AllDirectories))
            .ToList();

        Assert.NotEmpty(files);
        Assert.All(files, file =>
        {
            Assert.False(Path.GetFileName(file).Equals("AGENTS.md", StringComparison.OrdinalIgnoreCase), $"{file} is the file itself.");
            Assert.DoesNotContain("AGENTS.md", File.ReadAllText(file), StringComparison.OrdinalIgnoreCase);
        });

        // Nor does the tool that makes a release reach for it. The verification it includes, a file of its own,
        // names the file, because it looks for it in what a release holds.
        Assert.DoesNotContain("AGENTS", File.ReadAllText(Path.Combine(Root, "tools", "release.cs")), StringComparison.OrdinalIgnoreCase);
    }

    // ---- the guides, and the index ------------------------------------------------------------------------------

    // A guide that is not in the index is never read, and an index that names a guide that is not there sends
    // the reader nowhere.
    [Fact]
    public void Every_guide_is_in_the_index_and_everything_in_the_index_is_a_guide()
    {
        var indexed = GuideName().Matches(Section("Guides")).Select(match => match.Groups[1].Value).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();

        Assert.True(indexed.Count >= 10, "The index of guides was not found.");
        Assert.Equal(Guides.Keys.Order(StringComparer.Ordinal), indexed);

        // And wherever either names a guide, in the index or in passing, that guide exists.
        Assert.All(GuideName().Matches(Everything).Select(match => match.Groups[1].Value).Distinct(StringComparer.Ordinal), named =>
            Assert.True(Guides.ContainsKey(named), $"'{named}' is named and does not exist."));
    }

    // A guide is read when the work reaches it, so it says first when that is.
    [Fact]
    public void Every_guide_has_one_title_and_begins_by_saying_when_to_read_it()
    {
        Assert.All(Guides, guide =>
        {
            var lines = guide.Value.Split('\n');
            Assert.True(lines[0].StartsWith("# ", StringComparison.Ordinal), $"{guide.Key} does not begin with its title.");
            Assert.True(lines.Count(line => line.StartsWith("# ", StringComparison.Ordinal)) == 1, $"{guide.Key} has more than one title.");
            Assert.True(lines.Length > 2 && lines[1].Length == 0 && lines[2].StartsWith("Read this when ", StringComparison.Ordinal), $"{guide.Key} does not begin by saying when to read it.");
            Assert.Contains("\n- ", guide.Value, StringComparison.Ordinal);
        });
    }

    // Each kind of work keeps its guide, under the title the rest of the repository knows it by.
    [Theory]
    [InlineData("guides/layout.md", "Layout")]
    [InlineData("guides/domain.md", "The Model")]
    [InlineData("guides/dependencies.md", "Dependencies")]
    [InlineData("guides/modules.md", "Modules")]
    [InlineData("guides/projects.md", "Project Boundaries")]
    [InlineData("guides/messaging.md", "Messaging (Wolverine)")]
    [InlineData("guides/results.md", "Results (CSharpFunctionalExtensions)")]
    [InlineData("guides/code.md", "Code Conventions")]
    [InlineData("guides/security.md", "Security Rules")]
    [InlineData("guides/rootful.md", "Programs That Run As Root")]
    [InlineData("guides/resources.md", "What SwitchBoard Makes On A Mac")]
    [InlineData("guides/network-monitor.md", "The Network Monitor")]
    [InlineData("guides/user.md", "The User")]
    [InlineData("guides/frontend.md", "The Frontend")]
    [InlineData("guides/stack.md", "Default Stack")]
    [InlineData("guides/performance.md", "Performance")]
    [InlineData("guides/testing.md", "Testing")]
    [InlineData("guides/releases.md", "Releases")]
    [InlineData("guides/commands.md", "Verified Commands")]
    [InlineData("guides/planned.md", "Designed, Not Built")]
    public void Each_kind_of_work_keeps_its_guide(string guide, string heading) =>
        Assert.Contains("\n- ", GuideSection(guide, heading), StringComparison.Ordinal);

    // ---- the examples, and the lists ----------------------------------------------------------------------------

    [GeneratedRegex(@"From `(?<path>[^`\n]+)`:\n\n```csharp\n(?<code>.*?)\n```", RegexOptions.Singleline)]
    private static partial Regex Example();

    // A pattern is shown as the repository's own code, so that it cannot say one thing while the code does
    // another. An example names the file it is from, and every line of it is in that file, in that order, and
    // one after the other: a line that is only "// ..." marks where something was left out, and nothing else is.
    // Blank lines do not count.
    [Fact]
    public void Every_example_in_a_guide_is_code_that_is_in_the_file_it_names()
    {
        var examples = Guides.SelectMany(guide => Example().Matches(guide.Value).Select(match => (Guide: guide.Key, Path: match.Groups["path"].Value, Code: match.Groups["code"].Value))).ToList();

        Assert.True(examples.Count >= 15, $"Only {examples.Count} examples were found.");
        Assert.Equal(Guides.Sum(guide => guide.Value.Split("```csharp").Length - 1), examples.Count);
        Assert.All(examples, example =>
        {
            Assert.True(File.Exists(Path.Combine(Root, example.Path)), $"{example.Guide} takes an example from '{example.Path}', which does not exist.");

            var source = File.ReadAllLines(Path.Combine(Root, example.Path)).Select(line => line.Trim()).Where(line => line.Length > 0).ToList();
            var at = 0;
            var leftOut = true;
            foreach (var line in example.Code.Split('\n').Select(line => line.Trim()).Where(line => line.Length > 0))
            {
                if (line == "// ...")
                {
                    leftOut = true;
                    continue;
                }

                var found = source.IndexOf(line, at);
                Assert.True(found >= 0, $"{example.Guide} shows a line that is not in {example.Path}, or not in that order: {line}");
                Assert.True(leftOut || found == at, $"{example.Guide} leaves out what is in {example.Path} before this line, and does not say so: {line}");
                at = found + 1;
                leftOut = false;
            }
        });
    }

    [GeneratedRegex(@"^\| `(?<project>SwitchBoard\.[A-Za-z.]+)` \| (?<references>[^|]*) \| (?<packages>[^|]*) \|$", RegexOptions.Multiline)]
    private static partial Regex ProjectRow();

    [GeneratedRegex(@"<(?<kind>ProjectReference|PackageReference) Include=""(?<name>[^""]+)""")]
    private static partial Regex Referenced();

    // Dependencies are allowed by list, and the list is in the guide. A project file that takes a reference or
    // a package the guide does not give it fails here, and so does a row the project file no longer bears out.
    [Fact]
    public void What_each_project_references_is_what_the_guide_allows_it()
    {
        string[] outputs = [$"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", $"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}"];
        static List<string> Named(string cell) => [.. Quoted().Matches(cell).Select(match => match.Groups[1].Value).Order(StringComparer.Ordinal)];

        var allowed = ProjectRow().Matches(Guides["guides/dependencies.md"]).ToDictionary(
            row => row.Groups["project"].Value,
            row => (References: Named(row.Groups["references"].Value), Packages: Named(row.Groups["packages"].Value)));
        var actual = new[] { "src", "tools" }
            .SelectMany(directory => Directory.EnumerateFiles(Path.Combine(Root, directory), "*.csproj", SearchOption.AllDirectories))
            .Where(project => !outputs.Any(part => project.Contains(part, StringComparison.Ordinal)))
            .ToDictionary(
                project => Path.GetFileNameWithoutExtension(project),
                project =>
                {
                    var named = Referenced().Matches(File.ReadAllText(project)).ToLookup(match => match.Groups["kind"].Value, match => match.Groups["name"].Value);
                    return (
                        References: named["ProjectReference"].Select(reference => Path.GetFileNameWithoutExtension(reference.Replace('\\', '/')).Replace("SwitchBoard.", string.Empty, StringComparison.Ordinal)).Order(StringComparer.Ordinal).ToList(),
                        Packages: named["PackageReference"].Order(StringComparer.Ordinal).ToList());
                });

        Assert.True(actual.Count >= 20, "The projects were not found.");
        Assert.Equal(actual.Keys.Order(StringComparer.Ordinal), allowed.Keys.Order(StringComparer.Ordinal));
        Assert.All(actual, project =>
        {
            Assert.True(project.Value.References.SequenceEqual(allowed[project.Key].References), $"{project.Key} references [{string.Join(", ", project.Value.References)}]; the guide allows it [{string.Join(", ", allowed[project.Key].References)}].");
            Assert.True(project.Value.Packages.SequenceEqual(allowed[project.Key].Packages), $"{project.Key} takes [{string.Join(", ", project.Value.Packages)}]; the guide allows it [{string.Join(", ", allowed[project.Key].Packages)}].");
        });
    }

    [GeneratedRegex(@"<PackageVersion Include=""(?<name>[^""]+)""")]
    private static partial Regex Pinned();

    [GeneratedRegex(@"^\| `(?<package>[A-Za-z][A-Za-z0-9.]+)` \| [^|]+ \| [^|]+ \|$", RegexOptions.Multiline)]
    private static partial Regex PackageRow();

    [Fact]
    public void Every_package_that_is_pinned_is_in_the_guides_list_and_nothing_else_is()
    {
        var packages = Section("The packages, and where each may be used", Guides["guides/dependencies.md"].Replace("\n## ", "\n# ", StringComparison.Ordinal), "guides/dependencies.md");
        var listed = PackageRow().Matches(packages).Select(match => match.Groups["package"].Value).Order(StringComparer.Ordinal).ToList();
        var pinned = Pinned().Matches(File.ReadAllText(Path.Combine(Root, "Directory.Packages.props"))).Select(match => match.Groups["name"].Value).Order(StringComparer.Ordinal).ToList();

        Assert.True(pinned.Count >= 15, "The pinned packages were not found.");
        Assert.Equal(pinned, listed);
    }

    // ---- what they name, against what the repository has --------------------------------------------------------

    [Fact]
    public void Every_path_that_is_named_exists()
    {
        string[] tracked = ["src/", "tests/", "tools/", "release/", "dashboard/", "guides/"];
        var paths = Quoted().Matches(Everything)
            .Select(match => match.Groups[1].Value)
            .Where(text => tracked.Any(prefix => text.StartsWith(prefix, StringComparison.Ordinal)) || text is "dashboard" or "SwitchBoard.slnx" or "Directory.Build.props" or "VERSION")
            .Where(text => !text.Contains(' ', StringComparison.Ordinal) && !text.Contains('<', StringComparison.Ordinal) && !text.Contains('*', StringComparison.Ordinal))
            .Distinct(StringComparer.Ordinal)
            .ToList();

        Assert.True(paths.Count > 25, "The paths that the guides name were not found.");
        Assert.All(paths, path => Assert.True(Exists(path.TrimEnd('/')), $"'{path}' is named and does not exist."));
    }

    [Fact]
    public void Every_project_is_described()
    {
        string[] outputs = [$"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", $"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}"];
        var projects = new[] { "src", "tools" }
            .SelectMany(directory => Directory.EnumerateFiles(Path.Combine(Root, directory), "*.csproj", SearchOption.AllDirectories))
            .Where(project => !outputs.Any(part => project.Contains(part, StringComparison.Ordinal)))
            .Select(project => Path.GetRelativePath(Root, Path.GetDirectoryName(project)!).Replace(Path.DirectorySeparatorChar, '/'))
            .ToList();
        var described = GuideSection("guides/projects.md", "Project Boundaries");

        Assert.True(projects.Count >= 20, "The projects were not found.");
        Assert.All(projects, project => Assert.Contains($"- `{project}`: ", described, StringComparison.Ordinal));
    }

    [Fact]
    public void The_bounded_contexts_that_are_named_are_the_ones_each_owner_has()
    {
        var line = Section("Domain-Driven Design").Split('\n').Single(text => text.Contains("bounded contexts", StringComparison.Ordinal));
        var named = Contexts().Matches(line).ToDictionary(
            match => match.Groups["owner"].Value,
            match => match.Groups["names"].Value.Split(", ").Order(StringComparer.Ordinal).ToList());

        // The platform's model, and each module's, repeats its contexts as folders.
        var models = Directory.GetDirectories(Path.Combine(Root, "src", "modules"))
            .Select(module => (Owner: Path.GetFileName(module)!, Model: Path.Combine(module, $"SwitchBoard.{Path.GetFileName(module)}.Domain")))
            .Append((Owner: "Platform", Model: Path.Combine(Root, "src", "platform", "SwitchBoard.Platform.Domain")))
            .ToList();
        var present = models.ToDictionary(
            entry => entry.Owner,
            entry => Directory.GetDirectories(entry.Model).Select(directory => Path.GetFileName(directory)!).Where(name => name is not ("bin" or "obj")).Order(StringComparer.Ordinal).ToList());

        Assert.Equal(present.Keys.Order(StringComparer.Ordinal), named.Keys.Order(StringComparer.Ordinal));
        Assert.All(present, owner => Assert.Equal(owner.Value, named[owner.Key]));

        // The other projects that are named for this have a folder for each context, among whatever else they hold.
        Assert.All(models, entry => Assert.All(new[] { "Contracts", "Internal", "Application" }, role => Assert.All(present[entry.Owner], context =>
        {
            var folder = Path.Combine(Path.GetDirectoryName(entry.Model)!, $"SwitchBoard.{entry.Owner}.{role}", context);
            Assert.True(Directory.Exists(folder), $"{entry.Owner}'s {role} project has no folder for {context}.");
        })));
        Assert.All(models, entry => Assert.Equal(
            present[entry.Owner],
            Directory.GetDirectories(Path.Combine(Path.GetDirectoryName(entry.Model)!, $"SwitchBoard.{entry.Owner}.Internal"))
                .Select(directory => Path.GetFileName(directory)!).Where(name => name is not ("bin" or "obj")).Order(StringComparer.Ordinal)));
    }

    // The words name the aggregates, so that the list every agent reads is the list the model has.
    [Fact]
    public void The_aggregates_that_are_named_are_the_ones_the_model_has()
    {
        string[] outputs = [$"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", $"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}"];
        var declared = Directory.EnumerateFiles(Path.Combine(Root, "src"), "*.cs", SearchOption.AllDirectories)
            .Where(file => !outputs.Any(part => file.Contains(part, StringComparison.Ordinal)))
            .SelectMany(file => Aggregate().Matches(File.ReadAllText(file)).Select(match => match.Groups["name"].Value))
            .Order(StringComparer.Ordinal)
            .ToList();
        var line = Section("Words").Replace("\n  ", " ", StringComparison.Ordinal).Split('\n').Single(text => text.Contains("**Aggregate**", StringComparison.Ordinal));
        var named = Quoted().Matches(line).Select(match => match.Groups[1].Value).Order(StringComparer.Ordinal).ToList();

        Assert.NotEmpty(declared);
        Assert.Equal(declared, named);
    }

    [GeneratedRegex(@"class (?<name>\w+)\s*:\s*AggregateRoot<")]
    private static partial Regex Aggregate();

    [Fact]
    public void Every_command_that_is_given_points_at_something_that_exists()
    {
        var commands = GuideSection("guides/commands.md", "Verified Commands");
        var targets = CommandTarget().Matches(commands).Select(match => match.Groups["target"].Value).Distinct(StringComparer.Ordinal).ToList();

        Assert.True(targets.Count >= 6, "The commands were not found.");
        Assert.All(targets, target => Assert.True(Exists(target), $"A command names '{target}', which does not exist."));
        Assert.Contains("`dotnet build SwitchBoard.slnx`", commands, StringComparison.Ordinal);
    }

    // The guides are tracked and may be published. What belongs to one machine lives in the private store.
    [Theory]
    [InlineData("/Users/")]
    [InlineData("/home/")]
    [InlineData("@gmail")]
    [InlineData("@icloud")]
    public void Nothing_of_one_machine_or_person_is_in_them(string telltale) =>
        Assert.DoesNotContain(telltale, Everything, StringComparison.OrdinalIgnoreCase);

    // What is decided and not built has one place, and it says where the design is.
    [Fact]
    public void What_is_designed_and_not_built_is_not_described_as_existing()
    {
        var planned = GuideSection("guides/planned.md", "Designed, Not Built");
        Assert.Contains("local/design/managed-network.md", planned, StringComparison.Ordinal);

        // The programs it adds are named only there until their projects exist.
        var elsewhere = string.Join('\n', Guides.Where(guide => guide.Key != "guides/planned.md").Select(guide => guide.Value).Prepend(Guide));
        Assert.All(new[] { "SwitchBoard.Broker", "SwitchBoard.UserCli" }, program =>
        {
            var exists = new[] { "executables", "executables-rootful" }.Any(group => Directory.Exists(Path.Combine(Root, "src", group, program)));
            Assert.True(exists || !elsewhere.Contains(program, StringComparison.Ordinal), $"{program} is described outside guides/planned.md before it exists.");
            Assert.True(exists || planned.Contains(program, StringComparison.Ordinal), $"{program} is no longer named as designed.");
        });
    }
}
