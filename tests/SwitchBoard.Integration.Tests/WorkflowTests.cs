using System.Text.RegularExpressions;
using SwitchBoard.CodeGen;

namespace SwitchBoard.Integration.Tests;

/// <summary>
/// What GitHub can run for this repository is in .github/workflows, and one of the two workflows can build and
/// publish what is then installed as root. Nothing here can run a workflow, so these tests hold what can be
/// read off the files: that nothing starts one but a person, that a workflow decides nothing and only runs the
/// repository's own scripts, what each may use, what its token may do, and that nothing in one may fail quietly.
/// </summary>
public sealed partial class WorkflowTests
{
    private const string Publishing = "dotnet run --no-build --file tools/release.cs -- publish";

    private const string Tool = "dotnet run --file tools/release.cs -- ";

    private static readonly string Root = GeneratedPipeline.FindRepositoryRoot(AppContext.BaseDirectory);

    private readonly IReadOnlyDictionary<string, string> Workflows = ReadWorkflows(Path.Combine(Root, ".github"));

    private static IReadOnlyDictionary<string, string> ReadWorkflows(string directory)
    {
        var files = Directory.GetFiles(directory, "*", SearchOption.AllDirectories);
        Assert.Equal(["workflows/ci.yml", "workflows/release.yml"], files.Select(file => Path.GetRelativePath(directory, file)).Order(StringComparer.Ordinal));
        return files.ToDictionary(file => Path.GetFileName(file), file => WorkflowReader.Read(Path.GetFileName(file), File.ReadAllText(file)), StringComparer.Ordinal);
    }

    private static readonly string ReleaseTool = File.ReadAllText(Path.Combine(Root, "tools", "release.cs"))
        + File.ReadAllText(Path.Combine(Root, "tools", "release", "verification.cs"))
        + File.ReadAllText(Path.Combine(Root, "tools", "release", "children.cs"));

    public WorkflowTests() { }

    private WorkflowTests(string name, string text)
    {
        Workflows = new Dictionary<string, string>(Workflows, StringComparer.Ordinal) { [name] = WorkflowReader.Read(name, text) };
    }

    private static void CheckCopy(string release, string name = "release.yml")
    {
        var tests = new WorkflowTests(name, release);
        tests.A_workflow_starts_only_when_a_person_starts_it();
        tests.Whatever_a_workflow_runs_is_one_line_that_runs_one_of_the_repositorys_scripts();
        tests.Every_action_a_workflow_uses_is_named_by_its_commit_with_its_version_beside_it();
        tests.A_workflows_token_only_reads_except_in_the_one_job_that_publishes();
        tests.A_token_is_handed_to_one_step_which_runs_only_the_release_tools_publish();
        tests.The_files_of_a_GitHub_release_are_built_on_the_runner_and_nothing_fetches_one_from_GitHub();
        tests.A_ref_is_checked_then_built_and_verified_by_the_release_tool_and_only_a_tag_is_published();
        tests.Started_a_workflow_is_strict_and_nothing_in_it_fails_quietly();
    }

    [Theory]
    [InlineData("missing-action-version")]
    [InlineData("flow-run")]
    [InlineData("flow-uses")]
    [InlineData("bracket-token")]
    [InlineData("secret-token")]
    [InlineData("decoy-id")]
    [InlineData("other-output")]
    [InlineData("publish-expression")]
    [InlineData("quoted-key")]
    [InlineData("block-run")]
    [InlineData("anchor")]
    [InlineData("tag")]
    public void A_changed_workflow_is_refused_as_written(string change)
    {
        var release = File.ReadAllText(Path.Combine(Root, ".github", "workflows", "release.yml"));
        var altered = change switch
        {
            "missing-action-version" => release.Replace("# v7.0.1", string.Empty, StringComparison.Ordinal),
            "flow-run" => release + "\n      - { \"run\": \"dotnet run --file tools/check.cs; echo injected\" }\n",
            "flow-uses" => release + "\n      - { uses: actions/checkout@main }\n",
            "bracket-token" => release + "\n      - name: Extra\n        env:\n          EXTRA: ${{ github['token'] }}\n        run: dotnet run --file tools/release.cs -- status\n",
            "secret-token" => release + "\n      - name: Extra\n        env:\n          EXTRA: ${{ secrets.GITHUB_TOKEN }}\n        run: dotnet run --file tools/release.cs -- status\n",
            "decoy-id" => release.Replace("        id: bundle\n", "#        id: bundle\n", StringComparison.Ordinal).Replace("      - name: What the tree says\n", "      - name: What the tree says\n        id: bundle\n", StringComparison.Ordinal),
            "other-output" => release.Replace("steps.bundle.outputs.sha256", "steps.other.outputs.sha256", StringComparison.Ordinal),
            "publish-expression" => release.Replace("-- publish", "-- publish ${{ github.ref_name }}", StringComparison.Ordinal),
            "quoted-key" => release + "\n      - \"uses\": actions/checkout@main\n",
            "block-run" => release + "\n      - run: |\n          echo injected\n",
            "anchor" => release.Replace("name: Release", "name: &release Release", StringComparison.Ordinal),
            _ => release.Replace("name: Release", "name: !!str Release", StringComparison.Ordinal),
        };
        Assert.ThrowsAny<Exception>(() => CheckCopy(altered));
    }

    [Theory]
    [InlineData("ci.yml", "check-condition")]
    [InlineData("ci.yml", "job-condition")]
    [InlineData("ci.yml", "action-condition")]
    [InlineData("ci.yml", "action-exchanged")]
    [InlineData("ci.yml", "trigger")]
    [InlineData("ci.yml", "workflow-permission")]
    [InlineData("ci.yml", "job-permission")]
    [InlineData("release.yml", "build-needs")]
    [InlineData("release.yml", "publish-needs")]
    [InlineData("release.yml", "action-condition")]
    [InlineData("release.yml", "condition-exchanged")]
    [InlineData("release.yml", "trigger")]
    [InlineData("release.yml", "workflow-permission")]
    [InlineData("release.yml", "job-permission")]
    public void Each_workflow_thing_is_held_where_it_stands(string name, string change)
    {
        var text = File.ReadAllText(Path.Combine(Root, ".github", "workflows", name));
        var altered = change switch
        {
            "check-condition" => text.Replace("        run: dotnet run --file tools/check.cs", "        if: github.ref_type != 'tag'\n        run: dotnet run --file tools/check.cs", StringComparison.Ordinal),
            "job-condition" => text.Replace("    name: Check", "    if: github.ref_type != 'tag'\n    name: Check", StringComparison.Ordinal),
            "action-condition" => text.Replace("        with:\n", "        if: github.ref_type != 'tag'\n        with:\n", StringComparison.Ordinal),
            "action-exchanged" => text.Replace("actions/setup-node@949feb2413d6458794dcd2491c4babbbce0c15c1 # v7.1.0", "actions/setup-dotnet@a98b56852c35b8e3190ac28c8c2271da59106c68 # v6.0.0", StringComparison.Ordinal),
            "build-needs" => text.Replace("    needs: test\n", string.Empty, StringComparison.Ordinal),
            "publish-needs" => text.Replace("    needs: build\n", string.Empty, StringComparison.Ordinal),
            "condition-exchanged" => text.Replace("if: github.ref_type == 'tag'", "if: github.ref_type != 'tag'", StringComparison.Ordinal),
            "trigger" => text.Replace("  workflow_dispatch:", "  push:\n  workflow_dispatch:", StringComparison.Ordinal),
            "workflow-permission" => text.Replace("  contents: read", "  contents: write", StringComparison.Ordinal),
            _ => text.Replace(name == "ci.yml" ? "  check:\n" : "  build:\n",
                (name == "ci.yml" ? "  check:\n" : "  build:\n") + "    permissions:\n      contents: write\n", StringComparison.Ordinal),
        };
        Assert.NotEqual(text, altered);
        if (change == "job-permission")
        {
            Assert.Equal(1, altered.Split("    permissions:\n", StringSplitOptions.None).Length - text.Split("    permissions:\n", StringSplitOptions.None).Length);
        }
        var rejected = Assert.ThrowsAny<Exception>(() => CheckCopy(altered, name));
        if (change == "job-permission")
        {
            Assert.Contains("Collections differ", rejected.Message, StringComparison.Ordinal);
            Assert.Contains(name == "ci.yml" ? "jobs/check/permissions" : "jobs/build/permissions", rejected.Message, StringComparison.Ordinal);
            Assert.Contains("permissions", rejected.Message, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Release_guides_state_the_deadlines_temporary_trust_and_SDK_write_limits()
    {
        var releases = File.ReadAllText(Path.Combine(Root, "guides", "releases.md"));
        Assert.Contains("twelve minutes", releases, StringComparison.Ordinal);
        Assert.Contains("twenty minutes", releases, StringComparison.Ordinal);
        Assert.Contains("thirty seconds", releases, StringComparison.Ordinal);
        Assert.Contains("sticky", releases, StringComparison.Ordinal);
        Assert.Contains("SWITCHBOARD_RELEASE_TEMP", releases, StringComparison.Ordinal);
        var notes = File.ReadAllText(Path.Combine(Root, "release", "RELEASE-NOTES-PRIVATE.md"));
        Assert.Contains("twelve minutes", notes, StringComparison.Ordinal);
        Assert.Contains("twenty minutes", notes, StringComparison.Ordinal);
        Assert.Contains("thirty seconds", notes, StringComparison.Ordinal);
        var testing = File.ReadAllText(Path.Combine(Root, "guides", "testing.md"));
        Assert.Contains("Library/Application Support/dotnet/runfile", testing, StringComparison.Ordinal);
        Assert.Contains("account's package cache", testing, StringComparison.Ordinal);
        Assert.Contains("this invocation", testing, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("workflows/extra.yaml")]
    [InlineData("workflows/extra.yml")]
    [InlineData("workflows/beneath/extra.yml")]
    [InlineData("other.txt")]
    public void Every_file_under_github_is_known(string extra)
    {
        var directory = Path.Combine(Path.GetTempPath(), "workflow-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(Path.Combine(directory, "workflows"));
            foreach (var name in new[] { "ci.yml", "release.yml" })
            {
                File.Copy(Path.Combine(Root, ".github", "workflows", name), Path.Combine(directory, "workflows", name));
            }
            Directory.CreateDirectory(Path.GetDirectoryName(Path.Combine(directory, extra))!);
            File.WriteAllText(Path.Combine(directory, extra), "name: Extra\non:\n  push:\npermissions:\n  contents: write\n");
            Assert.ThrowsAny<Exception>(() => ReadWorkflows(directory));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public void Comments_cannot_supply_or_deny_workflow_authority()
    {
        var release = File.ReadAllText(Path.Combine(Root, ".github", "workflows", "release.yml"));
        CheckCopy(release + "\n# GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}; run: echo ignored\n# uses: actions/checkout@main\n");
        CheckCopy(release.Replace("Build the version's release from its tag, and verify it", "Build the version's release from its tag, and verify it # id: bundle ${{ github.token }}", StringComparison.Ordinal));
    }

    [GeneratedRegex(@"^\s*(?:- )?uses: (?<what>\S+)(?<rest>.*)$", RegexOptions.Multiline)]
    private static partial Regex Uses();

    [GeneratedRegex(@"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")]
    private static partial Regex NamedByItsCommit();

    [GeneratedRegex(@"^ # v\d+\.\d+\.\d+$")]
    private static partial Regex ItsVersionBeside();

    [GeneratedRegex(@"^\s+[a-z-]+: write\s*$", RegexOptions.Multiline)]
    private static partial Regex MayWrite();

    [GeneratedRegex(@"^\s*(?:- )?run:(?<what>.*)$", RegexOptions.Multiline)]
    private static partial Regex Runs();

    [GeneratedRegex(@"^ dotnet run(?<built> --no-build)? --file tools/(?<script>[a-z-]+\.cs)(?: -- (?<words>\S.*))?$")]
    private static partial Regex OneScriptAndItsWords();

    [GeneratedRegex(@"\$\{\{ (?:runner\.temp|github\.ref_name|needs\.build\.outputs\.sha256) \}\}")]
    private static partial Regex GitHubsOwnPathOrRef();

    [GeneratedRegex(@"^\s*if: (?<when>.*)$", RegexOptions.Multiline)]
    private static partial Regex Conditions();

    /// <summary>One job of a workflow: from its name, two spaces in, to the next job or the end.</summary>
    private string Job(string workflow, string name)
    {
        var text = Workflows[workflow];
        var start = text.IndexOf($"\n  {name}:\n", StringComparison.Ordinal);
        Assert.True(start >= 0, $"{workflow} has no job '{name}'.");

        var next = Regex.Match(text[(start + 1)..], @"^  [a-z][\w-]*:\n", RegexOptions.Multiline, TimeSpan.FromSeconds(5));
        var following = next.NextMatch();
        return following.Success ? text.Substring(start, following.Index + 1) : text[start..];
    }

    /// <summary>The steps of a job, each from its dash to the next.</summary>
    private static List<string> Steps(string job) =>
        [.. job.Split("\n      - ").Skip(1)];

    /// <summary>What a piece of a workflow runs, in order.</summary>
    private static List<string> Ran(string piece) =>
        [.. Runs().Matches(piece).Select(match => match.Groups["what"].Value.Trim())];

    /// <summary>What a workflow is started by: the lines under its "on:".</summary>
    private string StartedBy(string workflow)
    {
        var text = Workflows[workflow];
        var start = text.IndexOf("\non:\n", StringComparison.Ordinal);
        Assert.True(start >= 0, $"{workflow} does not say what starts it.");

        var after = start + "\non:\n".Length;
        return text[after..text.IndexOf("\n\n", after, StringComparison.Ordinal)];
    }

    [Fact]
    public void There_are_the_two_workflows()
    {
        Assert.Equal(["ci.yml", "release.yml"], Workflows.Keys.Order(StringComparer.Ordinal));
    }

    // The owner's ruling: testing and releasing on GitHub are optional. Neither workflow starts by itself, for a
    // push, a pull request, a tag, or a time of day: a person starts it, or, for the checks, the Release
    // workflow that a person started.
    [Fact]
    public void A_workflow_starts_only_when_a_person_starts_it()
    {
        Assert.Equal("  workflow_dispatch:\n  workflow_call:", StartedBy("ci.yml"));
        Assert.Equal("  workflow_dispatch:", StartedBy("release.yml"));
        Assert.All(Workflows.Values, workflow => Assert.All(
            new[] { "push:", "pull_request", "schedule:", "tags:", "branches:", "workflow_run:", "release:", "cron:" },
            trigger => Assert.DoesNotContain(trigger, workflow, StringComparison.Ordinal)));
    }

    // The owner's ruling: the release process is controlled by C# file-based scripts, entirely. So a workflow
    // decides nothing and holds no logic: whatever it runs is one line that runs one of the repository's own
    // scripts with a word and its options. There is no shell in it to go wrong unseen: no second line, no
    // pipe, no condition, and no variable but GitHub's own expression for a path, ref, or build output.
    [Fact]
    public void Whatever_a_workflow_runs_is_one_line_that_runs_one_of_the_repositorys_scripts()
    {
        var ran = Workflows.SelectMany(workflow => Runs().Matches(workflow.Value).Select(match => (Workflow: workflow.Key, What: match.Groups["what"].Value.TrimEnd('\r')))).ToList();

        Assert.True(ran.Count >= 7, $"Only {ran.Count} run steps were found.");
        Assert.All(ran, run =>
        {
            var line = OneScriptAndItsWords().Match(run.What);
            Assert.True(line.Success, $"{run.Workflow} runs '{run.What.Trim()}', which is not one line of 'dotnet run --file tools/<script>.cs' and its words.");
            if (line.Groups["built"].Success)
            {
                Assert.Equal("release.yml", run.Workflow);
                Assert.Equal(" " + Publishing, run.What);
            }

            Assert.True(File.Exists(Path.Combine(Root, "tools", line.Groups["script"].Value)), $"{run.Workflow} runs tools/{line.Groups["script"].Value}, which does not exist.");

            // With GitHub's own expressions taken out, nothing is left that a shell would act on.
            var words = GitHubsOwnPathOrRef().Replace(line.Groups["words"].Value, "x");
            Assert.True(words.All(character => char.IsAsciiLetterOrDigit(character) || character is ' ' or '-' or '/' or '.' or '_'), $"{run.Workflow} runs '{run.What.Trim()}', which holds more than words, options, and paths.");
        });

        // And nothing says how or where a step is run but the step's own one line.
        Assert.All(Workflows.Values, workflow => Assert.All(
            new[] { "shell:", "working-directory:", "defaults:" },
            ofAShell => Assert.DoesNotContain(ofAShell, workflow, StringComparison.Ordinal)));
    }

    // SECURITY INVARIANT: a workflow uses an action by its commit and by nothing that can be moved. A tag on an
    // action belongs to whoever owns the action, and the workflow that builds a release would run what it then
    // pointed at. The version stands beside the commit, for a person.
    [Fact]
    public void Every_action_a_workflow_uses_is_named_by_its_commit_with_its_version_beside_it()
    {
        var used = Workflows.SelectMany(workflow => Uses().Matches(workflow.Value).Select(match => (Workflow: workflow.Key, What: match.Groups["what"].Value, After: match.Groups["rest"].Value.TrimEnd('\r')))).ToList();

        Assert.True(used.Count >= 8, $"Only {used.Count} uses were found.");
        Assert.All(used, use =>
        {
            // A workflow of this repository, called from another of its workflows, is in the same commit.
            if (use.What.StartsWith("./", StringComparison.Ordinal))
            {
                return;
            }

            Assert.True(NamedByItsCommit().IsMatch(use.What), $"{use.Workflow} uses '{use.What}', which is not named by a commit.");
            // WorkflowReader has checked the version comment on this parsed action before removing comments.
        });

        // And they are the few a job is made of: what checks the repository out, what sets a toolchain up, and
        // what carries a file from one job to the next.
        Assert.Equal(
            ["./.github/workflows/ci.yml", "actions/checkout", "actions/download-artifact", "actions/setup-dotnet", "actions/setup-node", "actions/upload-artifact"],
            used.Select(use => use.What.Split('@')[0]).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal));
    }

    // SECURITY INVARIANT: a workflow's token reads and does nothing more, except in the one job that publishes a
    // release. Whatever a package or the engine brings with it runs in a job whose token cannot write.
    [Fact]
    public void A_workflows_token_only_reads_except_in_the_one_job_that_publishes()
    {
        Assert.All(Workflows, workflow => Assert.Contains("\npermissions:\n  contents: read\n", workflow.Value, StringComparison.Ordinal));
        Assert.Empty(MayWrite().Matches(Workflows["ci.yml"]));

        // One permission to write in the whole of it, and it is the publishing job's.
        Assert.Single(MayWrite().Matches(Workflows["release.yml"]));
        Assert.Contains("    permissions:\n      contents: write\n", Job("release.yml", "publish"), StringComparison.Ordinal);
        Assert.Empty(MayWrite().Matches(Job("release.yml", "build")));
        Assert.Empty(MayWrite().Matches(Job("release.yml", "test")));
    }

    // SECURITY INVARIANT: of what the repository itself runs, one step receives the token that can write:
    // 'publish', without building or restoring, after the tool was built without it. GitHub's pinned actions
    // receive the job's token as they always do, including checkout and the artifact download. GH_TOKEN is
    // given in the publish step's environment, never a job's or a workflow's.
    [Fact]
    public void A_token_is_handed_to_one_step_which_runs_only_the_release_tools_publish()
    {
        Assert.DoesNotContain("GH_TOKEN", Workflows["ci.yml"], StringComparison.Ordinal);
        Assert.All(Workflows.Values, workflow =>
        {
            Assert.DoesNotContain("secrets.", workflow, StringComparison.Ordinal);
            Assert.DoesNotContain("GITHUB_TOKEN", workflow, StringComparison.Ordinal);
        });

        var (build, publish) = (Steps(Job("release.yml", "build")), Steps(Job("release.yml", "publish")));
        var handed = build.Concat(publish).Where(step => step.Contains("GH_TOKEN", StringComparison.Ordinal) || step.Contains("github.token", StringComparison.Ordinal)).ToList();

        // One step in the whole of it, with the token in its own environment and one thing to run.
        Assert.Single(Regex.Matches(Workflows["release.yml"], "GH_TOKEN", RegexOptions.None, TimeSpan.FromSeconds(5)));
        Assert.Single(Regex.Matches(Workflows["release.yml"], @"github\.token", RegexOptions.None, TimeSpan.FromSeconds(5)));
        Assert.Single(handed);
        Assert.Contains("        env:\n          GH_TOKEN: ${{ github.token }}\n          SWITCHBOARD_RELEASE_SHA256: ${{ needs.build.outputs.sha256 }}\n        run: ", handed[0], StringComparison.Ordinal);
        Assert.Equal([Publishing], Ran(handed[0]));
        Assert.DoesNotContain(build, step => step.Contains("GH_TOKEN", StringComparison.Ordinal));

        // The job that can write runs the release tool twice and nothing else: first with no token, which
        // builds the tool, and then 'publish'. It builds no release, and it comes after the job that did.
        Assert.Equal([Tool + "status", Publishing], Ran(Job("release.yml", "publish")));
        Assert.DoesNotContain("GH_TOKEN", publish.Single(step => step.Contains(Tool + "status", StringComparison.Ordinal)), StringComparison.Ordinal);
        Assert.Contains("needs: build", Job("release.yml", "publish"), StringComparison.Ordinal);
        Assert.Contains("    if: github.ref_type == 'tag'\n", Job("release.yml", "publish"), StringComparison.Ordinal);

        // The tool speaks to GitHub through gh, which holds the token: it never reads it for itself.
        Assert.DoesNotContain("GetEnvironmentVariable(\"GH_TOKEN\")", ReleaseTool, StringComparison.Ordinal);
        Assert.Contains("start.Environment.Remove(\"GH_TOKEN\")", ReleaseTool, StringComparison.Ordinal);
        Assert.DoesNotContain("GetEnvironmentVariable(\"GITHUB_TOKEN\")", ReleaseTool, StringComparison.Ordinal);
        Assert.Contains("SameTag(stillTagged.Output, localObject)", ReleaseTool, StringComparison.Ordinal);
    }

    // The owner's ruling: the files of a GitHub release are built on GitHub's runner and nowhere else. So
    // 'publish' is run by the workflow's publish job and by nothing else, and the tool refuses it anywhere but
    // on a runner and for a version whose tag names a release, which was built on a Mac. And nothing fetches a
    // release's file from GitHub: an earlier release there would have to be a zip that a Mac built.
    [Fact]
    public void The_files_of_a_GitHub_release_are_built_on_the_runner_and_nothing_fetches_one_from_GitHub()
    {
        Assert.DoesNotContain(Ran(Job("release.yml", "build")), ran => ran.Contains("publish", StringComparison.Ordinal));
        Assert.DoesNotContain(Ran(Workflows["ci.yml"]), ran => ran.Contains("publish", StringComparison.Ordinal));
        Assert.Single(Ran(Workflows["release.yml"]), ran => ran == Publishing);

        Assert.Contains("Environment.GetEnvironmentVariable(\"GITHUB_ACTIONS\") != \"true\"", ReleaseTool, StringComparison.Ordinal);
        Assert.Contains("if (annotation.Sha256 is { } released)", ReleaseTool, StringComparison.Ordinal);
        Assert.True(
            ReleaseTool.IndexOf("Environment.GetEnvironmentVariable(\"GITHUB_ACTIONS\") != \"true\"", StringComparison.Ordinal) < ReleaseTool.IndexOf("\"--method\", \"POST\"", StringComparison.Ordinal),
            "The release tool publishes before it has seen that it is on a runner.");

        // A version is built once, and whether it has been is read from its tag: so a tag whose words cannot be
        // read is not built from, and a tag that names a release is neither built from nor published for.
        Assert.Contains("if (!IsAnnotated(\"v\" + version))", ReleaseTool, StringComparison.Ordinal);
        Assert.Contains("GitRead(\"cat-file\", \"-t\", pinned).Trim() != \"tag\"", ReleaseTool, StringComparison.Ordinal);
        Assert.Contains("if (AnnotationOf(\"v\" + version).Sha256 is { } released)", ReleaseTool, StringComparison.Ordinal);

        // No word of the tool, and no step of a workflow, downloads a file of a release.
        Assert.DoesNotContain("\"download\"", ReleaseTool, StringComparison.Ordinal);
        Assert.All(Workflows.Values, workflow => Assert.DoesNotContain("-- earlier", workflow, StringComparison.Ordinal));
        Assert.DoesNotContain("--zip", ReleaseTool, StringComparison.Ordinal);
    }

    // SECURITY INVARIANT: what a release is verified against is what it was meant to be: the engine is fetched
    // by its SHA-256. That is the release tool's doing, so it is held there: a workflow fetches nothing itself.
    [Fact]
    public void What_the_release_is_verified_against_is_held_to_a_hash()
    {
        Assert.Matches(@"\nconst string EngineSha256 = ""[0-9a-f]{64}"";\n", ReleaseTool);
        Assert.Matches(@"\nconst string EngineAddress = ""https://github\.com/MetaCubeX/mihomo/releases/download/v[0-9.]+/mihomo-darwin-arm64-v[0-9.]+\.gz"";\n", ReleaseTool);
        Assert.Contains("EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13", ReleaseTool, StringComparison.Ordinal);
        Assert.Contains("if (sha256 != EngineSha256)", ReleaseTool, StringComparison.Ordinal);
        Assert.Contains("address.Scheme != Uri.UriSchemeHttps", ReleaseTool, StringComparison.Ordinal);

        // Held to the hash before it is unpacked: the comparison stands before the first byte is written.
        Assert.True(
            ReleaseTool.IndexOf("if (sha256 != EngineSha256)", StringComparison.Ordinal) < ReleaseTool.IndexOf("new GZipStream(", StringComparison.Ordinal),
            "The engine is unpacked before it is held to its SHA-256.");

        var build = Ran(Job("release.yml", "build"));
        var verified = build.FindIndex(ran => ran.Contains("--engine-binary", StringComparison.Ordinal));
        Assert.InRange(build.IndexOf(Tool + "engine --into ${{ runner.temp }}/engine"), 0, verified - 1);
    }

    // A ref is checked, then built and verified by the release tool; only a tag is published, and a branch is a
    // rehearsal. That one choice, a tag or not, is the only one a workflow makes. A workflow never releases
    // by itself: it makes no tag, and it leaves no verification out.
    [Fact]
    public void A_ref_is_checked_then_built_and_verified_by_the_release_tool_and_only_a_tag_is_published()
    {
        var release = Workflows["release.yml"];
        var build = Job("release.yml", "build");

        Assert.Contains("uses: ./.github/workflows/ci.yml", Job("release.yml", "test"), StringComparison.Ordinal);
        Assert.Contains("needs: test", build, StringComparison.Ordinal);
        Assert.Equal(
            [
                Tool + "status",
                Tool + "engine --into ${{ runner.temp }}/engine",
                Tool + "bundle --keep --engine-binary ${{ runner.temp }}/engine/mihomo",
                Tool + "adhoc --engine-binary ${{ runner.temp }}/engine/mihomo",
            ],
            Ran(build));

        var steps = Steps(build);
        Assert.Contains("        if: github.ref_type == 'tag'\n", steps.Single(step => step.Contains("bundle --keep", StringComparison.Ordinal)), StringComparison.Ordinal);
        Assert.Contains("        if: github.ref_type != 'tag'\n", steps.Single(step => step.Contains("-- adhoc", StringComparison.Ordinal)), StringComparison.Ordinal);
        Assert.All(Workflows.Values, workflow => Assert.All(
            Conditions().Matches(workflow).Select(match => match.Groups["when"].Value.TrimEnd('\r')),
            when => Assert.Contains(when, new[] { "github.ref_type == 'tag'", "github.ref_type != 'tag'" })));

        Assert.All(new[] { "--no-verify", "--elsewhere", "-- release", "-- set " }, never => Assert.DoesNotContain(never, release, StringComparison.Ordinal));

        // What was kept crosses to the job that publishes as it was kept, and is put where the tool looks for it.
        Assert.Contains("          name: release\n          path: local/releases\n          if-no-files-found: error\n", build, StringComparison.Ordinal);
        Assert.Contains("          name: release\n          path: local/releases\n", Job("release.yml", "publish"), StringComparison.Ordinal);
        Assert.Contains("    outputs:\n      sha256: ${{ steps.bundle.outputs.sha256 }}\n", build, StringComparison.Ordinal);
        Assert.Contains("        id: bundle\n", steps.Single(step => step.Contains("bundle --keep", StringComparison.Ordinal)), StringComparison.Ordinal);
        Assert.Contains("Environment.GetEnvironmentVariable(\"GITHUB_OUTPUT\")", ReleaseTool, StringComparison.Ordinal);
    }

    // The owner's ruling: optional, but strict. Started, a workflow holds to everything it held to: no step may
    // fail and the run pass, every job has a bound on its time, no checkout leaves a credential behind, and a
    // release is built without a cache of packages.
    [Fact]
    public void Started_a_workflow_is_strict_and_nothing_in_it_fails_quietly()
    {
        Assert.All(Workflows, workflow =>
        {
            Assert.All(
                new[] { "continue-on-error", "always()", "failure()", "cancelled()", "|| true", "|| :", "fail-fast: false", "if-no-files-found: warn", "if-no-files-found: ignore" },
                lenient => Assert.DoesNotContain(lenient, workflow.Value, StringComparison.Ordinal));

            var checkouts = Regex.Matches(workflow.Value, "uses: actions/checkout@", RegexOptions.None, TimeSpan.FromSeconds(5)).Count;
            Assert.True(checkouts >= 1, $"{workflow.Key} checks nothing out.");
            Assert.Equal(checkouts, Regex.Matches(workflow.Value, "persist-credentials: false", RegexOptions.None, TimeSpan.FromSeconds(5)).Count);

            // Every job that runs on a machine of its own has a bound on how long it may take.
            Assert.Equal(
                Regex.Matches(workflow.Value, @"^    runs-on: macos-\d+$", RegexOptions.Multiline, TimeSpan.FromSeconds(5)).Count,
                Regex.Matches(workflow.Value, @"^    timeout-minutes: \d+$", RegexOptions.Multiline, TimeSpan.FromSeconds(5)).Count);
            Assert.DoesNotContain("ubuntu", workflow.Value, StringComparison.Ordinal);
            Assert.DoesNotContain("windows", workflow.Value, StringComparison.Ordinal);
        });

        Assert.DoesNotContain("cache:", Workflows["release.yml"], StringComparison.Ordinal);

        // The two do not wait on each other, or stand in each other's way, by sharing a group.
        Assert.Contains("\nconcurrency:\n  group: ci-${{ github.workflow }}-${{ github.ref }}\n", Workflows["ci.yml"], StringComparison.Ordinal);
        Assert.Contains("\nconcurrency:\n  group: release-${{ github.ref }}\n", Workflows["release.yml"], StringComparison.Ordinal);
    }

    // The checks GitHub runs are the repository's own, and they are one script: the same six steps, in the
    // same order, on a runner as on a developer's Mac, and no way to ask it for fewer.
    [Fact]
    public void The_checks_a_workflow_runs_are_the_repositorys_own_script_whole()
    {
        Assert.Equal(["dotnet run --file tools/check.cs"], Ran(Job("ci.yml", "check")));
        Assert.Single(Regex.Matches(Workflows["ci.yml"], "runs-on: macos-", RegexOptions.None, TimeSpan.FromSeconds(5)));

        var script = File.ReadAllText(Path.Combine(Root, "tools", "check.cs"));
        string[] inOrder =
        [
            "\"dotnet\", [\"restore\", \"SwitchBoard.slnx\", \"--locked-mode\"]",
            "\"dotnet\", [\"build\", \"SwitchBoard.slnx\", \"--no-restore\"]",
            "\"dotnet\", [\"test\", \"SwitchBoard.slnx\", \"--no-build\"]",
            "\"dotnet\", [\"format\", \"SwitchBoard.slnx\", \"--verify-no-changes\", \"--no-restore\"]",
            "dashboard, \"npm\", [\"ci\"]",
            "dashboard, \"npm\", [\"run\", \"check\"]",
        ];
        var places = inOrder.Select(step => script.IndexOf(step, StringComparison.Ordinal)).ToList();
        Assert.All(places, place => Assert.True(place >= 0, "A check is missing from tools/check.cs."));
        Assert.Equal(places.Order(), places);

        // It takes nothing, so nothing leaves a step out, and it hides nothing from what it starts.
        Assert.Contains("if (args.Length > 0)", script, StringComparison.Ordinal);
        Assert.DoesNotContain("Environment.Remove", script, StringComparison.Ordinal);
    }
}
