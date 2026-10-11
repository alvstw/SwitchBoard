using System.Text.RegularExpressions;
using SwitchBoard.CodeGen;

namespace SwitchBoard.Integration.Tests;

/// <summary>
/// What GitHub runs for this repository is in .github/workflows, and one of the two workflows builds and
/// publishes what is then installed as root. Nothing here can run a workflow, so these tests hold what can be
/// read off the files: what each may use, what its token may do, and that the job which publishes runs
/// nothing of the repository's.
/// </summary>
public sealed partial class WorkflowTests
{
    private static readonly string Root = GeneratedPipeline.FindRepositoryRoot(AppContext.BaseDirectory);

    private static readonly IReadOnlyDictionary<string, string> Workflows = Directory
        .GetFiles(Path.Combine(Root, ".github", "workflows"), "*.yml")
        .ToDictionary(file => Path.GetFileName(file), File.ReadAllText, StringComparer.Ordinal);

    [GeneratedRegex(@"^\s*(?:- )?uses: (?<what>\S+)(?<rest>.*)$", RegexOptions.Multiline)]
    private static partial Regex Uses();

    [GeneratedRegex(@"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")]
    private static partial Regex NamedByItsCommit();

    [GeneratedRegex(@"^ # v\d+\.\d+\.\d+$")]
    private static partial Regex ItsVersionBeside();

    [GeneratedRegex(@"^\s+[a-z-]+: write\s*$", RegexOptions.Multiline)]
    private static partial Regex MayWrite();

    /// <summary>One job of a workflow: from its name, two spaces in, to the next job or the end.</summary>
    private static string Job(string workflow, string name)
    {
        var text = Workflows[workflow];
        var start = text.IndexOf($"\n  {name}:\n", StringComparison.Ordinal);
        Assert.True(start >= 0, $"{workflow} has no job '{name}'.");

        var next = Regex.Match(text[(start + 1)..], @"^  [a-z][\w-]*:\n", RegexOptions.Multiline, TimeSpan.FromSeconds(5));
        var following = next.NextMatch();
        return following.Success ? text.Substring(start, following.Index + 1) : text[start..];
    }

    [Fact]
    public void There_are_the_two_workflows()
    {
        Assert.Equal(["ci.yml", "release.yml"], Workflows.Keys.Order(StringComparer.Ordinal));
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
            Assert.True(ItsVersionBeside().IsMatch(use.After), $"{use.Workflow} uses '{use.What}' without its version beside it.");
        });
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

    // SECURITY INVARIANT: the job that can write runs nothing of the repository's: it does not check the
    // repository out, builds nothing, and installs nothing. It takes what the job before it built, checks it
    // against the SHA-256 that came with it, and publishes that.
    [Fact]
    public void The_job_that_publishes_runs_nothing_of_the_repositorys()
    {
        var publish = Job("release.yml", "publish");

        Assert.DoesNotContain("actions/checkout", publish, StringComparison.Ordinal);
        Assert.All(new[] { "dotnet ", "npm ", "node ", "tools/", "curl " }, ran => Assert.DoesNotContain(ran, publish, StringComparison.Ordinal));
        Assert.Contains("needs: build", publish, StringComparison.Ordinal);
        Assert.Contains("if: github.event_name == 'push'", publish, StringComparison.Ordinal);
        Assert.Contains("sha256sum --check --strict", publish, StringComparison.Ordinal);
        Assert.Contains("--verify-tag", publish, StringComparison.Ordinal);

        // A beta is published as what comes before a version, and never as the version's own release.
        Assert.Contains("case \"$GITHUB_REF_NAME\" in *-*) prerelease=true ;; esac", publish, StringComparison.Ordinal);
        Assert.Contains("--prerelease=\"$prerelease\"", publish, StringComparison.Ordinal);
    }

    // SECURITY INVARIANT: what a release is verified against and upgraded from is what it was meant to be. The
    // engine is fetched by its SHA-256, and the earlier release's zip is held to the SHA-256 its own tag names.
    [Fact]
    public void What_the_release_is_verified_against_is_held_to_a_hash()
    {
        var build = Job("release.yml", "build");

        Assert.Matches(@"\n  ENGINE_SHA256: [0-9a-f]{64}\n", Workflows["release.yml"]);
        Assert.Contains("echo \"$ENGINE_SHA256  $asset.gz\" | shasum -a 256 --check --strict", build, StringComparison.Ordinal);
        Assert.Contains("--proto '=https'", build, StringComparison.Ordinal);
        Assert.Contains("if [ \"$named\" != \"$actual\" ]; then", build, StringComparison.Ordinal);
    }

    // A version's release is the one built from its tag, kept only after it has been verified; a run by hand
    // is a rehearsal, and publishes nothing.
    [Fact]
    public void A_tag_is_tested_then_built_and_verified_by_the_release_tool_and_a_run_by_hand_publishes_nothing()
    {
        var release = Workflows["release.yml"];
        var build = Job("release.yml", "build");

        Assert.Contains("\n  push:\n    tags: [\"v*\"]\n  workflow_dispatch:\n", release, StringComparison.Ordinal);
        Assert.Contains("uses: ./.github/workflows/ci.yml", Job("release.yml", "test"), StringComparison.Ordinal);
        Assert.Contains("needs: test", build, StringComparison.Ordinal);
        Assert.Contains("dotnet run --file tools/release.cs -- bundle --keep --engine-binary", build, StringComparison.Ordinal);
        Assert.Contains("dotnet run --file tools/release.cs -- adhoc --engine-binary", build, StringComparison.Ordinal);
        Assert.DoesNotContain("--no-verify", release, StringComparison.Ordinal);
        Assert.DoesNotContain("gh release create", build, StringComparison.Ordinal);
    }

    // The checks GitHub runs are the repository's own, as guides/commands.md has them.
    [Fact]
    public void Every_push_and_pull_request_is_held_to_the_repositorys_own_checks()
    {
        var checks = Workflows["ci.yml"];

        Assert.Contains("\n  push:\n    branches: [\"**\"]\n  pull_request:\n  workflow_call:\n", checks, StringComparison.Ordinal);
        Assert.All(
            new[]
            {
                "dotnet restore SwitchBoard.slnx --locked-mode",
                "dotnet build SwitchBoard.slnx --no-restore",
                "dotnet test SwitchBoard.slnx --no-build",
                "dotnet format SwitchBoard.slnx --verify-no-changes --no-restore",
                "npm ci",
                "npm run check",
            },
            command => Assert.Contains($"run: {command}\n", checks, StringComparison.Ordinal));
        Assert.Equal(2, Regex.Matches(checks, "runs-on: macos-", RegexOptions.None, TimeSpan.FromSeconds(5)).Count);
    }
}
