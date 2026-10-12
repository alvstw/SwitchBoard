using System.Diagnostics;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SwitchBoard.CodeGen;

namespace SwitchBoard.Integration.Tests;

[CollectionDefinition("Release tool", DisableParallelization = true)]
public sealed class ReleaseToolCollection : ICollectionFixture<ReleaseToolFixture>;

// These run the entry point as a process, with real Git and made-up release files. No program in
// a fixture zip is a product program, and gh is always the fixture's stand-in. The collection owns its one
// temporary working tree and runs alone, so compilation and process tests do not disturb timing tests.
[Collection("Release tool")]
public sealed class ReleaseToolTests(ReleaseToolFixture fixture)
{
    [Theory]
    [InlineData("absent")]
    [InlineData("empty")]
    [InlineData("wrong")]
    [InlineData("upper")]
    [InlineData("shell")]
    public async Task The_builds_hash_is_required_as_data_before_any_child_is_started(string form)
    {
        fixture.Reset();
        var hash = form switch
        {
            "absent" => null,
            "empty" => string.Empty,
            "wrong" => new string('0', 64),
            "upper" => fixture.Hash.ToUpperInvariant(),
            _ => "$(touch " + fixture.Marker + ")",
        };
        var result = await fixture.Tool(["publish"], hash);
        Assert.Equal(1, result.ExitCode);
        Assert.Contains(form == "wrong" ? "not what this run built and verified" : "SWITCHBOARD_RELEASE_SHA256", result.Text, StringComparison.Ordinal);
        Assert.Empty(fixture.Calls());
        if (form != "wrong")
        {
            Assert.False(File.Exists(Path.Combine(fixture.Area, "git-calls")));
        }
        Assert.False(File.Exists(fixture.Marker));
    }

    [Theory]
    [InlineData("ok", 0, "Published", "public")]
    [InlineData("draft-by-tag-hidden", 0, "Published", "public")]
    [InlineData("local-race", 1, "not the annotated tag here", "absent")]
    [InlineData("cleanup", 0, "Scratch cleanup failed separately", "public")]
    [InlineData("file-after-create", 1, "a draft is there", "draft")]
    [InlineData("existing", 1, "already", "public")]
    [InlineData("remote-tag", 1, "not the annotated tag here", "absent")]
    [InlineData("moved-tag", 1, "tag changed", "draft")]
    [InlineData("create-none", 1, "no release is there", "absent")]
    [InlineData("create-effect", 1, "a draft is there", "draft")]
    [InlineData("create-unreadable", 1, "a draft is there", "draft")]
    [InlineData("upload-first", 1, "a draft is there", "draft")]
    [InlineData("upload-second", 1, "a draft is there", "draft")]
    [InlineData("digest", 1, "a draft is there", "draft")]
    [InlineData("size", 1, "a draft is there", "draft")]
    [InlineData("asset-name", 1, "a draft is there", "draft")]
    [InlineData("tag-name", 1, "a draft is there", "draft")]
    [InlineData("prerelease", 1, "a draft is there", "draft")]
    [InlineData("draft-state", 1, "a public release is there", "public")]
    [InlineData("draft-read", 1, "a draft is there", "draft")]
    [InlineData("edit-none", 1, "fully checked draft", "draft")]
    [InlineData("edit-effect", 1, "a public release is there", "public")]
    [InlineData("public-read", 1, "a public release is there", "public")]
    [InlineData("public-draft", 1, "a draft is there", "draft")]
    [InlineData("public-tag", 1, "unexpected tag", "public")]
    [InlineData("public-missing", 1, "assets", "public")]
    [InlineData("public-digest", 1, "sha256:", "public")]
    [InlineData("public-id", 1, "ID 102", "public")]
    [InlineData("unknown", 1, "state could not be read", "draft")]
    [InlineData("start-upload", 1, "state could not be read", "draft")]
    [InlineData("start-edit", 1, "state could not be read", "public")]
    public async Task Publication_keeps_its_own_id_and_reports_each_outcome(string scenario, int exit, string said, string state)
    {
        fixture.Reset(scenario);
        var result = await fixture.Tool(["publish"], fixture.Hash);
        Assert.Equal(exit, result.ExitCode);
        Assert.Contains(said, result.Text, StringComparison.Ordinal);
        Assert.Equal(state, fixture.State());
        var calls = fixture.Calls();
        Assert.DoesNotContain("releases/tags/", calls, StringComparison.Ordinal);
        Assert.DoesNotContain("release upload", calls, StringComparison.Ordinal);
        Assert.DoesNotContain("release edit", calls, StringComparison.Ordinal);
        if (scenario == "ok")
        {
            Assert.Contains("releases/101/assets?name=", calls, StringComparison.Ordinal);
            Assert.Equal(2, calls.Split('\n').Count(line => line.Contains("git/ref/tags/", StringComparison.Ordinal)));
            Assert.Equal(File.ReadAllBytes(fixture.Zip), File.ReadAllBytes(Path.Combine(fixture.Area, "uploaded.zip")));
            Assert.Equal($"{fixture.Hash}  {Path.GetFileName(fixture.Zip)}\n", File.ReadAllText(Path.Combine(fixture.Area, "uploaded.sha256")));
        }
        if (scenario is "remote-tag" or "local-race" or "existing")
        {
            Assert.DoesNotContain("POST", calls, StringComparison.Ordinal);
        }
        if (exit == 1 && state != "absent" && scenario != "existing")
        {
            Assert.Contains("Do not rebuild", result.Text, StringComparison.Ordinal);
            Assert.Contains("\'repos/fixture/release/releases", result.Text, StringComparison.Ordinal);
            Assert.Contains("removed nothing on GitHub", result.Text, StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData("GITHUB_REPOSITORY", "owner/repo/../other")]
    [InlineData("GITHUB_REPOSITORY", "owner/..")]
    [InlineData("GITHUB_REPOSITORY", "./repo")]
    [InlineData("GITHUB_REPOSITORY", "owner/repo;echo hostile")]
    [InlineData("GITHUB_REPOSITORY", "owner/repo?query")]
    [InlineData("GITHUB_REPOSITORY", "owner/repo\n")]
    [InlineData("GITHUB_REPOSITORY", "owner_with_underscore/name")]
    [InlineData("GITHUB_SERVER_URL", "https://hostile.invalid")]
    [InlineData("GITHUB_SERVER_URL", "https://github.com/")]
    [InlineData("GITHUB_RUN_ID", "1;echo hostile")]
    [InlineData("GITHUB_RUN_ID", "1\n")]
    public async Task Publication_refuses_a_runner_value_of_another_shape_before_any_child(string variable, string value)
    {
        fixture.Reset();
        var result = await fixture.Tool(["publish"], fixture.Hash, new Dictionary<string, string> { [variable] = value });
        Assert.Equal(1, result.ExitCode);
        Assert.Contains(variable, result.Text, StringComparison.Ordinal);
        Assert.Empty(fixture.Calls());
        Assert.False(File.Exists(Path.Combine(fixture.Area, "git-calls")), result.Text);
    }

    [Theory]
    [InlineData("0.3.0-beta.2", true)]
    [InlineData("0.3.0", false)]
    public async Task Creation_sends_the_versions_own_prerelease_flag(string version, bool before)
    {
        fixture.Reset(version: version);
        var result = await fixture.Tool(["publish"], fixture.Hash);
        Assert.Equal(0, result.ExitCode);
        using var created = JsonDocument.Parse(File.ReadAllText(Path.Combine(fixture.Area, "created.json")));
        Assert.Equal(before, created.RootElement.GetProperty("prerelease").GetBoolean());
        Assert.True(created.RootElement.GetProperty("draft").GetBoolean());
    }

    [Fact]
    public async Task A_child_that_hangs_after_publication_is_stopped_and_the_state_is_reported()
    {
        fixture.Reset("edit-hangs");
        var time = Stopwatch.StartNew();
        var result = await fixture.Tool(["publish"], fixture.Hash);
        Assert.Equal(1, result.ExitCode);
        Assert.True(time.Elapsed < TimeSpan.FromSeconds(10), result.Text);
        Assert.Contains("a public release is there", result.Text, StringComparison.Ordinal);
        Assert.Contains("gh api", result.Text, StringComparison.Ordinal);
        Assert.Contains("Do not rebuild", result.Text, StringComparison.Ordinal);
        var pid = int.Parse(File.ReadAllText(Path.Combine(fixture.Area, "hanging-pid")), System.Globalization.CultureInfo.InvariantCulture);
        Assert.Throws<ArgumentException>(() => Process.GetProcessById(pid));
    }

    [Theory]
    [InlineData("group")]
    [InlineData("world")]
    [InlineData("ancestor")]
    [InlineData("link-unsafe")]
    [InlineData("link")]
    [InlineData("good")]
    public async Task A_temporary_root_is_real_private_and_has_trusted_ancestry(string shape)
    {
        fixture.Reset();
        var parent = Directory.CreateDirectory(Path.Combine(fixture.Area, "root-test-" + shape)).FullName;
        File.SetUnixFileMode(parent, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        var directory = Directory.CreateDirectory(Path.Combine(parent, "private")).FullName;
        File.SetUnixFileMode(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        if (shape == "group") File.SetUnixFileMode(directory, File.GetUnixFileMode(directory) | UnixFileMode.GroupWrite);
        if (shape is "world" or "link-unsafe") File.SetUnixFileMode(directory, File.GetUnixFileMode(directory) | UnixFileMode.OtherWrite);
        if (shape == "ancestor") File.SetUnixFileMode(parent, File.GetUnixFileMode(parent) | UnixFileMode.OtherWrite);
        var asked = directory;
        if (shape.StartsWith("link", StringComparison.Ordinal))
        {
            asked = Path.Combine(parent, "link");
            Directory.CreateSymbolicLink(asked, directory);
        }
        var result = await fixture.Tool(["publish"], fixture.Hash, new Dictionary<string, string> { ["SWITCHBOARD_RELEASE_TEMP"] = asked });
        if (shape is "good" or "link")
        {
            Assert.Equal(0, result.ExitCode);
            var real = new DirectoryInfo(directory).FullName;
            // Resolve the fixture's own /var link as well as the link the test deliberately introduced.
            real = Path.Combine(new DirectoryInfo(fixture.Area).ResolveLinkTarget(true)?.FullName ?? fixture.Area, Path.GetRelativePath(fixture.Area, directory));
            Assert.Equal(Path.GetFullPath(real), File.ReadAllText(Path.Combine(fixture.Area, "scratch-parent")));
            Assert.Empty(Directory.GetDirectories(directory));
        }
        else
        {
            Assert.Equal(1, result.ExitCode);
            Assert.Contains("SWITCHBOARD_RELEASE_TEMP", result.Text, StringComparison.Ordinal);
            Assert.Empty(fixture.Calls());
            Assert.False(File.Exists(Path.Combine(fixture.Area, "git-calls")));
            Assert.Empty(Directory.GetDirectories(directory));
        }
    }

    [Theory]
    [InlineData("edit-pipes", 0, "Published")]
    [InlineData("edit-tree", 1, "a public release is there")]
    public async Task Publication_bounds_output_held_by_a_descendant(string scenario, int exit, string said)
    {
        fixture.Reset(scenario);
        var time = Stopwatch.StartNew();
        try
        {
            var result = await fixture.Tool(["publish"], fixture.Hash);
            Assert.Equal(exit, result.ExitCode);
            Assert.True(time.Elapsed < TimeSpan.FromSeconds(5), result.Text);
            Assert.Contains(said, result.Text, StringComparison.Ordinal);
            if (exit == 1) Assert.Contains("Do not rebuild", result.Text, StringComparison.Ordinal);
            if (scenario == "edit-tree") fixture.AssertDescendantsStopped();
        }
        finally
        {
            await fixture.StopDescendants();
        }
        fixture.AssertDescendantsStopped();
    }

    [Theory]
    [InlineData("upload-progress", 0)]
    [InlineData("upload-stalls", 1)]
    public async Task An_upload_has_its_own_deadline_and_a_failure_reports_the_draft(string scenario, int exit)
    {
        fixture.Reset(scenario);
        var time = Stopwatch.StartNew();
        var result = await fixture.Tool(["publish"], fixture.Hash);
        Assert.Equal(exit, result.ExitCode);
        Assert.True(time.Elapsed < TimeSpan.FromSeconds(10), result.Text);
        if (exit == 0)
        {
            Assert.Contains("Published", result.Text, StringComparison.Ordinal);
            Assert.Equal("public", fixture.State());
            Assert.Contains("upload progress", File.ReadAllText(Path.Combine(fixture.Area, "upload-progress")), StringComparison.Ordinal);
        }
        else
        {
            Assert.Contains("a draft is there", result.Text, StringComparison.Ordinal);
            Assert.Contains("Do not rebuild", result.Text, StringComparison.Ordinal);
            var pid = int.Parse(File.ReadAllText(Path.Combine(fixture.Area, "hanging-pid")), System.Globalization.CultureInfo.InvariantCulture);
            Assert.Throws<ArgumentException>(() => Process.GetProcessById(pid));
        }
    }

    [Fact]
    public async Task The_test_runner_bounds_a_descendants_output_and_keeps_what_arrived()
    {
        fixture.Reset("runner-pipes");
        var time = Stopwatch.StartNew();
        try
        {
            var result = await fixture.RunPipeHolder();
            Assert.Equal(0, result.ExitCode);
            Assert.Contains("before exit", result.Text, StringComparison.Ordinal);
            Assert.True(time.Elapsed < TimeSpan.FromSeconds(3), result.Text);
        }
        finally
        {
            await fixture.StopDescendants();
        }
        fixture.AssertDescendantsStopped();
    }

    [Fact]
    public async Task A_stopped_child_keeps_the_output_that_arrived_before_its_deadline()
    {
        fixture.Reset("capture-hangs");
        try
        {
            var answer = await fixture.CaptureHangingChild();
            Assert.Equal(0, answer.ExitCode);
            Assert.Contains("-1", answer.Text, StringComparison.Ordinal);
            Assert.Contains("before exit", answer.Text, StringComparison.Ordinal);
            fixture.AssertDescendantsStopped();
        }
        finally
        {
            await fixture.StopDescendants();
        }
        fixture.AssertDescendantsStopped();
    }

    [Fact]
    public async Task Scratch_from_another_invocation_does_not_fail_this_ones_cleanup_check()
    {
        fixture.Reset("unrelated-scratch");
        try
        {
            var result = await fixture.Tool(["publish"], fixture.Hash);
            Assert.Equal(0, result.ExitCode);
            Assert.Contains("Published", result.Text, StringComparison.Ordinal);
        }
        finally
        {
            var record = Path.Combine(fixture.Area, "unrelated-scratch");
            if (File.Exists(record)) Directory.Delete(File.ReadAllText(record));
        }
    }

    [Theory]
    [InlineData("999999999", "60000 720000 1200000 30000")]
    [InlineData("0", "60000 720000 1200000 30000")]
    [InlineData("-1", "60000 720000 1200000 30000")]
    [InlineData("invalid", "60000 720000 1200000 30000")]
    [InlineData("123", "123 123 123 123")]
    public async Task A_test_limit_can_only_shorten_each_publication_budget(string value, string expected)
    {
        fixture.Reset();
        var result = await fixture.Limits(value);
        Assert.Equal(0, result.ExitCode);
        Assert.Equal(expected, result.Text.Trim());
    }

    [Fact]
    public async Task The_total_budget_also_stops_an_upload_and_recovery_can_still_report()
    {
        fixture.Reset("upload-progress");
        var result = await fixture.Tool(["publish"], fixture.Hash, new Dictionary<string, string> { ["SWITCHBOARD_RELEASE_TOTAL_MS"] = "2500" });
        Assert.Equal(1, result.ExitCode);
        Assert.Contains("a draft is there", result.Text, StringComparison.Ordinal);
        Assert.Equal("draft", fixture.State());
    }

    [Fact]
    public async Task Upgrade_evidence_for_another_runtime_is_not_this_upgrade()
    {
        fixture.Reset();
        File.Delete(fixture.Zip);
        var other = fixture.Runtime == "osx-arm64" ? "osx-x64" : "osx-arm64";
        fixture.Tag("0.3.0-beta.2", "SwitchBoard 0.3.0-beta.2\n\n" + ReleaseToolFixture.Elsewhere
            + "\nUpgrade proven from release 0.2.1, switchboard-0.2.1-" + other + ".zip, SHA-256 " + new string('a', 64) + ", where this was tagged.");
        var result = await fixture.Tool(["bundle", "--keep", "--engine-binary", fixture.Engine]);
        Assert.Equal(1, result.ExitCode);
        Assert.Contains("does not say that it was proven", result.Text, StringComparison.Ordinal);
        Assert.DoesNotContain("copied out of Git", result.Text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_candidate_exchanged_after_verification_is_not_kept_or_handed_on()
    {
        fixture.Reset();
        var hash = fixture.Hash;
        var copied = await fixture.Files("copy", fixture.Zip, hash, Path.Combine(fixture.Area, "verification-copy"));
        Assert.Equal(0, copied.ExitCode);
        var copy = copied.Text.Trim();
        Assert.Equal(hash, ReleaseToolFixture.Digest(File.ReadAllBytes(copy)));
        File.AppendAllText(fixture.Zip, "exchanged after verification");
        var directory = Path.Combine(fixture.Area, "kept-test");
        var kept = await fixture.Files("keep", fixture.Zip, hash, directory);
        Assert.Equal(1, kept.ExitCode);
        Assert.Contains("Nothing was kept", kept.Text, StringComparison.Ordinal);
        Assert.Empty(Directory.GetFiles(directory));
    }

    [Theory]
    [InlineData("candidate")]
    [InlineData("baseline")]
    public async Task A_zip_exchanged_after_its_first_check_is_refused_where_verification_consumes_it(string kind)
    {
        fixture.Reset();
        var original = kind == "candidate" ? fixture.Zip : fixture.MakeZip("0.2.1", "0.2.1");
        var hash = ReleaseToolFixture.Digest(File.ReadAllBytes(original));
        var copied = await fixture.Files("copy", original, hash, Path.Combine(fixture.Area, "first-check"));
        Assert.Equal(0, copied.ExitCode);
        var snapshot = copied.Text.Trim();
        File.AppendAllText(snapshot, "exchanged after first check");
        var refused = await fixture.Files("copy", snapshot, hash, Path.Combine(fixture.Area, "consumed"));
        Assert.Equal(1, refused.ExitCode);
        Assert.Contains("SHA-256", refused.Text, StringComparison.Ordinal);
        Assert.False(File.Exists(Path.Combine(fixture.Area, "installer-started")));
    }

    [Theory]
    [InlineData("create-public")]
    [InlineData("create-tag")]
    [InlineData("create-prerelease")]
    [InlineData("open-empty")]
    [InlineData("host")]
    [InlineData("missing-host")]
    [InlineData("repository")]
    [InlineData("method")]
    [InlineData("pagination")]
    [InlineData("unknown")]
    public async Task The_GitHub_standin_refuses_a_request_it_was_not_asked_properly(string fault)
    {
        fixture.Reset();
        var payload = Path.Combine(fixture.Area, "bad-payload.json");
        var create = new Dictionary<string, object>
        {
            ["tag_name"] = fault == "create-tag" ? "v0.0.0" : "v0.3.0-beta.2",
            ["name"] = "SwitchBoard 0.3.0-beta.2",
            ["body"] = Path.GetFileName(fixture.Zip),
            ["draft"] = fault != "create-public",
            ["prerelease"] = fault != "create-prerelease",
        };
        File.WriteAllText(payload, fault == "open-empty" ? "{}" : JsonSerializer.Serialize(create));
        string[] args = fault switch
        {
            "create-public" or "create-tag" or "create-prerelease" => ["api", "--method", "POST", "repos/fixture/release/releases", "--input", payload],
            "open-empty" => ["api", "--method", "PATCH", "repos/fixture/release/releases/101", "--input", payload],
            "host" => ["api", "--hostname", "hostile.invalid", "repos/fixture/release/git/ref/tags/v0.3.0-beta.2"],
            "repository" => ["api", "repos/fixture/another/git/ref/tags/v0.3.0-beta.2"],
            "method" => ["api", "--method", "DELETE", "repos/fixture/release/releases"],
            "pagination" => ["api", "repos/fixture/release/releases"],
            _ => ["api", "repos/fixture/release/unknown"],
        };
        if (fault == "open-empty")
        {
            var publicResult = await fixture.Tool(["publish"], fixture.Hash);
            Assert.Equal(0, publicResult.ExitCode);
        }
        if (fault != "host" && fault != "missing-host") args = [args[0], "--hostname", "github.com", .. args.Skip(1)];
        if (fault == "missing-host") args = ["api", "repos/fixture/release/git/ref/tags/v0.3.0-beta.2"];
        var refused = await fixture.Gh(args);
        Assert.Equal(99, refused.ExitCode);
        Assert.Contains("unsupported fixture gh request", refused.Text, StringComparison.Ordinal);
        if (fault == "missing-host") Assert.Contains("host", refused.Text, StringComparison.Ordinal);
        Assert.False(File.Exists(Path.Combine(fixture.Area, "leaked")));
    }

    [Fact]
    public async Task A_second_run_refuses_the_release_already_published_by_the_first()
    {
        fixture.Reset();
        var first = await fixture.Tool(["publish"], fixture.Hash);
        Assert.Equal(0, first.ExitCode);
        var second = await fixture.Tool(["publish"], fixture.Hash);
        Assert.Equal(1, second.ExitCode);
        Assert.Contains("already", second.Text, StringComparison.Ordinal);
        Assert.Equal("public", fixture.State());
        Assert.Single(fixture.Calls().Split('\n'), line => line.Contains("POST repos/fixture/release/releases --input", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_tag_object_is_pinned_before_its_commit_and_annotation_are_read()
    {
        fixture.Reset("local-race");
        var result = await fixture.Tool(["publish"], fixture.Hash);
        Assert.Equal(1, result.ExitCode);
        Assert.Single(File.ReadAllLines(Path.Combine(fixture.Area, "local-ref-reads")));
        Assert.Contains("not the annotated tag here", result.Text, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("release")]
    [InlineData("elsewhere")]
    [InlineData("keep")]
    public async Task A_named_baseline_cannot_replace_the_two_required_upgrades(string word)
    {
        fixture.Reset();
        string[] args = word switch
        {
            "release" => ["release", "--from", fixture.Zip],
            "elsewhere" => ["release", "--elsewhere", "--from", fixture.Zip],
            _ => ["bundle", "--keep", "--from", fixture.Zip],
        };
        var result = await fixture.Tool(args);
        Assert.Equal(2, result.ExitCode);
        Assert.Contains("finds both earlier", result.Text, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("manifest")]
    [InlineData("version")]
    [InlineData("hash")]
    [InlineData("unreadable")]
    [InlineData("no-hash")]
    [InlineData("no-tag")]
    [InlineData("historical")]
    public async Task An_earlier_zip_is_checked_before_anything_in_it_can_run(string fault)
    {
        fixture.Reset();
        var earlier = fixture.MakeZip("0.2.1", fault == "version" ? "0.2.2" : "0.2.1", fault == "manifest");
        var hash = ReleaseToolFixture.Digest(File.ReadAllBytes(earlier));
        var version = "0.2.1";
        if (fault == "historical")
        {
            earlier = fixture.MakeZip("0.3.0-beta.1", "0.3.0-beta.1");
            version = "0.3.0-beta.1";
        }
        if (fault != "no-tag")
        {
            fixture.Tag(version, fault switch
            {
                "unreadable" => $"SwitchBoard {version}\n\n SHA-256 {hash}",
                "no-hash" => $"SwitchBoard {version}\n\nUnknown old release declaration.",
                "historical" => "SwitchBoard 0.3.0-beta.1\n\nHistorical tag, made before hashes.",
                _ => $"SwitchBoard {version}\n\nRelease file {Path.GetFileName(earlier)}\nSHA-256 {(fault == "hash" ? new string('0', 64) : hash)}",
            });
        }
        if (fault == "version")
        {
            File.Delete(fixture.Zip);
            fixture.Git("tag", "-d", "v0.3.0-beta.2");
        }
        var result = await fixture.Tool(fault == "version"
            ? ["release", "--elsewhere", "--engine-binary", fixture.Engine]
            : ["verify", fixture.Zip, "--from", earlier, "--engine-binary", fixture.Engine]);
        Assert.Equal(1, result.ExitCode);
        Assert.Contains(fault switch
        {
            "hash" or "historical" => "not the zip its tag",
            "unreadable" or "no-hash" => "annotation of tag v0.2.1 cannot be read",
            "no-tag" => "no release hash",
            _ => "matching its own manifest",
        }, result.Text, StringComparison.Ordinal);
        Assert.False(File.Exists(Path.Combine(fixture.Area, "installer-started")), result.Text);
    }

    // The tags of 0.2.0 and 0.2.1 were written by hand, before the tool wrote tags, and say more after their
    // two lines: what was checked, and what the release was for. Words are words, so such a tag is read by its
    // two lines. A tag that says either of them a second time, in any spelling, is read by nobody: which of
    // the two a reader took would then be a matter of which reader.
    [Theory]
    [InlineData("words after", true)]
    [InlineData("a hash among the words", false)]
    [InlineData("the hash named again in small letters", false)]
    [InlineData("the file named again", false)]
    [InlineData("built elsewhere, said among the words", false)]
    public async Task An_earlier_tag_written_by_hand_is_read_by_its_two_lines_and_by_nothing_else_in_it(string shape, bool read)
    {
        fixture.Reset();
        var earlier = fixture.MakeZip("0.2.1", "0.2.1");
        var hash = ReleaseToolFixture.Digest(File.ReadAllBytes(earlier));
        var twoLines = $"SwitchBoard 0.2.1\n\nRelease file  {Path.GetFileName(earlier)}\nSHA-256       {hash}\n\n";
        fixture.Tag("0.2.1", twoLines + shape switch
        {
            "words after" => "Building this commit with tools/bundle.cs reproduces every file in that zip,\nhash for hash, and its 58 release checks pass. Checked after tagging.\n\nThe installer adopts a configuration whose lists start in the first column.",
            "a hash among the words" => $"Checked after tagging against {new string('0', 64)}.",
            "the hash named again in small letters" => $"sha-256 {new string('0', 64)}",
            "the file named again" => "The release file is switchboard-0.2.1-osx-x64.zip.",
            _ => "Checked after tagging.\n" + ReleaseToolFixture.Elsewhere,
        });

        var result = await fixture.Tool(["verify", fixture.Zip, "--from", earlier, "--engine-binary", fixture.Engine]);

        Assert.Equal(read, result.Text.Contains($"The earlier zip matches tag v0.2.1: SHA-256 {hash}.", StringComparison.Ordinal));
        Assert.Equal(!read, result.Text.Contains("annotation of tag v0.2.1 cannot be read", StringComparison.Ordinal));
        if (!read)
        {
            Assert.Equal(1, result.ExitCode);
            Assert.False(File.Exists(Path.Combine(fixture.Area, "installer-started")), result.Text);
        }
    }

    [Fact]
    public async Task A_build_consumes_the_checked_snapshot_and_the_archived_commit()
    {
        fixture.Reset("snapshot");
        File.Delete(fixture.Zip);
        var earlier = fixture.MakeZip("0.2.1", "0.2.1");
        var hash = ReleaseToolFixture.Digest(File.ReadAllBytes(earlier));
        fixture.Tag("0.2.1", $"SwitchBoard 0.2.1\n\nRelease file {Path.GetFileName(earlier)}\nSHA-256 {hash}");
        fixture.Git("tag", "-d", "v0.3.0-beta.2");
        File.WriteAllText(Path.Combine(fixture.Area, "original-baseline"), earlier);
        File.WriteAllText(Path.Combine(fixture.Area, "baseline-hash"), hash);
        File.WriteAllText(Path.Combine(fixture.Area, "repo", "local", "ignored-marker"), "not source");
        var result = await fixture.Tool(["release", "--elsewhere", "--engine-binary", fixture.Engine]);
        Assert.Equal(1, result.ExitCode);
        Assert.Contains("snapshot and archived source observed", result.Text, StringComparison.Ordinal);
        Assert.NotEqual(hash, ReleaseToolFixture.Digest(File.ReadAllBytes(earlier)));
        Assert.False(File.Exists(Path.Combine(fixture.Area, "installer-started")), result.Text);
    }

    [Theory]
    [InlineData("LF")]
    [InlineData("CRLF")]
    public async Task Evidence_is_read_from_the_same_normalized_annotation(string ending)
    {
        fixture.Reset(ending == "CRLF" ? "crlf" : "ok");
        File.Delete(fixture.Zip);
        var text = ReleaseToolFixture.Elsewhere + "\nUpgrade proven from release 0.2.1, switchboard-0.2.1-" + fixture.Runtime + ".zip, SHA-256 " + new string('a', 64) + ", where this was tagged.";
        fixture.Tag("0.3.0-beta.2", ("SwitchBoard 0.3.0-beta.2\n\n" + text).Replace("\n", ending == "LF" ? "\n" : "\r\n", StringComparison.Ordinal));
        var result = await fixture.Tool(["bundle", "--keep", "--engine-binary", fixture.Engine]);
        Assert.Equal(1, result.ExitCode);
        Assert.Contains("copied out of Git", result.Text, StringComparison.Ordinal);
        Assert.Contains("fixture stops before native build", result.Text, StringComparison.Ordinal);
        Assert.DoesNotContain("does not say that it was proven", result.Text, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("malformed")]
    [InlineData("lightweight")]
    [InlineData("status")]
    public async Task An_unreadable_tag_or_failed_Git_question_is_a_refusal(string fault)
    {
        fixture.Reset(fault);
        File.Delete(fixture.Zip);
        if (fault == "malformed")
        {
            fixture.Tag("0.3.0-beta.2", "SwitchBoard 0.3.0-beta.2\n\nUnknown declaration");
        }
        if (fault == "lightweight")
        {
            fixture.Git("tag", "-d", "v0.3.0-beta.2");
            fixture.Git("tag", "v0.3.0-beta.2");
        }
        var result = await fixture.Tool(["bundle", "--keep", "--engine-binary", fixture.Engine]);
        Assert.Equal(1, result.ExitCode);
        Assert.Contains(fault == "status" ? "Git could not answer" : fault == "lightweight" ? "not an annotated tag" : "cannot be read", result.Text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Verification_children_receive_neither_tokens_nor_runner_command_files()
    {
        fixture.Reset();
        var result = await fixture.Tool(["verify", fixture.Zip, "--engine-binary", fixture.Engine]);
        Assert.Equal(1, result.ExitCode);
        Assert.True(File.Exists(Path.Combine(fixture.Area, "installer-started")), result.Text);
        Assert.False(File.Exists(Path.Combine(fixture.Area, "leaked")), result.Text);
    }
}

public sealed class ReleaseToolFixture : IAsyncLifetime
{
    public const string Elsewhere = "The release of this version is built from this tag by the Release workflow on GitHub. Its SHA-256 is on the release that workflow publishes.";
    private readonly string root = GeneratedPipeline.FindRepositoryRoot(AppContext.BaseDirectory);
    public string Area { get; } = Path.Combine("/private/tmp", "release-tool-" + Guid.NewGuid().ToString("N"));
    private string Repository => Path.Combine(Area, "repo");
    private string Standins => Path.Combine(Area, "standins");
    public string Runtime => RuntimeInformation.RuntimeIdentifier;
    public string Marker => Path.Combine(Area, "executed");
    private string version = "0.3.0-beta.2";
    public string Zip => Path.Combine(Repository, "local", "releases", $"switchboard-{version}-{Runtime}.zip");
    public string Engine => Path.Combine(Standins, "engine");
    public string Hash => Digest(File.ReadAllBytes(Zip));
    private string scenario = "ok";

    public async Task InitializeAsync()
    {
        Directory.CreateDirectory(Area);
        File.SetUnixFileMode(Area, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        Copy(root, Repository);
        File.WriteAllText(Path.Combine(Repository, "release-fixture.txt"), "committed source");
        Directory.CreateDirectory(Standins);
        Directory.CreateDirectory(Path.Combine(Area, "empty-feed"));
        Git("init", "--object-format=sha1");
        Git("config", "user.name", "Release test");
        Git("config", "user.email", "release-test@invalid");
        Git("add", ".");
        Git("commit", "-m", "Made-up release test tree.");
        File.WriteAllText(Path.Combine(Area, "NuGet.Config"), "<configuration><packageSources><clear /></packageSources><auditSources><clear /></auditSources></configuration>");
        File.WriteAllText(Path.Combine(Repository, "tools", "release-files-test.cs"), """
            #!/usr/bin/env dotnet
            #:property RestorePackagesWithLockFile=false
            #:include release/files.cs
            #:property AllowUnsafeBlocks=true
            try
            {
                var path = args[0] == "copy"
                    ? ReleaseFiles.CopyForVerification(new ReleaseZip(args[1], args[2]), args[3])
                    : ReleaseFiles.Keep(args[1], args[3], args[2]);
                if (path is null) return 1;
                Console.WriteLine(path);
                return 0;
            }
            catch (InvalidDataException refused)
            {
                Console.Error.WriteLine(refused.Message);
                return 1;
            }
            """);
        Git("add", "tools/release-files-test.cs");
        Git("commit", "-m", "Add the fixture's file probe.");
        var children = Path.Combine(Repository, "tools", "release", "children.cs");
        var childSource = File.Exists(children) ? File.ReadAllText(children)
            : "using System.Diagnostics;\n" + File.ReadAllText(Path.Combine(Repository, "tools", "release", "verification.cs")).Split("static class ReleaseChildren", StringSplitOptions.None)[1].Insert(0, "static class ReleaseChildren");
        File.WriteAllText(Path.Combine(Repository, "tools", "children-probe.cs"), childSource);
        File.WriteAllText(Path.Combine(Repository, "tools", "release-children-test.cs"), """
            #!/usr/bin/env dotnet
            #:property RestorePackagesWithLockFile=false
            #:include children-probe.cs
            using System.Reflection;
            using System.Diagnostics;
            if (args[0] == "capture")
            {
                var start = new ProcessStartInfo("/usr/bin/python3") { RedirectStandardOutput = true, RedirectStandardError = true };
                start.ArgumentList.Add(args[1]);
                using var process = Process.Start(start)!;
                try
                {
                    var answer = ReleaseChildren.Capture(process, milliseconds: 1000);
                    Console.WriteLine(answer.ExitCode);
                    Console.WriteLine(answer.Output);
                }
                catch (TimeoutException)
                {
                    Console.WriteLine("-1, but the collected output was lost");
                }
                return;
            }
            var type = typeof(ReleaseChildren);
            var method = type.GetMethod("Shortened", BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic);
            Environment.SetEnvironmentVariable("FIXTURE_LIMIT", args[0]);
            var fields = new[] { "OrdinaryMilliseconds", "UploadMilliseconds", "PublicationMilliseconds", "RecoveryMilliseconds" };
            Console.WriteLine(string.Join(' ', fields.Select(name =>
                type.GetField(name, BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic) is { } field && method is not null
                    ? method.Invoke(null, new object[] { "FIXTURE_LIMIT", (int)field.GetValue(null)! }) : "missing")));
            """);
        Git("add", "tools/children-probe.cs", "tools/release-children-test.cs");
        Git("commit", "-m", "Add the fixture's deadline probe.");
        // Compile once, from the repository's source, with only the installed package cache and an empty feed.
        var compile = await Run("dotnet", ["run", "--file", "tools/release.cs", "-p:RestoreSources=" + Path.Combine(Area, "empty-feed"), "-p:RestoreConfigFile=" + Path.Combine(Area, "NuGet.Config"), "-p:NuGetAudit=false", "--", "help"]);
        Assert.True(compile.ExitCode == 0, compile.Text);
        var probe = await Run("dotnet", ["build", "tools/release-files-test.cs", "-p:RestoreConfigFile=" + Path.Combine(Area, "NuGet.Config"), "-p:NuGetAudit=false"]);
        Assert.True(probe.ExitCode == 0, probe.Text);
        Assert.True(Directory.Exists(Path.Combine(Area, "artifacts")));
        Assert.Equal(string.Empty, Git("status", "--porcelain").Trim());
        var limits = await Run("dotnet", ["build", "tools/release-children-test.cs", "-p:RestoreConfigFile=" + Path.Combine(Area, "NuGet.Config"), "-p:NuGetAudit=false"]);
        Assert.True(limits.ExitCode == 0, limits.Text);
        Reset();
    }

    public Task DisposeAsync()
    {
        RestoreCleanup();
        Directory.Delete(Area, recursive: true);
        return Task.CompletedTask;
    }

    public void Reset(string next = "ok", string version = "0.3.0-beta.2")
    {
        RestoreCleanup();
        foreach (var name in new[] { "verification-copy", "first-check", "consumed", "kept-test" })
        {
            var directory = Path.Combine(Area, name);
            if (Directory.Exists(directory)) Directory.Delete(directory, recursive: true);
        }
        scenario = next;
        this.version = version;
        File.WriteAllText(Path.Combine(Repository, "VERSION"), version + "\n");
        Git("add", "VERSION");
        Git("commit", "--allow-empty", "-m", "Set the fixture version.");
        foreach (var file in Directory.GetFiles(Area))
        {
            File.Delete(file);
        }
        if (Directory.Exists(Path.Combine(Repository, "local")))
        {
            Directory.Delete(Path.Combine(Repository, "local"), recursive: true);
        }
        foreach (var tag in Git("tag", "--list").Trim().Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            Git("tag", "-d", tag);
        }
        MakeZip(version, version);
        Tag(version, "SwitchBoard " + version + "\n\n" + Elsewhere);
        var local = Git("rev-parse", "refs/tags/v" + version).Trim();
        File.WriteAllText(Path.Combine(Area, "local-object"), local);
        WriteScript("engine", "exit 97\n");
        WriteScript("dotnet", """
            if [ "$FIXTURE_CASE" = snapshot ]; then
              baseline=$(cat "$FIXTURE_AREA/original-baseline")
              snapshot=$(find ../baselines -name '*.zip' -type f)
              actual=$(/usr/bin/shasum -a 256 "$snapshot")
              [ "${actual%% *}" = "$(cat "$FIXTURE_AREA/baseline-hash")" ] || exit 98
              [ "$(cat release-fixture.txt)" = 'committed source' ] || exit 98
              [ ! -e local/ignored-marker ] || exit 98
              echo 'snapshot and archived source observed'
            fi
            echo 'fixture stops before native build' >&2
            exit 97
            """);
        WriteScript("git", $$$"""
            echo "$*" >> "$FIXTURE_AREA/git-calls"
            if [ "$FIXTURE_CASE" = crlf ] && [ "$2" = tag ] && [ "$3" = --list ] && [ "$4" = '--format=%(contents)' ]; then
              /usr/bin/git "$@" | /usr/bin/awk '{printf "%s\r\n", $0}'
              exit 0
            fi
            case "$*" in
              *status*) if [ "$FIXTURE_CASE" = status ]; then echo 'fixture Git failure' >&2; exit 128; fi ;;
            esac
            for name in GH_TOKEN GITHUB_TOKEN GITHUB_OUTPUT GITHUB_ENV GITHUB_PATH GITHUB_STATE GITHUB_STEP_SUMMARY; do
              eval 'value=${'"$name"'+x}'
              if [ -n "$value" ]; then touch "$FIXTURE_AREA/leaked"; fi
            done
            if [ "$FIXTURE_CASE" = local-race ] && [ "$*" = '--no-optional-locks rev-parse --verify refs/tags/v0.3.0-beta.2' ]; then
              echo read >> "$FIXTURE_AREA/local-ref-reads"
              if [ -f "$FIXTURE_AREA/ref-already-read" ]; then echo '{{{new string('f', 40)}}}'; exit 0; fi
              touch "$FIXTURE_AREA/ref-already-read"
            fi
            case "$*" in
              *archive*) if [ "$FIXTURE_CASE" = snapshot ]; then printf changed >> "$(cat "$FIXTURE_AREA/original-baseline")"; fi ;;
            esac
            exec /usr/bin/git "$@"
            """);
        PrepareGh();
    }

    public void Tag(string version, string annotation)
    {
        if (Git("tag", "--list", "v" + version).Trim().Length > 0)
        {
            Git("tag", "-d", "v" + version);
        }
        Git("-c", "core.commentChar=;", "tag", "-a", "v" + version, "--cleanup=verbatim", "-m", annotation);
    }

    public string MakeZip(string nameVersion, string manifestVersion, bool damaged = false)
    {
        var name = $"switchboard-{nameVersion}-{Runtime}";
        var directory = Path.Combine(Area, "zip-source");
        if (Directory.Exists(directory))
        {
            Directory.Delete(directory, recursive: true);
        }
        var folder = Directory.CreateDirectory(Path.Combine(directory, name)).FullName;
        var script = "#!/bin/sh\ntouch \"$FIXTURE_AREA/installer-started\"\nfor name in GH_TOKEN GITHUB_TOKEN GITHUB_OUTPUT GITHUB_ENV GITHUB_PATH GITHUB_STATE GITHUB_STEP_SUMMARY; do\n eval 'value=${'\"$name\"'+x}'\n if [ -n \"$value\" ]; then touch \"$FIXTURE_AREA/leaked\"; fi\ndone\nexit 97\n";
        var files = new Dictionary<string, string>
        {
            ["installer/switchboard-install"] = script,
            ["daemon/SwitchBoard.Daemon"] = "fixture daemon",
            ["cli/switchboard"] = "fixture command",
            ["web/SwitchBoard.WebGateway"] = "fixture gateway",
            ["dashboard/index.html"] = "fixture page",
        };
        foreach (var doc in new[] { "HOW-IT-WORKS", "INSTALL", "OPERATING", "README", "RELEASE-NOTES", "WHAT-THE-INSTALLER-DOES" })
        {
            files[doc + ".md"] = "fixture " + manifestVersion;
        }
        foreach (var (path, content) in files)
        {
            var target = Path.Combine(folder, path);
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            File.WriteAllText(target, content);
            if (!path.EndsWith(".md", StringComparison.Ordinal) && path != "dashboard/index.html")
            {
                File.SetUnixFileMode(target, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }
        }
        File.WriteAllText(Path.Combine(folder, "manifest.json"), JsonSerializer.Serialize(new
        {
            version = manifestVersion,
            files = files.Select(pair => new { path = pair.Key, sha256 = Digest(Encoding.UTF8.GetBytes(pair.Value)), executable = pair.Key == "installer/switchboard-install" }),
        }));
        if (damaged)
        {
            File.AppendAllText(Path.Combine(folder, "dashboard/index.html"), "changed");
        }
        var zip = Path.Combine(Repository, "local", "releases", name + ".zip");
        Directory.CreateDirectory(Path.GetDirectoryName(zip)!);
        File.Delete(zip);
        var packed = Run("/usr/bin/zip", ["-r", "-q", zip, name], directory).GetAwaiter().GetResult();
        Assert.True(packed.ExitCode == 0, packed.Text);
        Directory.Delete(directory, recursive: true);
        return zip;
    }

    private void PrepareGh()
    {
        File.WriteAllText(Path.Combine(Area, "expected-version"), version);
        if (scenario == "existing")
        {
            File.WriteAllText(Path.Combine(Area, "state.json"), JsonSerializer.Serialize(new
            {
                id = 101,
                tag_name = "v" + version,
                draft = false,
                prerelease = version.Contains('-', StringComparison.Ordinal),
                assets = Array.Empty<object>(),
            }));
        }
        var script = Path.Combine(Standins, "gh");
        File.WriteAllText(script, "#!/usr/bin/python3\n" + """
            import hashlib, json, os, pathlib, signal, sys, time, urllib.parse
            area = pathlib.Path(os.environ['FIXTURE_AREA'])
            case = os.environ['FIXTURE_CASE']
            version = (area / 'expected-version').read_text()
            tag = 'v' + version
            name = 'switchboard-' + version + '-' + os.environ['FIXTURE_RUNTIME'] + '.zip'
            state_file = area / 'state.json'
            def require(ok, why):
                if not ok:
                    print('unsupported fixture gh request: ' + why, file=sys.stderr)
                    sys.exit(99)
            require(bool(os.environ.get('GH_TOKEN')), 'no credential')
            for key in ['GITHUB_OUTPUT', 'GITHUB_ENV', 'GITHUB_PATH', 'GITHUB_STATE', 'GITHUB_STEP_SUMMARY']:
                if key in os.environ:
                    (area / 'leaked').touch()
                    require(False, 'runner command file')
            args = sys.argv[1:]
            with (area / 'gh-calls').open('a') as log:
                log.write(' '.join(args) + '\n')
            require(args and args.pop(0) == 'api', 'only api is supported')
            method, host, endpoint, source, header = 'GET', None, None, None, None
            flags = set()
            while args:
                arg = args.pop(0)
                if arg in ['--method', '--hostname', '--input', '--header']:
                    require(arg not in flags and bool(args), 'duplicate or incomplete option')
                    flags.add(arg)
                    value = args.pop(0)
                    if arg == '--method': method = value
                    elif arg == '--hostname': host = value
                    elif arg == '--input': source = pathlib.Path(value)
                    else: header = value
                elif arg in ['--paginate', '--slurp']:
                    require(arg not in flags, 'duplicate pagination')
                    flags.add(arg)
                else:
                    require(not arg.startswith('-') and endpoint is None, 'unknown option or extra endpoint')
                    endpoint = arg
            require('--hostname' in flags and host == 'github.com', 'explicit host')
            base = 'repos/fixture/release/'
            def read():
                return json.loads(state_file.read_text()) if state_file.exists() else None
            def save(state):
                state_file.write_text(json.dumps(state))
            def answer(state):
                print(json.dumps(state), flush=True)
            def descendant():
                pid = os.fork()
                if pid == 0:
                    time.sleep(6)
                    os._exit(0)
                (area / 'descendant-pid').write_text(str(pid))
            if endpoint == base + 'git/ref/tags/' + tag:
                require(method == 'GET' and source is None and header is None and flags <= {'--hostname'}, 'tag read')
                if case == 'unrelated-scratch' and not (area / 'unrelated-scratch').exists():
                    import tempfile
                    (area / 'unrelated-scratch').write_text(tempfile.mkdtemp(prefix='sbr.unrelated.', dir='/private/tmp'))
                if case == 'local-race':
                    import subprocess
                    clean = {key: value for key, value in os.environ.items() if key not in ['GH_TOKEN', 'GITHUB_TOKEN']}
                    subprocess.run(['/usr/bin/git', 'tag', '-f', '-a', tag, '-m', 'SwitchBoard ' + version, '-m',
                        'The release of this version is built from this tag by the Release workflow on GitHub. Its SHA-256 is on the release that workflow publishes.', '-m',
                        'Upgrade proven from release 0.2.1, switchboard-0.2.1-osx-arm64.zip, SHA-256 ' + 'a'*64 + ', where this was tagged.'], check=True, stdout=subprocess.DEVNULL, env=clean)
                    (area / 'local-object').write_text(subprocess.check_output(['/usr/bin/git', 'rev-parse', 'refs/tags/' + tag], env=clean).decode())
                moved = case == 'remote-tag' or (case == 'moved-tag' and (area / 'tag-read').exists())
                (area / 'tag-read').touch()
                answer({'object': {'type': 'tag', 'sha': 'f'*40 if moved else (area / 'local-object').read_text().strip()}})
            elif endpoint == base + 'releases' and method == 'GET':
                require(source is None and header is None and flags - {'--hostname'} == {'--paginate', '--slurp'}, 'release pages')
                state = read()
                answer([[{'id': 9, 'tag_name': 'another-tag', 'draft': False}], [state] if state else []])
            elif endpoint == base + 'releases' and method == 'POST':
                require(source is not None and header is None and flags - {'--hostname'} == {'--method', '--input'}, 'creation options')
                payload = json.loads(source.read_text())
                require(set(payload) == {'tag_name', 'name', 'body', 'draft', 'prerelease'}, 'creation fields')
                require(payload['draft'] is True and payload['tag_name'] == tag and payload['name'] == 'SwitchBoard ' + version
                    and payload['prerelease'] is ('-' in version) and isinstance(payload['body'], str) and name in payload['body'], 'creation values')
                (area / 'scratch-parent').write_text(str(source.parent.parent.resolve()))
                (area / 'created.json').write_text(json.dumps(payload))
                if case == 'create-none': sys.exit(1)
                state = {'id': 101, 'tag_name': payload['tag_name'], 'draft': payload['draft'], 'prerelease': payload['prerelease'], 'assets': []}
                save(state)
                if case == 'start-upload': pathlib.Path(sys.argv[0]).unlink()
                if case == 'create-effect': sys.exit(1)
                if case == 'create-unreadable': print('unreadable')
                else: answer(state)
            elif endpoint and endpoint.startswith('https://uploads.github.com/' + base + 'releases/101/assets?'):
                prefix = 'https://uploads.github.com/' + base + 'releases/101/assets?name='
                require(endpoint.startswith(prefix) and method == 'POST' and source is not None
                    and header == 'Content-Type: application/octet-stream' and flags - {'--hostname'} == {'--method', '--header', '--input'}, 'upload')
                asset_name = urllib.parse.unquote(endpoint[len(prefix):])
                require(endpoint == prefix + urllib.parse.quote(asset_name, safe='') and asset_name in [name, name + '.sha256'], 'upload name')
                state = read()
                require(state is not None and state['id'] == 101 and (state['draft'] is True or case == 'draft-state'), 'upload target')
                require(asset_name not in [a['name'] for a in state['assets']], 'duplicate upload')
                if asset_name == name and case == 'upload-progress':
                    for step in range(15):
                        print('upload progress', file=sys.stderr, flush=True)
                        with (area / 'upload-progress').open('a') as log: log.write('upload progress\n')
                        time.sleep(0.2)
                if asset_name == name and case == 'upload-stalls':
                    (area / 'hanging-pid').write_text(str(os.getpid()))
                    signal.pause()
                content = source.read_bytes()
                (area / ('uploaded.sha256' if asset_name.endswith('.sha256') else 'uploaded.zip')).write_bytes(content)
                state['assets'].append({'name': asset_name, 'size': len(content), 'digest': 'sha256:' + hashlib.sha256(content).hexdigest()})
                if case == 'digest': state['assets'][-1]['digest'] = 'sha256:' + '0'*64
                if case == 'size': state['assets'][-1]['size'] += 1
                if case == 'asset-name': state['assets'][-1]['name'] = 'wrong.zip'
                if case == 'tag-name': state['tag_name'] = 'v0.0.0'
                if case == 'prerelease': state['prerelease'] = False
                if case == 'draft-state': state['draft'] = False
                save(state)
                count = len(state['assets'])
                if case == 'file-after-create' and count == 1:
                    for file in source.parent.glob('*.sha256'): file.unlink()
                if case == 'upload-first' or (case == 'upload-second' and count == 2): sys.exit(1)
                answer(state['assets'][-1])
            elif endpoint == base + 'releases/101':
                require(flags <= {'--hostname', '--method', '--input'} and header is None, 'release by ID')
                state = read()
                require(state is not None, 'no release at ID')
                if method == 'PATCH':
                    require(source is not None, 'opening source')
                    payload = json.loads(source.read_text())
                    require(set(payload) == {'draft'} and payload['draft'] is False, 'opening payload')
                    if case == 'edit-none': sys.exit(1)
                    state['draft'] = False
                    if case == 'public-draft': state['draft'] = True
                    if case == 'public-tag': state['tag_name'] = 'v0.0.0'
                    if case == 'public-missing': state['assets'].pop()
                    if case == 'public-digest': state['assets'][0]['digest'] = 'sha256:' + '0'*64
                    if case == 'public-id': state['id'] = 102
                    save(state)
                    if case == 'cleanup':
                        (area / 'cleanup-path').write_text(str(source.parent))
                        source.parent.chmod(0o500)
                    if case == 'start-edit': pathlib.Path(sys.argv[0]).unlink()
                    if case == 'edit-effect': sys.exit(1)
                    if case == 'edit-pipes':
                        descendant()
                    if case == 'edit-tree':
                        descendant()
                        (area / 'hanging-pid').write_text(str(os.getpid()))
                        signal.pause()
                    if case == 'edit-hangs':
                        (area / 'hanging-pid').write_text(str(os.getpid()))
                        signal.pause()
                else:
                    require(method == 'GET' and source is None and flags <= {'--hostname'}, 'release read')
                    if case == 'unknown': sys.exit(1)
                    if (case == 'draft-read' or (case == 'public-read' and not state['draft'])) and not (area / 'read-failed').exists():
                        (area / 'read-failed').touch()
                        sys.exit(1)
                answer(state)
            else:
                require(False, 'method, path, or repository')
            """ + "\n");
        File.SetUnixFileMode(script, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    }

    public string State()
    {
        var file = Path.Combine(Area, "state.json");
        if (!File.Exists(file))
        {
            return "absent";
        }
        using var json = JsonDocument.Parse(File.ReadAllText(file));
        return json.RootElement.GetProperty("draft").GetBoolean() ? "draft" : "public";
    }

    public string Calls() => File.Exists(Path.Combine(Area, "gh-calls")) ? File.ReadAllText(Path.Combine(Area, "gh-calls")) : string.Empty;
    public static string Digest(byte[] bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));
    public string Git(params string[] args)
    {
        var result = Run("/usr/bin/git", args).GetAwaiter().GetResult();
        Assert.True(result.ExitCode == 0, result.Text);
        return result.Text;
    }

    public Task<ProcessAnswer> Limits(string value) => Run("dotnet", ["run", "--no-build", "--file", "tools/release-children-test.cs", "--", value]);

    public Task<ProcessAnswer> CaptureHangingChild()
    {
        var script = Path.Combine(Area, "capture-holder.py");
        File.WriteAllText(script, "import os, pathlib, time\npid = os.fork()\nif pid == 0:\n time.sleep(6)\n os._exit(0)\npathlib.Path(" + JsonSerializer.Serialize(Path.Combine(Area, "descendant-pid")) + ").write_text(str(pid))\npathlib.Path(" + JsonSerializer.Serialize(Path.Combine(Area, "hanging-pid")) + ").write_text(str(os.getpid()))\nprint('before exit', flush=True)\ntime.sleep(6)\n");
        return Run("dotnet", ["run", "--no-build", "--file", "tools/release-children-test.cs", "--", "capture", script]);
    }

    public Task<ProcessAnswer> RunPipeHolder()
    {
        var script = Path.Combine(Area, "pipe-holder.py");
        File.WriteAllText(script, "import os, pathlib, time\npid = os.fork()\nif pid == 0:\n time.sleep(6)\n os._exit(0)\npathlib.Path(" + JsonSerializer.Serialize(Path.Combine(Area, "descendant-pid")) + ").write_text(str(pid))\nprint('before exit', flush=True)\n");
        return Run("/usr/bin/python3", [script]);
    }

    public void AssertDescendantsStopped()
    {
        foreach (var name in new[] { "descendant-pid", "hanging-pid" })
        {
            var file = Path.Combine(Area, name);
            if (File.Exists(file))
            {
                var pid = int.Parse(File.ReadAllText(file), System.Globalization.CultureInfo.InvariantCulture);
                Assert.Throws<ArgumentException>(() => Process.GetProcessById(pid));
            }
        }
    }

    public async Task StopDescendants()
    {
        foreach (var name in new[] { "descendant-pid", "hanging-pid" })
        {
            var file = Path.Combine(Area, name);
            if (!File.Exists(file)) continue;
            var pid = int.Parse(File.ReadAllText(file), System.Globalization.CultureInfo.InvariantCulture);
            try
            {
                using var process = Process.GetProcessById(pid);
                process.Kill(entireProcessTree: true);
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2));
                await process.WaitForExitAsync(timeout.Token);
            }
            catch (ArgumentException) { }
        }
    }

    public Task<ProcessAnswer> Gh(string[] args) => Run(Path.Combine(Standins, "gh"), args, controlled: true);

    public Task<ProcessAnswer> Files(params string[] args) => Run("dotnet", ["run", "--no-build", "--file", "tools/release-files-test.cs", "--", .. args]);

    public async Task<ProcessAnswer> Tool(string[] args, string? hash = null, IReadOnlyDictionary<string, string>? environment = null)
    {
        var root = environment is not null && environment.TryGetValue("SWITCHBOARD_RELEASE_TEMP", out var asked)
            ? asked : Path.Combine(Area, "tool-" + Guid.NewGuid().ToString("N"));
        if (environment is null || !environment.ContainsKey("SWITCHBOARD_RELEASE_TEMP"))
        {
            Directory.CreateDirectory(root);
            File.SetUnixFileMode(root, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
        var variables = environment is null ? new Dictionary<string, string>() : new Dictionary<string, string>(environment);
        variables["SWITCHBOARD_RELEASE_TEMP"] = root;
        try
        {
            return await Run("dotnet", ["run", "--no-build", "--file", "tools/release.cs", "--", .. args], hash: hash, controlled: true, environment: variables);
        }
        finally
        {
            Assert.False(File.Exists(Path.Combine(Area, "leaked")), "A child inherited a credential or a runner command file.");
            var owner = Digest(Encoding.UTF8.GetBytes(root))[..16];
            Assert.DoesNotContain(Directory.GetDirectories("/private/tmp"), path =>
                Path.GetFileName(path).StartsWith("sbr." + owner + ".", StringComparison.Ordinal)
                || Path.GetFileName(path).StartsWith("sbv." + owner + ".", StringComparison.Ordinal));
        }
    }

    private async Task<ProcessAnswer> Run(string program, string[] args, string? directory = null, string? hash = null, bool controlled = false, IReadOnlyDictionary<string, string>? environment = null)
    {
        var start = new ProcessStartInfo(program) { WorkingDirectory = directory ?? Repository, UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
        string[] command = program == "dotnet" ? [args[0], "--artifacts-path", Path.Combine(Area, "artifacts"), .. args.Skip(1)] : args;
        foreach (var argument in command)
        {
            start.ArgumentList.Add(argument);
        }
        start.Environment["NUGET_HTTP_CACHE_PATH"] = Path.Combine(Area, "http-cache");
        start.Environment["NUGET_PACKAGES"] = Environment.GetEnvironmentVariable("NUGET_PACKAGES") ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".nuget", "packages");
        start.Environment["DOTNET_GENERATE_ASPNET_CERTIFICATE"] = "false";
        start.Environment["DOTNET_SKIP_FIRST_TIME_EXPERIENCE"] = "true";
        start.Environment["DOTNET_CLI_TELEMETRY_OPTOUT"] = "true";
        start.Environment["DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE"] = "true";
        start.Environment["DOTNET_CLI_HOME"] = Path.Combine(Area, "cli-home");
        start.Environment["TMPDIR"] = Directory.CreateDirectory(Path.Combine(Area, "tmp")).FullName;
        File.SetUnixFileMode(start.Environment["TMPDIR"]!, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        start.Environment["TMP"] = start.Environment["TMPDIR"];
        start.Environment["TEMP"] = start.Environment["TMPDIR"];
        start.Environment["MSBUILDDISABLENODEREUSE"] = "1";
        foreach (var name in start.Environment.Keys.Where(name => name.StartsWith("GIT_", StringComparison.Ordinal)).ToArray())
        {
            start.Environment.Remove(name);
        }
        // The fixture uses no account's Git configuration, hooks, signing keys, remotes or repository variables.
        start.Environment["GIT_CONFIG_NOSYSTEM"] = "1";
        start.Environment["GIT_CONFIG_GLOBAL"] = "/dev/null";
        start.Environment["GIT_TERMINAL_PROMPT"] = "0";
        start.Environment["TZ"] = "UTC";
        foreach (var variable in new[] { "GH_TOKEN", "GITHUB_TOKEN", "GITHUB_OUTPUT", "GITHUB_ENV", "GITHUB_PATH", "GITHUB_STATE", "GITHUB_STEP_SUMMARY", "SWITCHBOARD_RELEASE_SHA256" })
        {
            start.Environment.Remove(variable);
        }
        if (controlled)
        {
            // Start dotnet itself from the real path; only its children see the stand-ins.
            if (program == "dotnet") start.FileName = FindDotnet();
            start.Environment["PATH"] = Standins + ":" + Environment.GetEnvironmentVariable("PATH");
            start.Environment["FIXTURE_AREA"] = Area;
            start.Environment["FIXTURE_CASE"] = scenario;
            start.Environment["FIXTURE_RUNTIME"] = Runtime;
            start.Environment["SWITCHBOARD_RELEASE_TEMP"] = start.Environment["TMPDIR"];
            start.Environment["SWITCHBOARD_RELEASE_CHILD_MS"] = "2000";
            start.Environment["SWITCHBOARD_RELEASE_UPLOAD_MS"] = "6000";
            start.Environment["SWITCHBOARD_RELEASE_TOTAL_MS"] = "15000";
            start.Environment["SWITCHBOARD_RELEASE_RECOVERY_MS"] = "2000";
            start.Environment["SWITCHBOARD_RELEASE_DRAIN_MS"] = "300";
            start.Environment["GH_TOKEN"] = "made-up-test-token";
            start.Environment["GITHUB_TOKEN"] = "made-up-other-token";
            foreach (var name in new[] { "GITHUB_OUTPUT", "GITHUB_ENV", "GITHUB_PATH", "GITHUB_STATE", "GITHUB_STEP_SUMMARY" })
            {
                start.Environment[name] = Path.Combine(Area, name);
            }
            start.Environment["GITHUB_ACTIONS"] = "true";
            start.Environment["GITHUB_RUN_ID"] = "1";
            start.Environment["GITHUB_REPOSITORY"] = "fixture/release";
            start.Environment["GITHUB_SERVER_URL"] = "https://github.com";
            if (hash is not null)
            {
                start.Environment["SWITCHBOARD_RELEASE_SHA256"] = hash;
            }
        }
        if (Path.GetFileName(program) == "gh")
        {
            foreach (var name in new[] { "GITHUB_OUTPUT", "GITHUB_ENV", "GITHUB_PATH", "GITHUB_STATE", "GITHUB_STEP_SUMMARY" }) start.Environment.Remove(name);
        }
        if (environment is not null)
        {
            foreach (var (name, value) in environment)
            {
                start.Environment[name] = value;
            }
        }
        using var process = Process.Start(start) ?? throw new InvalidOperationException("The fixture process did not start.");
        using var output = new CollectedOutput(process.StandardOutput);
        using var error = new CollectedOutput(process.StandardError);
        using var timeout = new CancellationTokenSource(scenario is "edit-hangs" or "edit-pipes" or "edit-tree"
            ? TimeSpan.FromSeconds(8) : scenario.StartsWith("upload", StringComparison.Ordinal) ? TimeSpan.FromSeconds(12) : TimeSpan.FromMinutes(2));
        try
        {
            await process.WaitForExitAsync(timeout.Token);
        }
        catch (OperationCanceledException)
        {
            if (!process.HasExited) process.Kill(entireProcessTree: true);
            using var reaping = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            await process.WaitForExitAsync(reaping.Token);
            throw;
        }
        finally
        {
            await Task.WhenAny(Task.WhenAll(output.End, error.End), Task.Delay(300));
            output.Dispose();
            error.Dispose();
        }
        return new(process.ExitCode, output.Text + error.Text);
    }

    // The runner also has to let inherited pipe writers go. Keep chunks as they arrive so a bounded
    // drain does not discard the useful answer that was printed before the child exited.
    private sealed class CollectedOutput : IDisposable
    {
        private readonly StreamReader reader;
        private readonly CancellationTokenSource stopped = new();
        private readonly StringBuilder text = new();
        private bool disposed;
        public Task End { get; }
        public string Text { get { lock (text) return text.ToString(); } }
        public CollectedOutput(StreamReader reader)
        {
            this.reader = reader;
            End = Read();
        }
        private async Task Read()
        {
            var buffer = new char[4096];
            try
            {
                while (await reader.ReadAsync(buffer.AsMemory(), stopped.Token) is > 0 and var count)
                {
                    lock (text) text.Append(buffer, 0, count);
                }
            }
            catch (Exception ended) when (ended is OperationCanceledException or IOException or ObjectDisposedException) { }
        }
        public void Dispose()
        {
            if (disposed) return;
            disposed = true;
            stopped.Cancel();
            reader.Dispose();
            _ = End.ContinueWith(_ => stopped.Dispose(), TaskScheduler.Default);
        }
    }

    private void RestoreCleanup()
    {
        var record = Path.Combine(Area, "cleanup-path");
        if (File.Exists(record) && File.ReadAllText(record).Trim() is { } work && Directory.Exists(work))
        {
            File.SetUnixFileMode(work, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            Directory.Delete(work, recursive: true);
        }
    }

    private static string FindDotnet() => (Environment.GetEnvironmentVariable("PATH") ?? string.Empty).Split(':').Select(path => Path.Combine(path, "dotnet")).First(File.Exists);

    private void WriteScript(string name, string text)
    {
        var file = Path.Combine(Standins, name);
        File.WriteAllText(file, "#!/bin/sh\n" + text + "\n");
        File.SetUnixFileMode(file, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    }

    private static void Copy(string from, string to)
    {
        Directory.CreateDirectory(to);
        foreach (var file in Directory.GetFiles(from))
        {
            File.Copy(file, Path.Combine(to, Path.GetFileName(file)));
        }
        foreach (var directory in Directory.GetDirectories(from))
        {
            var name = Path.GetFileName(directory);
            if (name is not ("local" or "bin" or "obj" or "node_modules" or "dist" or "TestResults" or ".git"))
            {
                Copy(directory, Path.Combine(to, name));
            }
        }
    }
}

public sealed record ProcessAnswer(int ExitCode, string Text);
