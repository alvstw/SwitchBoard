using System.Diagnostics;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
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
            Assert.Equal(2, calls.Split('\n').Count(line => line.Contains("git/ref/tags/v", StringComparison.Ordinal)));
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

    [Fact]
    public async Task Scratch_preserves_64_owner_bits_and_leaves_room_for_the_upgrade_engine_socket()
    {
        var identity = Path.Combine(fixture.Area, "scratch-owner");
        var result = await fixture.Files("scratch", identity);
        Assert.Equal(0, result.ExitCode);
        var name = result.Text.Trim();
        var label = name.Split('.')[1];
        Assert.Equal(11, label.Length);
        Assert.Equal(SHA256.HashData(Encoding.UTF8.GetBytes(identity))[..8],
            Convert.FromBase64String(label.Replace('-', '+').Replace('_', '/') + "="));
        var socket = Path.Combine("/Volumes/SB", name, "root1", "Library/Application Support/SwitchBoard/run/engine/mihomo.sock");
        Assert.True(Encoding.UTF8.GetByteCount(socket) <= 103, "The upgrade engine socket exceeds macOS sun_path.");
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
    public async Task Publication_records_the_public_bytes_only_after_the_public_readback()
    {
        fixture.Reset();
        var result = await fixture.Tool(["publish"], fixture.Hash);
        Assert.Equal(0, result.ExitCode);
        Assert.Contains("Publication", result.Text, StringComparison.Ordinal);
        Assert.Equal(fixture.PublicationMessage("0.3.0-beta.2", fixture.Zip, "Published by the Release workflow on GitHub, run 1."), fixture.RemoteMessage());
        var calls = fixture.Calls();
        var read = calls.LastIndexOf("GET-public", StringComparison.Ordinal);
        var write = calls.IndexOf("POST repos/fixture/release/git/tags", StringComparison.Ordinal);
        Assert.True(read >= 0 && write > read, calls);
        Assert.Contains("git/ref/tags/published/v0.3.0-beta.2", calls[write..], StringComparison.Ordinal);
        Assert.Contains("github.com repos/fixture/release/git/tags/", calls[write..], StringComparison.Ordinal);
        Assert.Contains("POST repos/fixture/release/git/refs", calls, StringComparison.Ordinal);
        Assert.DoesNotContain("DELETE", calls, StringComparison.Ordinal);
        Assert.DoesNotContain("PATCH repos/fixture/release/git/", calls, StringComparison.Ordinal);
    }

    // What is said of the record afterwards is what GitHub then answers, and the ways to finish are the ones
    // that fit it. A record made on a Mac has to be pushed, and cannot be pushed over a tag GitHub has: 'record'
    // is offered as a way only where the record is certainly missing.
    [Theory]
    [InlineData("record-object", "missing")]
    [InlineData("record-ref", "missing")]
    [InlineData("record-ref-effect", "there")]
    [InlineData("record-ref-read", "there")]
    [InlineData("record-object-read", "there")]
    [InlineData("record-object-name", "there")]
    [InlineData("record-object-commit", "there")]
    [InlineData("record-object-type", "there")]
    [InlineData("record-object-id", "there")]
    [InlineData("record-object-read-hangs", "there")]
    [InlineData("record-ref-read-hangs", "unknown")]
    [InlineData("record-object-hangs", "missing")]
    [InlineData("record-ref-hangs", "missing")]
    [InlineData("record-object-then-not-found-hangs", "unknown")]
    public async Task A_failed_publication_record_leaves_both_public_files_and_says_how_to_finish(string fault, string record)
    {
        fixture.Reset(fault);
        var result = await fixture.Tool(["publish"], fixture.Hash);
        Assert.Equal(1, result.ExitCode);
        Assert.Equal("public", fixture.State());
        Assert.Contains("The release is public with both files and stays so; ", result.Text, StringComparison.Ordinal);
        Assert.Contains(", for published/v0.3.0-beta.2. Run the Publish job again with this same verified zip", result.Text, StringComparison.Ordinal);
        Assert.Contains(record switch
        {
            "missing" => "stays so; its record is missing, for",
            "there" => $"stays so; its record ref names tag object {new string(fault == "record-ref-read" ? 'f' : 'a', 40)}, but the record was not written and read back as asked, for",
            _ => "stays so; its record could not be read and may be missing or different, for",
        }, result.Text, StringComparison.Ordinal);
        Assert.Contains(record switch
        {
            "missing" => "Run the Publish job again with this same verified zip, or run 'record <published zip>' on a Mac after holding it to GitHub's release digest.",
            "there" => "Run the Publish job again with this same verified zip: it reads the record GitHub has, ends well if that is this release's record, and refuses if it says anything else. 'record' on a Mac does not fit: GitHub has a tag of that name, and a Mac's could not be pushed over it.",
            _ => "Run the Publish job again with this same verified zip: it asks GitHub for the record again, writes it if it is certainly missing, reads it if it is there, and refuses while it cannot tell. 'record' on a Mac fits only if GitHub turns out to have no tag of that name.",
        }, result.Text, StringComparison.Ordinal);
        if (record != "missing") Assert.DoesNotContain("or run 'record", result.Text, StringComparison.Ordinal);
        Assert.Contains("Do not rebuild the version. This tool has moved or deleted no tag and removed nothing on GitHub.", result.Text, StringComparison.Ordinal);
        Assert.DoesNotContain("DELETE", fixture.Calls(), StringComparison.Ordinal);
        Assert.DoesNotContain("PATCH repos/fixture/release/git/", fixture.Calls(), StringComparison.Ordinal);
        Assert.Equal(2, fixture.PublicAssetCount());
        Assert.Equal(File.ReadAllBytes(fixture.Zip), File.ReadAllBytes(Path.Combine(fixture.Area, "uploaded.zip")));
        Assert.Equal($"{fixture.Hash}  {Path.GetFileName(fixture.Zip)}\n", File.ReadAllText(Path.Combine(fixture.Area, "uploaded.sha256")));
        fixture.AssertDescendantsStopped();
    }

    // GitHub is not known to hand a tag's message back byte for byte. What comes back is held as the reader
    // holds a record: the same text, with one line feed at its end or none, and no other difference, where
    // this run wrote the record and where a later run finds it.
    [Theory]
    [InlineData("ok", true)]
    [InlineData("read-back-no-line-feed", true)]
    [InlineData("read-back-two-line-feeds", false)]
    [InlineData("read-back-space-at-the-end", false)]
    [InlineData("read-back-carriage-returns", false)]
    [InlineData("read-back-line-feed-first", false)]
    [InlineData("read-back-more-words", false)]
    public async Task A_record_reads_back_as_sent_with_one_line_feed_at_its_end_or_none_and_no_other_difference(string handedBack, bool same)
    {
        fixture.Reset(handedBack);
        var first = await fixture.Tool(["publish"], fixture.Hash);
        Assert.True(first.ExitCode == (same ? 0 : 1), first.Text);
        Assert.Contains(same ? "published/v0.3.0-beta.2, written and read back on that commit" : "but the record was not written and read back as asked", first.Text, StringComparison.Ordinal);
        Assert.Equal(fixture.PublicationMessage("0.3.0-beta.2", fixture.Zip, "Published by the Release workflow on GitHub, run 1."), fixture.RemoteMessage());

        var second = await fixture.Tool(["publish"], fixture.Hash, new Dictionary<string, string> { ["GITHUB_RUN_ID"] = "2" });
        Assert.True(second.ExitCode == (same ? 0 : 1), second.Text);
        Assert.Contains(same ? "its matching publication record published/v0.3.0-beta.2 is here already" : "its publication record published/v0.3.0-beta.2 says something else or cannot be read", second.Text, StringComparison.Ordinal);

        Assert.Equal("public", fixture.State());
        var calls = fixture.Calls().Split('\n');
        Assert.Single(calls, line => line.Contains("POST repos/fixture/release/git/tags ", StringComparison.Ordinal));
        Assert.Single(calls, line => line.Contains("POST repos/fixture/release/git/refs ", StringComparison.Ordinal));
        Assert.DoesNotContain("DELETE", fixture.Calls(), StringComparison.Ordinal);
        Assert.DoesNotContain("PATCH repos/fixture/release/git/", fixture.Calls(), StringComparison.Ordinal);
    }

    private const string RecordUnknown = "The publication record published/v0.3.0-beta.2 on GitHub is unknown. Nothing was created.";
    private const string NotThisRunsRelease = "The release is on GitHub already, and is not this run's exact public release with both files. Nothing is published over one.";
    private const string AnotherRecord = "The release is on GitHub already, but its publication record published/v0.3.0-beta.2 says something else or cannot be read.";
    private const string TagChangedSince = "The release is on GitHub already, but its version tag changed or cannot be read again. Its publication record was not changed.";

    // Only GitHub's own answer that the record is not there lets a draft be made. Each other answer is its
    // own case, refused in its own words: a record with no release, a record beside a draft, and every way
    // of not knowing, among them an answer that reads as "not there" from a gh that ended well, an answer
    // with nothing in it, a ref that names no annotated tag, and a whole "not there" from a gh that did not
    // end by itself: one that was stopped at its deadline, and one that a signal ended.
    [Theory]
    [InlineData("record-before-draft", "The publication record published/v0.3.0-beta.2 is on GitHub with no public release for v0.3.0-beta.2. Nothing was created.", "absent")]
    [InlineData("record-beside-draft", NotThisRunsRelease, "draft")]
    [InlineData("record-unknown", RecordUnknown, "absent")]
    [InlineData("record-notfound-unknown", RecordUnknown, "absent")]
    [InlineData("record-wrong-status", RecordUnknown, "absent")]
    [InlineData("record-wrong-body", RecordUnknown, "absent")]
    [InlineData("record-not-found-and-ended-well", RecordUnknown, "absent")]
    [InlineData("record-empty-answer", RecordUnknown, "absent")]
    [InlineData("record-not-annotated", RecordUnknown, "absent")]
    [InlineData("record-ref-question-hangs", RecordUnknown, "absent")]
    [InlineData("record-not-found-then-hangs", RecordUnknown, "absent")]
    [InlineData("record-not-found-then-killed", RecordUnknown, "absent")]
    public async Task Only_certain_absence_of_a_record_allows_creation(string fault, string said, string state)
    {
        fixture.Reset(fault);
        var result = await fixture.Tool(["publish"], fixture.Hash);
        Assert.Equal(1, result.ExitCode);
        Assert.Contains(said, result.Text, StringComparison.Ordinal);
        if (fault == "record-beside-draft") Assert.Contains("GitHub now: a draft is there, for v0.3.0-beta.2, release ID 101.", result.Text, StringComparison.Ordinal);
        Assert.Equal(state, fixture.State());
        Assert.Contains("git/ref/tags/published/v0.3.0-beta.2", fixture.Calls(), StringComparison.Ordinal);
        Assert.DoesNotContain("POST", fixture.Calls(), StringComparison.Ordinal);
        Assert.DoesNotContain("PATCH", fixture.Calls(), StringComparison.Ordinal);
        fixture.AssertDescendantsStopped();
    }

    // Only what a gh printed and then ended by itself is its answer. One that printed a whole answer and was
    // then stopped at its deadline answered nothing: the draft's ID is not taken from what it printed, and
    // what it printed is not said to have been read back. What GitHub has is asked again, of a gh that ends,
    // and that is what is said.
    [Theory]
    [InlineData("create-answers-then-hangs", "The draft could not be created and identified as asked.", "draft")]
    [InlineData("draft-read-answers-then-hangs", "The draft's identity, state and assets do not read back as sent. The release metadata could not be read.", "draft")]
    [InlineData("public-read-answers-then-hangs", "The public release does not read back as asked. The release metadata could not be read.", "public")]
    public async Task What_a_gh_that_was_stopped_had_printed_is_not_taken_for_its_answer(string scenario, string said, string state)
    {
        fixture.Reset(scenario);
        var result = await fixture.Tool(["publish"], fixture.Hash);
        Assert.True(result.ExitCode == 1, result.Text);
        Assert.Contains(said, result.Text, StringComparison.Ordinal);
        Assert.DoesNotContain("Read back:", result.Text, StringComparison.Ordinal);
        Assert.Contains($"GitHub now: a {(state == "draft" ? "draft" : "public release")} is there, for v0.3.0-beta.2, release ID 101.", result.Text, StringComparison.Ordinal);
        Assert.Contains("Do not rebuild", result.Text, StringComparison.Ordinal);
        Assert.Equal(state, fixture.State());
        if (scenario == "create-answers-then-hangs")
        {
            // The ID that is named came from the list of releases, asked afterwards, and the release was not
            // asked for by an ID that only the stopped child had printed. Nothing was uploaded to it.
            var calls = fixture.Calls();
            var afterwards = calls[calls.IndexOf("--method POST repos/fixture/release/releases --input", StringComparison.Ordinal)..];
            Assert.Contains("--paginate --slurp repos/fixture/release/releases", afterwards, StringComparison.Ordinal);
            Assert.DoesNotContain("repos/fixture/release/releases/101", calls, StringComparison.Ordinal);
            Assert.DoesNotContain("uploads.github.com", calls, StringComparison.Ordinal);
        }
        fixture.AssertDescendantsStopped();
    }

    // gh api --include writes the status line, then each header on a line that ends with a carriage return and
    // a line feed, then such a line with nothing on it, then the body. The record's question is read from an
    // answer of that shape, where GitHub has no record and where it has one.
    [Fact]
    public async Task The_records_question_is_read_from_an_answer_with_headers_as_gh_writes_it()
    {
        fixture.Reset("record-as-gh-writes");
        var first = await fixture.Tool(["publish"], fixture.Hash);
        Assert.True(first.ExitCode == 0, first.Text);
        Assert.Contains("published/v0.3.0-beta.2, written and read back on that commit", first.Text, StringComparison.Ordinal);
        var second = await fixture.Tool(["publish"], fixture.Hash, new Dictionary<string, string> { ["GITHUB_RUN_ID"] = "2" });
        Assert.True(second.ExitCode == 0, second.Text);
        Assert.Contains("its matching publication record published/v0.3.0-beta.2 is here already", second.Text, StringComparison.Ordinal);
        Assert.Single(fixture.Calls().Split('\n'), line => line.Contains("POST repos/fixture/release/git/tags ", StringComparison.Ordinal));
    }

    // A later run of the Publish job, where the release is public already. It finishes a record that is
    // certainly missing, beside exactly this run's two files and while GitHub still names the version tag
    // here, and it accepts a record that is this release's but for the run. Each other state is refused in
    // its own words, and in every state the release is left as it was.
    [Theory]
    [InlineData("missing", 0, "exactly as this run built it; its record was missing and is written now")]
    [InlineData("matching", 0, "exactly as this run built it; its matching publication record published/v0.3.0-beta.2 is here already")]
    [InlineData("mac", 1, AnotherRecord)]
    [InlineData("different", 1, AnotherRecord)]
    [InlineData("wrong-assets", 1, NotThisRunsRelease)]
    [InlineData("draft", 1, NotThisRunsRelease)]
    [InlineData("moved", 1, "The tag v0.3.0-beta.2 on GitHub is not the annotated tag here, or its object could not be read. Nothing was published.")]
    [InlineData("moved-after-read", 1, TagChangedSince)]
    [InlineData("missing-moved-after-read", 1, TagChangedSince)]
    public async Task A_second_run_finishes_only_the_record_of_this_runs_exact_public_release(string state, int exit, string said)
    {
        fixture.Reset();
        var first = await fixture.Tool(["publish"], fixture.Hash);
        Assert.True(first.ExitCode == 0, first.Text);
        var (recordRef, recordObject, release) = (Path.Combine(fixture.Area, "publication-ref.json"), Path.Combine(fixture.Area, "publication-object.json"), Path.Combine(fixture.Area, "state.json"));
        if (state is "missing" or "missing-moved-after-read") File.Delete(recordRef);
        if (state == "different") fixture.ChangeRemoteMessage("extra words\n");
        if (state == "mac") fixture.ChangeRemoteMessage(fixture.PublicationMessage("0.3.0-beta.2", fixture.Zip, "Recorded on a Mac from the published zip."), replace: true);
        if (state == "wrong-assets") fixture.ChangePublicAsset();
        if (state == "draft") fixture.ChangePublicDraft();
        if (state == "moved") File.WriteAllText(Path.Combine(fixture.Area, "local-object"), new string('f', 40));
        if (state is "moved-after-read" or "missing-moved-after-read") File.WriteAllText(Path.Combine(fixture.Area, "move-after-public-read"), "");
        var before = fixture.Calls();
        var (releaseBefore, refBefore, objectBefore) = (File.ReadAllText(release), File.Exists(recordRef) ? File.ReadAllText(recordRef) : null, File.ReadAllText(recordObject));

        var result = await fixture.Tool(["publish"], fixture.Hash, new Dictionary<string, string> { ["GITHUB_RUN_ID"] = "2" });

        Assert.True(result.ExitCode == exit, result.Text);
        Assert.Contains(said, result.Text, StringComparison.Ordinal);
        var retry = fixture.Calls()[before.Length..];
        var written = state == "missing";
        Assert.Equal(written ? 1 : 0, retry.Split('\n').Count(line => line.Contains("POST repos/fixture/release/git/tags ", StringComparison.Ordinal)));
        Assert.Equal(written ? 1 : 0, retry.Split('\n').Count(line => line.Contains("POST repos/fixture/release/git/refs ", StringComparison.Ordinal)));
        if (written)
        {
            // The record a later run writes is its own: the same lines, and the run that wrote it.
            Assert.Equal(fixture.PublicationMessage("0.3.0-beta.2", fixture.Zip, "Published by the Release workflow on GitHub, run 2."), fixture.RemoteMessage());
            Assert.True(File.Exists(recordRef));
        }
        else
        {
            // No record is written, and what GitHub had of one is as it was.
            Assert.Equal(refBefore, File.Exists(recordRef) ? File.ReadAllText(recordRef) : null);
            Assert.Equal(objectBefore, File.ReadAllText(recordObject));
        }
        // The release is as it was: nothing is published over it, uploaded to it or opened.
        Assert.Equal(releaseBefore, File.ReadAllText(release));
        Assert.Equal(state == "draft" ? "draft" : "public", fixture.State());
        Assert.DoesNotContain("PATCH", retry, StringComparison.Ordinal);
        Assert.DoesNotContain("uploads.github.com", retry, StringComparison.Ordinal);
        Assert.Single(fixture.Calls().Split('\n'), line => line.Contains("POST repos/fixture/release/releases --input", StringComparison.Ordinal));
        Assert.DoesNotContain("DELETE", fixture.Calls(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("lightweight", "not an annotated tag")]
    [InlineData("words", "annotation")]
    [InlineData("line", "annotation")]
    [InlineData("twice", "annotation")]
    [InlineData("commit", "commit")]
    [InlineData("object", "Version tag")]
    [InlineData("file", "release file")]
    [InlineData("upper", "SHA-256")]
    [InlineData("short", "SHA-256")]
    [InlineData("here", "contradiction")]
    [InlineData("missing", "fetch the tags")]
    [InlineData("heading", "annotation")]
    [InlineData("recorder", "who recorded")]
    [InlineData("run", "who recorded")]
    [InlineData("id-shape", "forty-digit")]
    [InlineData("runtime", "release file")]
    [InlineData("other-runtime", "release file")]
    [InlineData("crlf", "annotation")]
    [InlineData("blank", "annotation")]
    [InlineData("hash", "not the zip")]
    public async Task Every_binding_of_a_publication_tag_is_checked_before_an_earlier_program_runs(string fault, string said)
    {
        fixture.Reset();
        var zip = fixture.MakeZip("0.2.1", "0.2.1");
        fixture.Tag("0.2.1", "SwitchBoard 0.2.1\n\n" + ReleaseToolFixture.Elsewhere);
        var message = fixture.PublicationMessage("0.2.1", zip, "Recorded on a Mac from the published zip.");
        message = fault switch
        {
            "words" => message + "More words.\n",
            "line" => message[..message.LastIndexOf("Version tag", StringComparison.Ordinal)],
            "twice" => message + "SHA-256       " + fixture.Hash + "\n",
            "object" => message.Replace(fixture.Git("rev-parse", "refs/tags/v0.2.1").Trim(), new string('f', 40), StringComparison.Ordinal),
            "file" => message.Replace("switchboard-0.2.1-", "switchboard-0.2.2-", StringComparison.Ordinal),
            "upper" => message.Replace(ReleaseToolFixture.Digest(File.ReadAllBytes(zip)), new string('A', 64), StringComparison.Ordinal),
            "short" => message.Replace(ReleaseToolFixture.Digest(File.ReadAllBytes(zip)), "abc", StringComparison.Ordinal),
            "hash" => message.Replace(ReleaseToolFixture.Digest(File.ReadAllBytes(zip)), new string('0', 64), StringComparison.Ordinal),
            "heading" => message.Replace("SwitchBoard 0.2.1", "SwitchBoard 0.2.2", StringComparison.Ordinal),
            "recorder" => message.Replace("Recorded on a Mac from the published zip.", "Recorded by someone.", StringComparison.Ordinal),
            "run" => message.Replace("Recorded on a Mac from the published zip.", "Published by the Release workflow on GitHub, run x.", StringComparison.Ordinal),
            "id-shape" => message.Replace(fixture.Git("rev-parse", "refs/tags/v0.2.1").Trim(), "abc", StringComparison.Ordinal),
            "runtime" => message.Replace(fixture.Runtime, "linux-x64", StringComparison.Ordinal),
            "other-runtime" => message.Replace(fixture.Runtime, fixture.Runtime == "osx-arm64" ? "osx-x64" : "osx-arm64", StringComparison.Ordinal),
            "crlf" => message.Replace("\n", "\r\n", StringComparison.Ordinal),
            "blank" => message + "\n",
            _ => message,
        };
        if (fault == "here") fixture.Tag("0.2.1", $"SwitchBoard 0.2.1\n\nRelease file {Path.GetFileName(zip)}\nSHA-256 {ReleaseToolFixture.Digest(File.ReadAllBytes(zip))}");
        if (fault == "commit") fixture.Git("commit", "--allow-empty", "-m", "Another fixture commit.");
        if (fault != "missing") fixture.PublicationTag("0.2.1", message, fault == "lightweight");
        var result = await fixture.Tool(["verify", fixture.Zip, "--from", zip, "--engine-binary", fixture.Engine]);
        Assert.Equal(1, result.ExitCode);
        Assert.Contains(said, result.Text, StringComparison.Ordinal);
        Assert.False(File.Exists(Path.Combine(fixture.Area, "installer-started")), result.Text);
        Assert.Equal(string.Empty, fixture.Calls());
    }

    [Fact]
    public async Task Record_accepts_a_relative_published_zip_and_writes_exactly_the_mac_record()
    {
        fixture.Reset();
        var result = await fixture.Tool(["record", fixture.Relative(fixture.Zip)], environment: fixture.OnMac);
        Assert.Equal(0, result.ExitCode);
        Assert.Contains("did not ask GitHub", result.Text, StringComparison.Ordinal);
        Assert.Contains("vouches", result.Text, StringComparison.Ordinal);
        Assert.Contains("owner", result.Text, StringComparison.Ordinal);
        Assert.Equal(fixture.PublicationMessage("0.3.0-beta.2", fixture.Zip, "Recorded on a Mac from the published zip."), fixture.LocalMessage("0.3.0-beta.2"));
        Assert.Equal(fixture.Git("rev-parse", "v0.3.0-beta.2^{commit}").Trim(), fixture.Git("rev-parse", "published/v0.3.0-beta.2^{commit}").Trim());
        Assert.Equal(string.Empty, fixture.Calls());
        Assert.DoesNotContain("push", fixture.GitCalls(), StringComparison.Ordinal);
        Assert.False(File.Exists(Path.Combine(fixture.Area, "installer-started")));
    }

    [Theory]
    [InlineData("osx-arm64")]
    [InlineData("osx-x64")]
    public async Task Record_accepts_a_full_path_for_either_release_runtime(string runtime)
    {
        fixture.Reset();
        var zip = fixture.MakeZip("0.3.0-beta.2", "0.3.0-beta.2", runtime: runtime);
        var result = await fixture.Tool(["record", zip], environment: fixture.OnMac);
        Assert.True(result.ExitCode == 0, result.Text);
        Assert.Equal(fixture.PublicationMessage("0.3.0-beta.2", zip, "Recorded on a Mac from the published zip."), fixture.LocalMessage("0.3.0-beta.2"));
        Assert.Equal(string.Empty, fixture.Calls());
        Assert.DoesNotContain("push", fixture.GitCalls(), StringComparison.Ordinal);
    }

    // 'record' makes the tag and then reads it back. A tag that was made and does not read back as the record
    // that was asked for is still there: the word says so by name, says what to look at, removes nothing and
    // ends unsuccessfully. Where Git answered that it made a tag and none is there, it says that instead.
    [Theory]
    [InlineData("record-signed", true, "was made, and it cannot be read back: The publication tag published/v0.3.0-beta.2: its annotation is not exactly the six publication lines.")]
    [InlineData("record-unanswered", true, "was made, and it cannot be read back: Git could not answer 'git for-each-ref --format=%(refname) refs/tags/published/v0.3.0-beta.2' (exit 128): fixture Git failure.")]
    [InlineData("record-other", true, "was made, and it does not read back as the record that was asked for.")]
    [InlineData("record-not-made", false, "is not among the tags here, though Git answered that it was made.")]
    public async Task Record_says_that_its_tag_was_made_when_the_tag_does_not_read_back(string fault, bool made, string said)
    {
        fixture.Reset(fault);
        File.WriteAllText(Path.Combine(fixture.Area, "another-record"), fixture.PublicationMessage("0.3.0-beta.2", fixture.Zip, "Published by the Release workflow on GitHub, run 7."));
        var before = fixture.Refs();

        var result = await fixture.Tool(["record", fixture.Zip], environment: fixture.OnMac);

        Assert.True(result.ExitCode == 1, result.Text);
        Assert.Contains("The tag published/v0.3.0-beta.2 " + said, result.Text, StringComparison.Ordinal);
        Assert.Contains("This word removes nothing, and nothing was pushed.", result.Text, StringComparison.Ordinal);
        Assert.DoesNotContain("did not ask GitHub", result.Text, StringComparison.Ordinal);
        if (made)
        {
            Assert.Contains("It may not be what was meant.", result.Text, StringComparison.Ordinal);
            Assert.Contains("git cat-file tag refs/tags/published/v0.3.0-beta.2", result.Text, StringComparison.Ordinal);
            // The tag is there, as the word says, beside the tags that were there, which are as they were.
            var after = fixture.Refs();
            Assert.Contains(" refs/tags/published/v0.3.0-beta.2\n", after, StringComparison.Ordinal);
            Assert.Equal(before, string.Concat(after.Split('\n').Where(line => !line.EndsWith(" refs/tags/published/v0.3.0-beta.2", StringComparison.Ordinal)).Select(line => line.Length == 0 ? line : line + "\n")));
        }
        else
        {
            Assert.DoesNotContain("was made, and", result.Text, StringComparison.Ordinal);
            Assert.Equal(before, fixture.Refs());
        }
        Assert.Equal(string.Empty, fixture.Calls());
        Assert.DoesNotContain("push", fixture.GitCalls(), StringComparison.Ordinal);
        Assert.False(File.Exists(Path.Combine(fixture.Area, "installer-started")));
    }

    private const string NameThePublishedZip = "Name the published zip, switchboard-<version>-osx-arm64.zip or switchboard-<version>-osx-x64.zip.";
    private const string NotThatVersionInside = "The zip's version cannot be read as 0.3.0-beta.2 from its manifest. Nothing was recorded.";
    private const string RecordedAlready = "The tag published/v0.3.0-beta.2 is here already. This word replaces or moves no tag.";

    [Theory]
    [InlineData("runner", "'record' runs on a Mac, not on GitHub's runner. The Release workflow uses 'publish'.")]
    [InlineData("name", NameThePublishedZip)]
    [InlineData("manifest", NotThatVersionInside)]
    [InlineData("version", NotThatVersionInside)]
    [InlineData("no-tag", "The version tag v0.3.0-beta.2 is not here. Fetch the tags before recording its published zip.")]
    [InlineData("lightweight", "The tag v0.3.0-beta.2 here is not an annotated tag, so what it says cannot be read.")]
    [InlineData("here", "The tag v0.3.0-beta.2 names its own release. Only a release built elsewhere has a publication record.")]
    [InlineData("unreadable", "The annotation of tag v0.3.0-beta.2 cannot be read as either a release built where it was tagged or a release to be built elsewhere.")]
    [InlineData("exists", RecordedAlready)]
    [InlineData("exists-from-the-workflow", RecordedAlready)]
    [InlineData("git-unknown", "Git could not answer 'git for-each-ref --format=%(refname) refs/tags/published/v0.3.0-beta.2' (exit 128): fixture Git failure. Its state is not known, so this word stops.")]
    [InlineData("missing-file", NameThePublishedZip)]
    [InlineData("runtime", NameThePublishedZip)]
    [InlineData("dev", NameThePublishedZip)]
    public async Task Record_refuses_each_precondition_without_pushing_or_running_the_zip(string fault, string said)
    {
        fixture.Reset(fault == "git-unknown" ? "record-git-unknown" : "ok");
        var zip = fixture.Zip;
        if (fault == "missing-file") File.Delete(zip);
        if (fault == "runtime") { zip = Path.Combine(fixture.Area, "switchboard-0.3.0-beta.2-linux-x64.zip"); File.Copy(fixture.Zip, zip); }
        if (fault == "dev") zip = fixture.MakeZip("0.3.0-beta.2-dev.20261012T004502Z", "0.3.0-beta.2-dev.20261012T004502Z");
        if (fault == "name") { zip = Path.Combine(fixture.Area, "another.zip"); File.Copy(fixture.Zip, zip); }
        if (fault == "manifest") File.WriteAllText(zip, "no readable manifest");
        if (fault == "version") zip = fixture.MakeZip("0.3.0-beta.2", "0.3.0-beta.1");
        if (fault == "no-tag") fixture.Git("tag", "-d", "v0.3.0-beta.2");
        if (fault == "lightweight") { fixture.Git("tag", "-d", "v0.3.0-beta.2"); fixture.Git("tag", "v0.3.0-beta.2"); }
        if (fault == "here") fixture.Tag("0.3.0-beta.2", $"SwitchBoard 0.3.0-beta.2\n\nRelease file {Path.GetFileName(zip)}\nSHA-256 {fixture.Hash}");
        if (fault == "unreadable") fixture.Tag("0.3.0-beta.2", "SwitchBoard 0.3.0-beta.2\n\nUnknown.");
        // A record that is there already is refused whichever it is: the very record this word would write, so
        // that doing nothing is never taken for having recorded, and another one, so that leaving it is seen.
        if (fault == "exists") fixture.PublicationTag("0.3.0-beta.2", fixture.PublicationMessage("0.3.0-beta.2", zip, "Recorded on a Mac from the published zip."));
        if (fault == "exists-from-the-workflow") fixture.PublicationTag("0.3.0-beta.2", fixture.PublicationMessage("0.3.0-beta.2", zip, "Published by the Release workflow on GitHub, run 7."));
        var before = fixture.Refs();

        var result = await fixture.Tool(["record", zip], environment: fault == "runner" ? null : fixture.OnMac);

        Assert.Equal(1, result.ExitCode);
        Assert.Contains(said, result.Text, StringComparison.Ordinal);
        Assert.DoesNotContain("did not ask GitHub", result.Text, StringComparison.Ordinal);
        Assert.Equal(string.Empty, fixture.Calls());
        Assert.DoesNotContain("push", fixture.GitCalls(), StringComparison.Ordinal);
        Assert.False(File.Exists(Path.Combine(fixture.Area, "installer-started")));
        if (!fault.StartsWith("exists", StringComparison.Ordinal)) Assert.Equal(string.Empty, fixture.Git("tag", "--list", "published/*").Trim());
        // No tag was made, and every tag that was there, the record of each "exists" case among them, is as it was.
        Assert.Equal(before, fixture.Refs());
    }

    [Fact]
    public async Task Status_says_whether_each_elsewhere_release_and_kept_zip_is_recorded()
    {
        fixture.Reset();
        var missing = await fixture.Tool(["status"]);
        Assert.Equal(0, missing.ExitCode);
        Assert.Contains("publication is not recorded here", missing.Text, StringComparison.Ordinal);
        Assert.Contains($"{Path.GetFileName(fixture.Zip)}, which has no publication record here", missing.Text, StringComparison.Ordinal);
        Assert.Equal(0, (await fixture.Tool(["record", fixture.Zip], environment: fixture.OnMac)).ExitCode);
        var recorded = await fixture.Tool(["status"]);
        Assert.Equal(0, recorded.ExitCode);
        Assert.Contains("published/v0.3.0-beta.2", recorded.Text, StringComparison.Ordinal);
        Assert.Contains(fixture.Hash, recorded.Text, StringComparison.Ordinal);
        Assert.Contains("which is the recorded one", recorded.Text, StringComparison.Ordinal);
        File.AppendAllText(fixture.Zip, "changed");
        var changed = await fixture.Tool(["status"]);
        Assert.Equal(0, changed.ExitCode);
        Assert.Contains("NOT the recorded one", changed.Text, StringComparison.Ordinal);
        Assert.Equal(string.Empty, fixture.Calls());
    }

    // 'status' is a report, and the Release workflow runs it first: one tag it cannot read, or one publication
    // record, is said in a line of its own, in the words the reader has for it, and does not stop the rest.
    // The tag that does not read is listed before tags that do, so what follows it is seen to be said.
    [Theory]
    [InlineData("record-words", "v0.2.2: NOT READ. The publication tag published/v0.2.2: its annotation is not exactly the six publication lines.")]
    [InlineData("record-lightweight", "v0.2.2: NOT READ. The tag published/v0.2.2 here is not an annotated tag, so what it says cannot be read.")]
    [InlineData("record-beside-a-named-zip", "v0.2.1: NOT READ. The tag published/v0.2.1 beside a version tag that names its own release is a contradiction.")]
    [InlineData("tag-words", "v0.2.0: The annotation of tag v0.2.0 cannot be read as either a release built where it was tagged or a release to be built elsewhere.")]
    [InlineData("tag-lightweight", "v0.2.0: The tag v0.2.0 here is not an annotated tag, so what it says cannot be read.")]
    [InlineData("this-version", "v0.3.0-beta.2: The annotation of tag v0.3.0-beta.2 cannot be read as either a release built where it was tagged or a release to be built elsewhere.")]
    public async Task Status_says_what_it_cannot_read_of_one_tag_in_that_tags_own_line_and_says_the_rest(string fault, string said)
    {
        fixture.Reset();
        var oldest = fixture.MakeZip("0.2.1", "0.2.1");
        fixture.Tag("0.2.1", $"SwitchBoard 0.2.1\n\nRelease file {Path.GetFileName(oldest)}\nSHA-256 {ReleaseToolFixture.Digest(File.ReadAllBytes(oldest))}");
        var recorded = fixture.MakeZip("0.2.3", "0.2.3");
        fixture.Tag("0.2.3", "SwitchBoard 0.2.3\n\n" + ReleaseToolFixture.Elsewhere);
        fixture.PublicationTag("0.2.3", fixture.PublicationMessage("0.2.3", recorded, "Recorded on a Mac from the published zip."));
        var unrecorded = Path.GetFileName(fixture.MakeZip("0.2.2", "0.2.2"));
        // The one release whose hash is written in the tool reads as released where it was tagged, whatever its tag says.
        fixture.Tag("0.3.0-beta.1", "SwitchBoard 0.3.0-beta.1\n\nHistorical tag, made before hashes.");
        if (fault is "record-words" or "record-lightweight")
        {
            fixture.Tag("0.2.2", "SwitchBoard 0.2.2\n\n" + ReleaseToolFixture.Elsewhere);
            fixture.PublicationTag("0.2.2", fixture.PublicationMessage("0.2.2", Path.Combine(Path.GetDirectoryName(recorded)!, unrecorded), "Recorded on a Mac from the published zip.") + "More words.\n", fault == "record-lightweight");
        }
        if (fault == "record-beside-a-named-zip") fixture.PublicationTag("0.2.1", fixture.PublicationMessage("0.2.1", oldest, "Recorded on a Mac from the published zip."));
        if (fault == "tag-words") fixture.Tag("0.2.0", "SwitchBoard 0.2.0\n\nUnknown declaration");
        if (fault == "tag-lightweight") fixture.Git("tag", "v0.2.0");
        if (fault == "this-version") fixture.Tag("0.3.0-beta.2", "SwitchBoard 0.3.0-beta.2\n\nUnknown declaration");
        var before = fixture.Refs();

        var result = await fixture.Tool(["status"]);

        Assert.True(result.ExitCode == 0, result.Text);
        var lines = result.Text.Split('\n');
        Assert.Single(lines, line => line.Contains(said, StringComparison.Ordinal));
        Assert.StartsWith(fault.StartsWith("record-", StringComparison.Ordinal) ? "Publication " : "Tag not read ", lines.Single(line => line.Contains(said, StringComparison.Ordinal)), StringComparison.Ordinal);
        Assert.DoesNotContain("this word stops", result.Text, StringComparison.Ordinal);

        // The tags that read are still said, and the kept zip of one of them is still held to its record.
        Assert.Contains($"published/v0.2.3: {Path.GetFileName(recorded)}, SHA-256 {ReleaseToolFixture.Digest(File.ReadAllBytes(recorded))}", result.Text, StringComparison.Ordinal);
        Assert.Contains($"{Path.GetFileName(recorded)}, which is the recorded one", result.Text, StringComparison.Ordinal);
        Assert.Contains(" v0.3.0-beta.1 ", lines.Single(line => line.StartsWith("Tags ", StringComparison.Ordinal)), StringComparison.Ordinal);
        Assert.DoesNotContain("v0.3.0-beta.1:", result.Text, StringComparison.Ordinal);
        if (fault is "record-words" or "record-lightweight")
        {
            // A record that cannot be read is not a record that is absent, and its kept zip is not held to it.
            Assert.Contains($"{unrecorded}, whose publication record cannot be read", result.Text, StringComparison.Ordinal);
            Assert.DoesNotContain($"{unrecorded}, which", result.Text, StringComparison.Ordinal);
            Assert.DoesNotContain("v0.2.2: publication is not recorded here", result.Text, StringComparison.Ordinal);
        }

        // Everything after the tags is still said.
        var current = Path.GetFileName(fixture.Zip);
        if (fault == "this-version")
        {
            Assert.Contains("tagged, as v0.3.0-beta.2, on this commit", result.Text, StringComparison.Ordinal);
            Assert.Contains("what its tag says is not read, so whether it is released cannot be told", result.Text, StringComparison.Ordinal);
            Assert.Contains($"kept here: {current}, and whether it is its tag's release cannot be told", result.Text, StringComparison.Ordinal);
            Assert.DoesNotContain("v0.3.0-beta.2: publication", result.Text, StringComparison.Ordinal);
        }
        else
        {
            Assert.Contains("v0.3.0-beta.2: publication is not recorded here", result.Text, StringComparison.Ordinal);
            Assert.Contains("tagged, as v0.3.0-beta.2, on this commit", result.Text, StringComparison.Ordinal);
            Assert.Contains("tagged without a release: 'bundle --keep' builds its release from the tag", result.Text, StringComparison.Ordinal);
            Assert.Contains($"kept here: {current}, its publication is reported above", result.Text, StringComparison.Ordinal);
        }
        Assert.All(new[] { "This version ", "Git ", "Release inputs ", "Oldest upgradable " }, label => Assert.Single(lines, line => line.StartsWith(label, StringComparison.Ordinal)));
        Assert.Contains($"its zip is kept, to prove an upgrade from: {Path.GetFileName(oldest)}", result.Text, StringComparison.Ordinal);

        // It changes nothing and asks GitHub nothing.
        Assert.Equal(before, fixture.Refs());
        Assert.Equal(string.Empty, fixture.Calls());
    }

    // A question Git did not answer about one tag is that tag's line as well, without the words of a word
    // that stops: 'status' goes on.
    [Fact]
    public async Task Status_says_a_question_Git_did_not_answer_about_a_tag_and_goes_on()
    {
        fixture.Reset("record-git-unknown");
        var result = await fixture.Tool(["status"]);
        Assert.True(result.ExitCode == 0, result.Text);
        Assert.Contains("v0.3.0-beta.2: NOT READ. Git could not answer 'git for-each-ref --format=%(refname) refs/tags/published/v0.3.0-beta.2' (exit 128): fixture Git failure.", result.Text, StringComparison.Ordinal);
        Assert.DoesNotContain("this word stops", result.Text, StringComparison.Ordinal);
        Assert.DoesNotContain("publication is not recorded here", result.Text, StringComparison.Ordinal);
        Assert.Contains($"{Path.GetFileName(fixture.Zip)}, whose publication record cannot be read", result.Text, StringComparison.Ordinal);
        Assert.Contains("Oldest upgradable ", result.Text, StringComparison.Ordinal);
    }

    // Which release a zip named with --from is comes from its file's name, a release's name exactly, and a path
    // that is not a full one works. Nothing of the zip is read before its copy has been held to the hash its
    // version's tag names: what its manifest says is read only from the copy that matched.
    [Theory]
    [InlineData("verify", "relative")]
    [InlineData("bundle", "relative")]
    [InlineData("verify", "not-a-zip")]
    [InlineData("bundle", "not-a-zip")]
    [InlineData("verify", "another-version-inside")]
    [InlineData("verify", "no-version-inside")]
    [InlineData("verify", "not-a-zip, as its tag names it")]
    [InlineData("verify", "another-version-inside, as its tag names it")]
    [InlineData("bundle", "another-version-inside, as its tag names it")]
    public async Task An_earlier_zip_is_the_release_its_name_says_and_is_held_to_that_tags_hash_before_it_is_read(string word, string shape)
    {
        fixture.Reset();
        var zip = fixture.MakeZip("0.2.1", "0.2.1");
        var asTagged = shape.EndsWith(", as its tag names it", StringComparison.Ordinal);
        if (!asTagged) Named(zip);
        if (shape.StartsWith("not-a-zip", StringComparison.Ordinal)) File.WriteAllText(zip, "no manifest");
        if (shape.StartsWith("another-version-inside", StringComparison.Ordinal))
        {
            // What the zip says of itself is another release, which has a tag of its own that names this very file.
            zip = fixture.MakeZip("0.2.1", "0.2.2");
            fixture.Tag("0.2.2", $"SwitchBoard 0.2.2\n\nRelease file {Path.GetFileName(zip).Replace("0.2.1", "0.2.2", StringComparison.Ordinal)}\nSHA-256 {ReleaseToolFixture.Digest(File.ReadAllBytes(zip))}");
        }
        if (shape == "no-version-inside") zip = fixture.MakeZip("0.2.1", "not-a-version");
        if (asTagged) Named(zip);
        void Named(string file) => fixture.Tag("0.2.1", $"SwitchBoard 0.2.1\n\nRelease file {Path.GetFileName(file)}\nSHA-256 {ReleaseToolFixture.Digest(File.ReadAllBytes(file))}");

        var result = await fixture.Tool(word == "verify"
            ? ["verify", fixture.Relative(fixture.Zip), "--from", fixture.Relative(zip), "--engine-binary", fixture.Engine]
            : ["bundle", "--from", fixture.Relative(zip), "--engine-binary", fixture.Engine]);

        Assert.True(result.ExitCode == 1, result.Text);
        Assert.DoesNotContain("earlier release  has", result.Text, StringComparison.Ordinal);
        Assert.DoesNotContain("release 0.2.2", result.Text, StringComparison.Ordinal);
        Assert.DoesNotContain("tag v0.2.2", result.Text, StringComparison.Ordinal);
        var matched = result.Text.IndexOf("The earlier zip matches tag v0.2.1: SHA-256 ", StringComparison.Ordinal);
        var manifest = result.Text.IndexOf($"The earlier zip {Path.GetFileName(zip)} is not release 0.2.1 matching its own manifest. Nothing of it was run.", StringComparison.Ordinal);
        if (shape == "relative")
        {
            Assert.True(matched >= 0 && manifest < 0, result.Text);
            return;
        }
        Assert.False(File.Exists(Path.Combine(fixture.Area, "installer-started")), result.Text);
        if (asTagged)
        {
            // The copy matched the hash, and only then was it found not to be the release its name says.
            Assert.True(matched >= 0 && manifest > matched, result.Text);
        }
        else
        {
            // The copy did not match the hash: it is refused for that, and nothing of it was read for a manifest.
            Assert.Contains("The earlier release 0.2.1 is not the zip its tag v0.2.1 names: SHA-256 ", result.Text, StringComparison.Ordinal);
            Assert.True(matched < 0 && manifest < 0, result.Text);
            Assert.DoesNotContain("manifest", result.Text, StringComparison.Ordinal);
        }
    }

    // A zip whose name is not a release's is refused in words that say so, before anything of it is read.
    [Theory]
    [InlineData("verify", "another.zip", 1)]
    [InlineData("bundle", "another.zip", 2)]
    [InlineData("adhoc", "another.zip", 2)]
    [InlineData("verify", "switchboard-0.2.1-linux-x64.zip", 1)]
    [InlineData("verify", "switchboard-0.2.1-dev.20261012T004502Z-osx-arm64.zip", 1)]
    [InlineData("verify", "switchboard-latest-osx-arm64.zip", 1)]
    [InlineData("verify", "switchboard-0.02.1-osx-arm64.zip", 1)]
    [InlineData("verify", "switchboard-0.2.1-osx-arm64.zip.zip", 1)]
    [InlineData("verify", "a-switchboard-0.2.1-osx-arm64.zip", 1)]
    public async Task An_earlier_zip_whose_name_is_not_a_releases_is_refused_before_anything_of_it_is_read(string word, string name, int exit)
    {
        fixture.Reset();
        var release = fixture.MakeZip("0.2.1", "0.2.1");
        fixture.Tag("0.2.1", $"SwitchBoard 0.2.1\n\nRelease file {Path.GetFileName(release)}\nSHA-256 {ReleaseToolFixture.Digest(File.ReadAllBytes(release))}");
        var zip = Path.Combine(fixture.Area, name);
        File.Copy(release, zip);
        if (word == "adhoc")
        {
            // A dev build is of a version that is neither kept nor tagged.
            File.Delete(fixture.Zip);
            fixture.Git("tag", "-d", "v0.3.0-beta.2");
        }

        var result = await fixture.Tool(word == "verify"
            ? ["verify", fixture.Zip, "--from", fixture.Relative(zip), "--engine-binary", fixture.Engine]
            : [word, "--from", fixture.Relative(zip), "--engine-binary", fixture.Engine]);

        Assert.True(result.ExitCode == exit, result.Text);
        Assert.Contains($"{name} is not named as a release is, switchboard-<version>-osx-arm64.zip or switchboard-<version>-osx-x64.zip, so which release it is cannot be told. Nothing of it was read or run.", result.Text, StringComparison.Ordinal);
        Assert.DoesNotContain("earlier release  has", result.Text, StringComparison.Ordinal);
        Assert.DoesNotContain("matches tag", result.Text, StringComparison.Ordinal);
        Assert.DoesNotContain("manifest", result.Text, StringComparison.Ordinal);
        Assert.DoesNotContain("fixture stops before native build", result.Text, StringComparison.Ordinal);
        Assert.False(File.Exists(Path.Combine(fixture.Area, "installer-started")), result.Text);
    }

    [Theory]
    [InlineData("release")]
    [InlineData("elsewhere")]
    [InlineData("bundle")]
    [InlineData("adhoc")]
    [InlineData("verify")]
    public async Task An_elsewhere_release_with_its_record_is_the_next_versions_checked_upgrade(string word)
    {
        fixture.Reset(version: "0.3.0-beta.3");
        Assert.Equal(0, (await fixture.Tool(["publish"], fixture.Hash)).ExitCode);
        fixture.PublicationTag("0.3.0-beta.3", fixture.RemoteMessage());
        fixture.Git("tag", "published/v9.0.0");
        var prior = fixture.Zip;
        var oldest = fixture.MakeZip("0.2.1", "0.2.1");
        fixture.Tag("0.2.1", $"SwitchBoard 0.2.1\n\nRelease file {Path.GetFileName(oldest)}\nSHA-256 {ReleaseToolFixture.Digest(File.ReadAllBytes(oldest))}");
        fixture.NextVersion("0.3.0-beta.4");
        var candidate = fixture.MakeZip("0.3.0-beta.4", "0.3.0-beta.4");
        if (word != "verify") File.Delete(candidate);
        string[] args = word switch
        {
            "release" => ["release", "--engine-binary", fixture.Engine],
            "elsewhere" => ["release", "--elsewhere", "--engine-binary", fixture.Engine],
            "verify" => ["verify", candidate, "--from", fixture.Relative(prior), "--engine-binary", fixture.Engine],
            _ => [word, "--engine-binary", fixture.Engine],
        };
        var result = await fixture.Tool(args);
        Assert.Equal(1, result.ExitCode); // The fixture stops before a native build or an installation.
        Assert.Contains("earlier zip matches tag published/v0.3.0-beta.3", result.Text, StringComparison.Ordinal);
        Assert.DoesNotContain("no release hash", result.Text, StringComparison.Ordinal);
        if (word != "verify") Assert.Contains("fixture stops before native build", result.Text, StringComparison.Ordinal);
        Assert.DoesNotContain("release 9.0.0", result.Text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Publication_tags_do_not_enter_the_version_list_or_the_next_version()
    {
        fixture.Reset();
        fixture.Git("tag", "published/v9.0.0");
        var status = await fixture.Tool(["status"]);
        Assert.Equal(0, status.ExitCode);
        Assert.DoesNotContain("9.0.0", status.Text, StringComparison.Ordinal);
        var bump = await fixture.Tool(["bump", "beta"]);
        Assert.Equal(0, bump.ExitCode);
        Assert.Contains("0.3.0-beta.3", bump.Text, StringComparison.Ordinal);
        Assert.Equal(string.Empty, fixture.Calls());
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

/// <summary>
/// The fixture's copy of the tree, tried apart from the fixture, which these tests do not make. The copy holds
/// nothing named .git, wherever the tree is checked out: in a Git worktree .git is a file that names the real
/// repository, and with it in the copy the fixture's Git would act there, on what every worktree shares.
/// </summary>
public sealed class ReleaseToolFixtureCopyTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void The_copy_of_the_tree_holds_no_git_of_its_own_whether_the_tree_is_a_repository_or_a_worktree(bool worktree)
    {
        var from = Directory.CreateTempSubdirectory("release-tool-copy-").FullName;
        var to = from + "-copy";
        try
        {
            File.WriteAllText(Path.Combine(from, "kept.txt"), "kept");
            Directory.CreateDirectory(Path.Combine(from, "src"));
            File.WriteAllText(Path.Combine(from, "src", "kept.cs"), "kept");
            if (worktree)
            {
                // A worktree's .git: one line that names the real repository's folder for it.
                File.WriteAllText(Path.Combine(from, ".git"), "gitdir: /made-up/repository/.git/worktrees/made-up\n");
            }
            else
            {
                Directory.CreateDirectory(Path.Combine(from, ".git"));
                File.WriteAllText(Path.Combine(from, ".git", "config"), "[core]\n");
            }
            // One further down, as a submodule has, is left out as well.
            File.WriteAllText(Path.Combine(from, "src", ".git"), "gitdir: /made-up/elsewhere\n");

            ReleaseToolFixture.Copy(from, to);

            Assert.True(File.Exists(Path.Combine(to, "kept.txt")));
            Assert.True(File.Exists(Path.Combine(to, "src", "kept.cs")));
            Assert.False(Path.Exists(Path.Combine(to, ".git")), "The copy holds the tree's .git.");
            Assert.False(Path.Exists(Path.Combine(to, "src", ".git")), "The copy holds a .git from further down the tree.");
        }
        finally
        {
            Directory.Delete(from, recursive: true);
            if (Directory.Exists(to))
            {
                Directory.Delete(to, recursive: true);
            }
        }
    }
}

/// <summary>
/// What holds the fixture to a repository of its own, tried apart from the fixture's set-up, which these tests do
/// not run. Each makes a fixture's area by hand, with a made-up repository of someone else's where the fixture's
/// Git would find it, and holds that repository to being left as it was.
/// </summary>
public sealed class ReleaseToolFixtureRepositoryTests : IDisposable
{
    private readonly ReleaseToolFixture fixture = new();
    private string Repository => Path.Combine(fixture.Area, "repo");

    public ReleaseToolFixtureRepositoryTests() => Directory.CreateDirectory(Repository);

    public void Dispose() => Directory.Delete(fixture.Area, recursive: true);

    [Theory]
    [InlineData("file", "set-up")]
    [InlineData("file", "reset")]
    [InlineData("link", "set-up")]
    [InlineData("link", "reset")]
    public void A_git_of_anothers_in_the_fixtures_folder_stops_it_before_any_Git_command_that_writes(string planted, string when)
    {
        var another = Path.Combine(fixture.Area, "another");
        var before = MakeAnother(another);
        if (planted == "file")
        {
            // As a worktree's .git is: one line that names the repository it belongs to.
            File.WriteAllText(Path.Combine(Repository, ".git"), $"gitdir: {Path.Combine(another, ".git")}\n");
        }
        else
        {
            Directory.CreateSymbolicLink(Path.Combine(Repository, ".git"), Path.Combine(another, ".git"));
        }
        // What was planted works: Git, asked in the fixture's folder, answers for the other repository.
        Assert.Equal("v9.9.9", fixture.Git("tag", "--list").Trim());
        var ran = fixture.GitRun.Count;

        Assert.ThrowsAny<Xunit.Sdk.XunitException>(() =>
        {
            if (when == "set-up") fixture.MakeItsOwnRepository();
            else fixture.Reset();
        });

        Assert.All(fixture.GitRun.Skip(ran), command => Assert.Equal(ReleaseToolFixture.ItsOwnRepositoryQuestion, command));
        Assert.Equal(before, StateOf(another));
    }

    // A .git directory of the folder's own can still hand part of the repository to another place: its shared
    // state, its working tree, its hooks, its objects, or whatever a link inside it leads to. Each way is
    // planted in a repository the fixture made itself, beside a made-up repository of someone else's. Whether
    // Git honours it is asked first, so that what is stopped is known to be a way that works; a gitdir file
    // alone is not one, and is stopped as the mark of another repository's worktree. Git reads the working
    // tree's root from the repository's own settings and not from a file they include, so the included file
    // here names the other repository's hooks, which Git does take from it.
    [Theory]
    [InlineData("commondir", true)]
    [InlineData("gitdir", false)]
    [InlineData("core.worktree", true)]
    [InlineData("include.path", true)]
    [InlineData("config.worktree", true)]
    [InlineData("core.hooksPath", true)]
    [InlineData("a link for refs", true)]
    [InlineData("a link for refs/tags", true)]
    [InlineData("a link for objects", true)]
    [InlineData("a link for config", true)]
    [InlineData("alternates", true)]
    public void A_git_directory_of_its_own_that_hands_part_of_the_repository_elsewhere_stops_the_fixture_before_any_Git_command_that_writes(string handed, bool honoured)
    {
        var another = Path.Combine(fixture.Area, "another");
        var before = MakeAnother(another);
        var (theirs, own) = (Path.Combine(another, ".git"), Path.Combine(Repository, ".git"));
        var theirCommit = fixture.Git("-C", another, "rev-parse", "HEAD").Trim();
        var mark = Path.Combine(fixture.Area, "their-hook-ran");
        fixture.MakeItsOwnRepository();

        var worktree = $"[core]\n\tworktree = {another}\n";
        var hooks = $"[core]\n\thooksPath = {Path.Combine(theirs, "hooks")}\n";
        if (handed is "core.hooksPath" or "include.path")
        {
            // A hook of the other repository's, which leaves a mark if a commit of the fixture's ever runs it.
            var hook = Path.Combine(Directory.CreateDirectory(Path.Combine(theirs, "hooks")).FullName, "pre-commit");
            File.WriteAllText(hook, $"#!/bin/sh\ntouch '{mark}'\n");
            File.SetUnixFileMode(hook, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
        switch (handed)
        {
            case "commondir":
                // As the directory of a linked worktree has it: where the repository's shared state is, refs and all.
                File.WriteAllText(Path.Combine(own, "commondir"), theirs + "\n");
                break;
            case "gitdir":
                File.WriteAllText(Path.Combine(own, "gitdir"), theirs + "\n");
                break;
            case "core.worktree":
                File.AppendAllText(Path.Combine(own, "config"), worktree);
                break;
            case "include.path":
                File.WriteAllText(Path.Combine(fixture.Area, "their-settings"), hooks);
                File.AppendAllText(Path.Combine(own, "config"), $"[include]\n\tpath = {Path.Combine(fixture.Area, "their-settings")}\n");
                break;
            case "config.worktree":
                File.AppendAllText(Path.Combine(own, "config"), "[extensions]\n\tworktreeConfig = true\n");
                File.WriteAllText(Path.Combine(own, "config.worktree"), worktree);
                break;
            case "core.hooksPath":
                File.AppendAllText(Path.Combine(own, "config"), hooks);
                break;
            case "alternates":
                File.WriteAllText(Path.Combine(own, "objects", "info", "alternates"), Path.Combine(theirs, "objects") + "\n");
                break;
            default:
                var part = handed["a link for ".Length..];
                if (part == "config") File.Delete(Path.Combine(own, part));
                else Directory.Delete(Path.Combine(own, part), recursive: true);
                File.CreateSymbolicLink(Path.Combine(own, part), Path.Combine(theirs, part));
                break;
        }

        // Whether Git, asked in the fixture's folder, now answers for the other repository.
        Assert.Equal(honoured, handed switch
        {
            "commondir" or "gitdir" or "a link for refs" or "a link for refs/tags" => Answers("v9.9.9", "tag", "--list"),
            "core.worktree" or "config.worktree" => Answers(another, "rev-parse", "--show-toplevel"),
            "core.hooksPath" or "include.path" => Answers(Path.Combine(theirs, "hooks"), "rev-parse", "--git-path", "hooks"),
            "a link for config" => Answers("Made-up owner", "config", "user.name"),
            _ => Answers("commit", "cat-file", "-t", theirCommit),
        });
        var ran = fixture.GitRun.Count;

        Assert.ThrowsAny<Xunit.Sdk.XunitException>(() => fixture.Reset());

        Assert.All(fixture.GitRun.Skip(ran), command => Assert.Equal(ReleaseToolFixture.ItsOwnRepositoryQuestion, command));
        Assert.Equal(before, StateOf(another));
        Assert.False(File.Exists(mark), "A hook of the other repository's ran.");
    }

    private bool Answers(string expected, params string[] question)
    {
        try
        {
            return fixture.Git(question).Trim() == expected;
        }
        catch (Xunit.Sdk.XunitException)
        {
            return false;
        }
    }

    [Theory]
    [InlineData("nothing")]
    [InlineData("an empty directory")]
    public void Git_started_by_the_fixture_finds_no_repository_above_the_fixtures_own_folder(string git)
    {
        // A repository above the fixture's folder, which itself holds none: the area.
        var before = MakeAnother(fixture.Area);
        if (git == "an empty directory") Directory.CreateDirectory(Path.Combine(Repository, ".git"));
        var ran = fixture.GitRun.Count;

        var asked = Assert.ThrowsAny<Xunit.Sdk.XunitException>(() => fixture.Git("rev-parse", "--git-dir"));
        Assert.Contains("not a git repository", asked.Message, StringComparison.Ordinal);
        Assert.ThrowsAny<Xunit.Sdk.XunitException>(() => fixture.Reset());

        Assert.All(fixture.GitRun.Skip(ran), command => Assert.Contains(command, new[] { "rev-parse --git-dir", ReleaseToolFixture.ItsOwnRepositoryQuestion }));
        Assert.Equal(before, StateOf(fixture.Area));
    }

    // A made-up repository that is not the fixture's: a name, a commit and a tag, and what they are now.
    private string MakeAnother(string where)
    {
        Directory.CreateDirectory(where);
        fixture.Git("-C", where, "init", "--object-format=sha1", "--template=");
        fixture.Git("-C", where, "config", "user.name", "Made-up owner");
        fixture.Git("-C", where, "config", "user.email", "made-up-owner@invalid");
        fixture.Git("-C", where, "commit", "--allow-empty", "-m", "Made-up commit.");
        fixture.Git("-C", where, "tag", "-a", "v9.9.9", "-m", "Made-up tag.");
        return StateOf(where);
    }

    private string StateOf(string where) =>
        fixture.Git("-C", where, "for-each-ref", "--format=%(objectname) %(refname)")
        + fixture.Git("-C", where, "config", "user.name")
        + fixture.Git("-C", where, "status", "--porcelain");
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
        MakeItsOwnRepository();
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
                if (args[0] == "scratch")
                {
                    Environment.SetEnvironmentVariable("SWITCHBOARD_RELEASE_TEMP", args[1]);
                    var scratch = ReleaseFiles.Scratch("sbv.");
                    Console.WriteLine(Path.GetFileName(scratch));
                    Directory.Delete(scratch);
                    return 0;
                }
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

    // SECURITY INVARIANT: the repository this fixture writes to is the one it makes here. The copy holds no
    // Git repository before that, and afterwards Git names this folder's own and no other; anything else
    // stops the fixture before it sets a name, commits or tags.
    internal void MakeItsOwnRepository()
    {
        Assert.False(Path.Exists(Path.Combine(Repository, ".git")), "The copy of the tree holds a .git of its own. Nothing was run in it.");
        // No template: nothing of the Mac's own Git, a hook, a setting or a link, is put into the repository,
        // so what the check below finds in .git is what Git made for this folder and what the fixture did since.
        Git("init", "--object-format=sha1", "--template=");
        HoldToItsOwnRepository();
    }

    // SECURITY INVARIANT: before the fixture writes with Git, the whole repository is the one in its folder:
    // where Git's directory is, where the state every worktree shares is, where the working tree's root is,
    // and where hooks are taken from. .git there is a directory of the folder's own, no file and no link. It
    // holds no commondir, which names another repository's shared state, refs and all; no gitdir, the mark of
    // another repository's worktree; no alternates, which name another's objects; and no link at any depth,
    // which Git follows to wherever it leads. And Git, asked there, answers for this folder in each of the
    // four, whatever its settings say and wherever they come from. That is asked when the repository has been
    // made and again before every reset, which deletes each tag Git lists; anything else stops the fixture
    // before a Git command that writes.
    internal const string ItsOwnRepositoryQuestion = "rev-parse --git-dir --git-common-dir --show-toplevel --git-path hooks";

    internal void HoldToItsOwnRepository()
    {
        var own = Path.Combine(Repository, ".git");
        Assert.True(new DirectoryInfo(own) is { Exists: true, LinkTarget: null }, "The fixture's folder holds no Git repository of its own: .git there is not a directory, or is a link. Nothing more was run in it.");
        Assert.True(LinkIn(own) is null, "Something in the fixture's .git is a link, which Git would follow out of it. Nothing more was run in it.");
        Assert.False(Directory.GetFileSystemEntries(own).Select(Path.GetFileName).Any(name => name is "commondir" or "gitdir") || Path.Exists(Path.Combine(own, "objects", "info", "alternates")),
            "The fixture's .git holds a commondir, a gitdir or alternates, which hand part of the repository to another. Nothing more was run in it.");
        Assert.Equal([".git", ".git", Repository, ".git/hooks"], Git(ItsOwnRepositoryQuestion.Split(' ')).Split('\n', StringSplitOptions.RemoveEmptyEntries));
    }

    // The first link beneath a directory, at any depth, or nothing. A link is never entered.
    private static string? LinkIn(string directory)
    {
        foreach (var entry in new DirectoryInfo(directory).EnumerateFileSystemInfos())
        {
            if (entry.LinkTarget is not null || (entry is DirectoryInfo && LinkIn(entry.FullName) is not null))
            {
                return entry.FullName;
            }
        }

        return null;
    }

    public void Reset(string next = "ok", string version = "0.3.0-beta.2")
    {
        HoldToItsOwnRepository();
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
            [ "$GIT_CEILING_DIRECTORIES" = "$FIXTURE_AREA" ] || touch "$FIXTURE_AREA/unbounded-git"
            if [ "$FIXTURE_CASE" = crlf ] && [ "$2" = tag ] && [ "$3" = --list ] && [ "$4" = '--format=%(contents)' ]; then
              /usr/bin/git "$@" | /usr/bin/awk '{printf "%s\r\n", $0}'
              exit 0
            fi
            case "$*" in
              *for-each-ref*published*)
                if [ "$FIXTURE_CASE" = record-git-unknown ]; then echo 'fixture Git failure' >&2; exit 128; fi
                if [ "$FIXTURE_CASE" = record-unanswered ] && [ -f "$FIXTURE_AREA/record-made" ]; then echo 'fixture Git failure' >&2; exit 128; fi ;;
              *status*) if [ "$FIXTURE_CASE" = status ]; then echo 'fixture Git failure' >&2; exit 128; fi ;;
            esac
            if [ "$2" = tag ] && [ "$3" = -a ] && [ "$6" = -m ]; then
              case "$FIXTURE_CASE" in
                record-signed)
                  # As an account that signs its tags leaves one: the record, and a signature after it.
                  signed=$(printf '%s-----BEGIN PGP SIGNATURE-----\nmade-up\n-----END PGP SIGNATURE-----' "$7")
                  exec /usr/bin/git "$1" "$2" "$3" "$4" "$5" "$6" "$signed" "$8" ;;
                record-other) exec /usr/bin/git "$1" "$2" "$3" "$4" "$5" -F "$FIXTURE_AREA/another-record" "$8" ;;
                record-unanswered) /usr/bin/git "$@" || exit 1; touch "$FIXTURE_AREA/record-made"; exit 0 ;;
                record-not-made) exit 0 ;;
              esac
            fi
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

    public string MakeZip(string nameVersion, string manifestVersion, bool damaged = false, string? runtime = null)
    {
        var name = $"switchboard-{nameVersion}-{runtime ?? Runtime}";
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

    public IReadOnlyDictionary<string, string> OnMac { get; } = new Dictionary<string, string> { ["GITHUB_ACTIONS"] = "false" };
    public string Relative(string file) => Path.GetRelativePath(Repository, file);
    public string GitCalls() => File.Exists(Path.Combine(Area, "git-calls")) ? File.ReadAllText(Path.Combine(Area, "git-calls")) : string.Empty;
    public string Refs() => Git("for-each-ref", "--format=%(objectname) %(refname)");
    public string PublicationMessage(string named, string zip, string recorder) => $"SwitchBoard {named}, as published\n\nRelease file  {Path.GetFileName(zip)}\nSHA-256       {Digest(File.ReadAllBytes(zip))}\nVersion tag   {Git("rev-parse", "refs/tags/v" + named).Trim()}\n{recorder}\n";
    public void PublicationTag(string named, string message, bool lightweight = false) => Git(lightweight
        ? ["tag", "published/v" + named] : ["tag", "-a", "published/v" + named, "--cleanup=verbatim", "-m", message]);
    public string LocalMessage(string named) => Git("cat-file", "tag", "refs/tags/published/v" + named).Split("\n\n", 2, StringSplitOptions.None)[1];
    public string RemoteMessage() => JsonNode.Parse(File.ReadAllText(Path.Combine(Area, "publication-object.json")))!["message"]!.GetValue<string>();
    public void ChangeRemoteMessage(string text, bool replace = false)
    {
        var path = Path.Combine(Area, "publication-object.json");
        var json = JsonNode.Parse(File.ReadAllText(path))!;
        json["message"] = replace ? text : json["message"]!.GetValue<string>() + text;
        File.WriteAllText(path, json.ToJsonString());
    }
    public int PublicAssetCount() => JsonNode.Parse(File.ReadAllText(Path.Combine(Area, "state.json")))!["assets"]!.AsArray().Count;
    public void ChangePublicAsset() => ChangeState("assets");
    public void ChangePublicDraft() => ChangeState("draft");
    private void ChangeState(string field)
    {
        var path = Path.Combine(Area, "state.json");
        var json = JsonNode.Parse(File.ReadAllText(path))!;
        if (field == "draft") json["draft"] = true;
        else json["assets"]![0]!["digest"] = "sha256:" + new string('0', 64);
        File.WriteAllText(path, json.ToJsonString());
    }
    public void NextVersion(string next)
    {
        version = next;
        File.WriteAllText(Path.Combine(Repository, "VERSION"), next + "\n");
        var notes = Path.Combine(Repository, "release", "RELEASE-NOTES-PRIVATE.md");
        File.WriteAllText(notes, "# Private release notes\n\n## " + next + "\n\nFixture release.\n\n" + File.ReadAllText(notes));
        Git("add", "VERSION", "release/RELEASE-NOTES-PRIVATE.md");
        Git("commit", "-m", "Prepare the next fixture release.");
    }

    private void PrepareGh()
    {
        File.WriteAllText(Path.Combine(Area, "expected-version"), version);
        if (scenario is "existing" or "record-beside-draft")
        {
            File.WriteAllText(Path.Combine(Area, "state.json"), JsonSerializer.Serialize(new
            {
                id = 101,
                tag_name = "v" + version,
                draft = scenario == "record-beside-draft",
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
                elif arg in ['--paginate', '--slurp', '--include']:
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
            publication = 'published/' + tag
            record_ref = area / 'publication-ref.json'
            record_object = area / 'publication-object.json'
            if endpoint == base + 'git/ref/tags/' + publication:
                require(method == 'GET' and source is None and header is None and flags == {'--hostname', '--include'}, 'publication ref read')
                if case in ['record-not-found-then-hangs', 'record-not-found-then-killed'] or (case == 'record-object-then-not-found-hangs' and (area / 'public-read').exists()):
                    # The whole answer that means "not there", from a gh that then does not end by itself:
                    # it hangs until it is stopped, or a signal ends it.
                    print('HTTP/2.0 404 Not Found\n\n' + json.dumps({'message': 'Not Found'}), flush=True)
                    (area / 'hanging-pid').write_text(str(os.getpid()))
                    if case == 'record-not-found-then-killed': os.kill(os.getpid(), signal.SIGKILL)
                    signal.pause()
                if case == 'record-unknown': print('unreadable'); sys.exit(1)
                if case == 'record-notfound-unknown': print('Not Found', file=sys.stderr); sys.exit(1)
                if case == 'record-wrong-status': print('HTTP/2.0 500 Failed\n\n' + json.dumps({'message': 'Not Found'})); sys.exit(1)
                if case == 'record-wrong-body': print('HTTP/2.0 404 Not Found\n\n' + json.dumps({'message': 'Another answer'})); sys.exit(1)
                if case == 'record-not-found-and-ended-well': print('HTTP/2.0 404 Not Found\n\n' + json.dumps({'message': 'Not Found'})); sys.exit(0)
                if case == 'record-empty-answer': sys.exit(0)
                if case == 'record-ref-question-hangs' or (case == 'record-ref-read-hangs' and record_ref.exists()):
                    (area / 'hanging-pid').write_text(str(os.getpid())); signal.pause()
                if case in ['record-before-draft', 'record-beside-draft'] and not record_ref.exists():
                    record_ref.write_text(json.dumps({'ref': 'refs/tags/' + publication, 'object': {'type': 'tag', 'sha': 'a'*40}}))
                if case == 'record-not-annotated' and not record_ref.exists():
                    # A ref made as a bare name for the commit, as a lightweight tag is.
                    record_ref.write_text(json.dumps({'ref': 'refs/tags/' + publication, 'object': {'type': 'commit', 'sha': 'a'*40}}))
                def included(status, body):
                    if case != 'record-as-gh-writes': return status + '\n\n' + body
                    # As gh api --include writes it: the status line, each header on a line that ends with a
                    # carriage return and a line feed, such a line with nothing on it, and the body.
                    return status + '\n' + 'Content-Type: application/json; charset=utf-8\r\nX-Github-Request-Id: MADE:UP:1\r\n' + '\r\n' + body
                if not record_ref.exists():
                    gone = {'message': 'Not Found'}
                    if case == 'record-as-gh-writes': gone.update({'documentation_url': 'https://docs.github.com/rest/git/refs#get-a-reference', 'status': '404'})
                    print(included('HTTP/2.0 404 Not Found', json.dumps(gone))); sys.exit(1)
                ref = json.loads(record_ref.read_text())
                if case == 'record-ref-read': ref['object']['sha'] = 'f'*40
                if case == 'record-as-gh-writes': ref.update({'node_id': 'MADE_UP', 'url': 'https://api.github.com/repos/fixture/release/git/refs/tags/' + publication})
                print(included('HTTP/2.0 200 OK', json.dumps(ref)), flush=True)
            elif endpoint == base + 'git/tags' and method == 'POST':
                require(flags == {'--hostname', '--method', '--input'} and source is not None and header is None, 'publication object creation')
                state = read()
                require(state is not None and state['draft'] is False and len(state['assets']) == 2 and (area / 'public-read').exists(), 'record only after public readback')
                payload = json.loads(source.read_text())
                require(set(payload) == {'tag', 'message', 'object', 'type'} and payload['tag'] == publication and payload['type'] == 'commit', 'publication object fields')
                import subprocess
                clean = {key: value for key, value in os.environ.items() if key not in ['GH_TOKEN', 'GITHUB_TOKEN']}
                commit = subprocess.check_output(['/usr/bin/git', 'rev-parse', 'HEAD'], env=clean).decode().strip()
                require(payload['object'] == commit, 'publication commit')
                require(payload['message'].startswith('SwitchBoard ' + version + ', as published\n\nRelease file  ' + name + '\nSHA-256       '), 'publication message')
                if case in ['record-object', 'record-object-then-not-found-hangs']: sys.exit(1)
                if case == 'record-object-hangs':
                    (area / 'hanging-pid').write_text(str(os.getpid())); signal.pause()
                obj = {'sha': 'a'*40, 'tag': payload['tag'], 'message': payload['message'], 'object': {'type': 'commit', 'sha': payload['object']}}
                record_object.write_text(json.dumps(obj))
                answer(obj)
            elif endpoint == base + 'git/refs' and method == 'POST':
                require(flags == {'--hostname', '--method', '--input'} and source is not None and header is None, 'publication ref creation')
                payload = json.loads(source.read_text())
                require(set(payload) == {'ref', 'sha'} and payload['ref'] == 'refs/tags/' + publication and payload['sha'] == 'a'*40 and not record_ref.exists(), 'publication ref fields')
                if case == 'record-ref': sys.exit(1)
                if case == 'record-ref-hangs':
                    (area / 'hanging-pid').write_text(str(os.getpid())); signal.pause()
                ref = {'ref': payload['ref'], 'object': {'type': 'tag', 'sha': payload['sha']}}
                record_ref.write_text(json.dumps(ref))
                if case == 'record-ref-effect': sys.exit(1)
                answer(ref)
            elif endpoint == base + 'git/tags/' + 'a'*40 and method == 'GET':
                require(flags == {'--hostname'} and source is None and header is None, 'publication object read')
                obj = json.loads(record_object.read_text())
                if case == 'record-object-read': obj['message'] += 'More words.\n'
                handed_back = {
                    'read-back-no-line-feed': lambda sent: sent[:-1],
                    'read-back-two-line-feeds': lambda sent: sent + '\n',
                    'read-back-space-at-the-end': lambda sent: sent[:-1] + ' \n',
                    'read-back-carriage-returns': lambda sent: sent.replace('\n', '\r\n'),
                    'read-back-line-feed-first': lambda sent: '\n' + sent,
                    'read-back-more-words': lambda sent: sent + 'More words.\n',
                }
                if case in handed_back:
                    require(obj['message'].endswith('.\n') and not obj['message'].endswith('\n\n'), 'the record was sent with one line feed at its end')
                    obj['message'] = handed_back[case](obj['message'])
                if case == 'record-object-name': obj['tag'] = 'published/v0.0.0'
                if case == 'record-object-commit': obj['object']['sha'] = 'f'*40
                if case == 'record-object-type': obj['object']['type'] = 'tag'
                if case == 'record-object-id': obj['sha'] = 'f'*40
                if case == 'record-object-read-hangs':
                    (area / 'hanging-pid').write_text(str(os.getpid())); signal.pause()
                answer(obj)
            elif endpoint == base + 'git/ref/tags/' + tag:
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
                moved = case == 'remote-tag' or (case == 'moved-tag' and (area / 'tag-read').exists()) or (area / 'tag-moved').exists()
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
                if case == 'create-answers-then-hangs':
                    answer(state)
                    (area / 'hanging-pid').write_text(str(os.getpid())); signal.pause()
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
                    if not state['draft']:
                        (area / 'public-read').touch()
                        with (area / 'gh-calls').open('a') as log: log.write('GET-public\n')
                        if (area / 'move-after-public-read').exists(): (area / 'tag-moved').touch()
                    if ((case == 'draft-read-answers-then-hangs' and state['draft']) or (case == 'public-read-answers-then-hangs' and not state['draft'])) and not (area / 'read-hung').exists():
                        (area / 'read-hung').touch()
                        answer(state)
                        (area / 'hanging-pid').write_text(str(os.getpid())); signal.pause()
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

    // The Git commands the fixture itself has run, in order: a test of a stop reads what ran before it.
    internal List<string> GitRun { get; } = [];

    public string Git(params string[] args)
    {
        GitRun.Add(string.Join(' ', args));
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
            Assert.False(File.Exists(Path.Combine(Area, "unbounded-git")), "The tool started Git without the fixture's ceiling on where a repository is looked for.");
            var owner = Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(root)), 0, 8)
                .TrimEnd('=').Replace('+', '-').Replace('/', '_');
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
        // SECURITY INVARIANT: no child of the fixture, and no child of the tool it starts, finds a repository
        // above the fixture's own. Git looks no higher than the folders inside the area: where one of them
        // holds no repository, Git says so and does not answer for the area or for anything above it.
        start.Environment["GIT_CEILING_DIRECTORIES"] = Area;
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

    // SECURITY INVARIANT: nothing named .git is copied, directory or file. In a Git worktree .git is a file that
    // names the real repository, and with it in the copy every Git command of this fixture would act there:
    // on the settings, the branches and the tags that all its worktrees share.
    internal static void Copy(string from, string to)
    {
        Directory.CreateDirectory(to);
        foreach (var file in Directory.GetFiles(from))
        {
            if (Path.GetFileName(file) != ".git")
            {
                File.Copy(file, Path.Combine(to, Path.GetFileName(file)));
            }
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
