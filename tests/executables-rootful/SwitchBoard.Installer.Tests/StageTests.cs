using SwitchBoard.Installer.Engine;
using SwitchBoard.Installer.Hosting;
using SwitchBoard.Installer.Operations;

namespace SwitchBoard.Installer.Tests;

/// <summary>
/// Staging puts a complete installation on disk and touches nothing that is running. These tests install into
/// the installer's own rehearsal sandbox.
/// </summary>
public sealed class StageTests : IDisposable
{
    private const string Prefix = "/Library/Application Support/SwitchBoard";

    private readonly Sandbox _sandbox = new();

    public void Dispose() => _sandbox.Dispose();

    private PathInfo Stat(string installedPath) => _sandbox.System.Stat(installedPath);

    [Fact]
    public void A_plan_says_what_would_be_done_and_changes_nothing()
    {
        var acceptable = Stage.Plan(_sandbox.NewRun());

        Assert.True(acceptable, _sandbox.Said);
        Assert.Contains("change  The account and group _switchboard exist (the daemon runs as it)", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("change  The account and group _switchboard_web exist (the web gateway runs as it)", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("switching off 7 line(s) of controller settings", _sandbox.Said, StringComparison.Ordinal);
        Assert.DoesNotContain("BLOCKED", _sandbox.Said, StringComparison.Ordinal);
        Assert.Empty(Directory.EnumerateFileSystemEntries(_sandbox.Root));
        Assert.Empty(_sandbox.System.Actions);
        Assert.Empty(_sandbox.Controller.Asked);
    }

    // SECURITY INVARIANT: a controller secret never goes to an address outside this Mac, and such an
    // address stops staging before an account or a file is made.
    [Theory]
    [InlineData("192.0.2.10:9097")]
    [InlineData("[2001:db8::10]:9097")]
    public void A_controller_address_not_of_this_Mac_stops_staging_before_anything_is_sent_or_written(string address)
    {
        File.WriteAllText(Path.Combine(_sandbox.EngineHome, "config.yaml"),
            ControllerLockdownTests.Configuration.Replace("127.0.0.1:9090", $"'{address}'", StringComparison.Ordinal));

        Assert.False(Stage.Plan(_sandbox.NewRun()));
        Assert.Contains("external-controller", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("not an address of this Mac", _sandbox.Said, StringComparison.Ordinal);
        Assert.False(Stage.Apply(_sandbox.NewRun()));
        Assert.Empty(_sandbox.Controller.Asked);
        Assert.Empty(_sandbox.System.Actions);
        Assert.Empty(Directory.EnumerateFileSystemEntries(_sandbox.Root));
    }

    [Theory]
    [InlineData("127.0.0.1:9097")]
    [InlineData("0.0.0.0:9097")]
    [InlineData("[::1]:9097")]
    [InlineData("[::]:9097")]
    [InlineData("192.0.2.20:9097")]
    [InlineData("[2001:db8::20]:9097")]
    public void A_loopback_wildcard_or_current_interface_address_can_be_staged(string address)
    {
        _sandbox.Controller.LocalAddresses.AddRange([global::System.Net.IPAddress.Parse("192.0.2.20"), global::System.Net.IPAddress.Parse("2001:db8::20")]);
        File.WriteAllText(Path.Combine(_sandbox.EngineHome, "config.yaml"),
            ControllerLockdownTests.Configuration.Replace("127.0.0.1:9090", $"'{address}'", StringComparison.Ordinal));

        Assert.True(Stage.Plan(_sandbox.NewRun()), _sandbox.Said);
        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);
        Assert.Equal([$"configs at {address} with secret old-secret"], _sandbox.Controller.Asked);
    }

    [Fact]
    public void Staging_installs_each_thing_for_exactly_who_may_use_it()
    {
        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);

        // Root's alone: what root runs, and what holds private keys.
        Assert.True(Stat(Prefix).Is(PathKind.Directory, "root", "wheel", 755));
        Assert.True(Stat($"{Prefix}/config/engine").Is(PathKind.Directory, "root", "wheel", 700));
        Assert.True(Stat($"{Prefix}/config/engine/config.yaml").Is(PathKind.File, "root", "wheel", 600));
        Assert.True(Stat($"{Prefix}/engine-home").Is(PathKind.Directory, "root", "wheel", 700));
        Assert.True(Stat($"{Prefix}/engine-home/cache.db").Is(PathKind.File, "root", "wheel", 600));
        Assert.True(Stat("/Library/LaunchDaemons/local.switchboard.engine.plist").Is(PathKind.File, "root", "wheel", 644));
        Assert.True(Stat("/Library/LaunchDaemons/local.switchboard.daemon.plist").Is(PathKind.File, "root", "wheel", 644));
        Assert.True(Stat("/Library/LaunchDaemons/local.switchboard.web.plist").Is(PathKind.File, "root", "wheel", 644));
        Assert.True(Stat("/usr/local/bin/switchboard").Is(PathKind.File, "root", "wheel", 755));

        // SECURITY INVARIANT: the service account may enter the socket's directory and nothing more, and it
        // alone holds the database.
        Assert.True(Stat($"{Prefix}/run/engine").Is(PathKind.Directory, "root", "_switchboard", 750));
        Assert.True(Stat($"{Prefix}/data").Is(PathKind.Directory, "_switchboard", "_switchboard", 700));

        Assert.True(Stat("/Library/Logs/SwitchBoard/engine.log").Is(PathKind.File, "root", "admin", 640));
        Assert.True(Stat("/Library/Logs/SwitchBoard/daemon.log").Is(PathKind.File, "_switchboard", "admin", 640));

        // SECURITY INVARIANT: what a browser talks to runs as an account of its own. Nothing that is the
        // daemon's is its account's or its group's: it can enter neither the socket's directory, nor the
        // database's, nor the directory of the daemon's key. IdentityTests lists everything it is given.
        Assert.True(Stat("/Library/Logs/SwitchBoard/web.log").Is(PathKind.File, "_switchboard_web", "admin", 640));
        Assert.DoesNotContain(
            File.ReadAllLines(Path.Combine(_sandbox.Root, ".switchboard-rehearsal")),
            line => line.StartsWith("own", StringComparison.Ordinal)
                && line.Contains("_switchboard_web", StringComparison.Ordinal)
                && !line.Contains("/web", StringComparison.Ordinal));
        Assert.All(
            new[] { $"{Prefix}/run/engine", $"{Prefix}/data", $"{Prefix}/identity/daemon", $"{Prefix}/identity/daemon/daemon.key", $"{Prefix}/run/daemon", $"{Prefix}/run/daemon/scratch" },
            daemons => Assert.True(Stat(daemons) is { Owner: not "_switchboard_web", Group: "_switchboard", Mode: 750 or 700 or 640 }, daemons));
    }

    [Fact]
    public void The_release_is_installed_under_its_version_and_selected_by_a_link()
    {
        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);

        Assert.Equal("releases/1.0.0", Stat($"{Prefix}/current").LinkTarget);
        Assert.Equal("daemon 1.0.0", _sandbox.ReadInstalled($"{Prefix}/current/daemon/SwitchBoard.Daemon"));
        Assert.Equal("cli 1.0.0", _sandbox.ReadInstalled($"{Prefix}/current/cli/switchboard"));
        Assert.Equal("web 1.0.0", _sandbox.ReadInstalled($"{Prefix}/current/web/SwitchBoard.WebGateway"));
        Assert.Equal("<html>dashboard 1.0.0</html>", _sandbox.ReadInstalled($"{Prefix}/current/dashboard/index.html"));
        Assert.True(Stat($"{Prefix}/releases/1.0.0/dashboard/assets/index-abc123.js").Is(PathKind.File, "root", "wheel", 644));
        // Programs and native libraries can be run; everything else can only be read.
        Assert.True(Stat($"{Prefix}/releases/1.0.0/daemon/SwitchBoard.Daemon").Is(PathKind.File, "root", "wheel", 755));
        Assert.True(Stat($"{Prefix}/releases/1.0.0/cli/switchboard").Is(PathKind.File, "root", "wheel", 755));
        Assert.True(Stat($"{Prefix}/releases/1.0.0/web/SwitchBoard.WebGateway").Is(PathKind.File, "root", "wheel", 755));
        Assert.True(Stat($"{Prefix}/releases/1.0.0/daemon/libe_sqlite3.dylib").Is(PathKind.File, "root", "wheel", 755));
        Assert.True(Stat($"{Prefix}/releases/1.0.0/daemon/appsettings.json").Is(PathKind.File, "root", "wheel", 644));

        // The installer is run from the release folder and the documents are for reading: neither is installed.
        Assert.False(Directory.Exists(_sandbox.Real($"{Prefix}/releases/1.0.0/installer")));
        Assert.False(File.Exists(_sandbox.Real($"{Prefix}/releases/1.0.0/README.md")));
        Assert.Equal(["cli", "daemon", "dashboard", "manifest.json", "web"], _sandbox.System.ListDirectory($"{Prefix}/releases/1.0.0"));
        Assert.False(Directory.Exists(_sandbox.Real($"{Prefix}/releases/1.0.0.installing")));
    }

    // SECURITY INVARIANT: root never runs the engine from where it was found.
    [Fact]
    public void The_engine_that_is_running_is_found_and_a_root_owned_copy_of_its_binary_is_installed()
    {
        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);

        var record = _sandbox.Record();
        var link = Stat($"{Prefix}/engine/current").LinkTarget;

        Assert.Equal("versions/" + record.EngineVersionDirectory, link);
        Assert.Equal(16, record.EngineVersionDirectory.Length);
        Assert.StartsWith(record.EngineVersionDirectory, record.EngineSha256, StringComparison.Ordinal);
        Assert.Equal(File.ReadAllBytes(_sandbox.EngineBinary), File.ReadAllBytes(_sandbox.Real($"{Prefix}/engine/current/mihomo")));
        Assert.True(Stat($"{Prefix}/engine/{link}/mihomo").Is(PathKind.File, "root", "wheel", 755));

        // Nobody said where the engine was: the installer saw a process named "mihomo" started with "-d .".
        Assert.Equal(_sandbox.EngineBinary, record.AdoptedEngineProgram);
        Assert.Equal(_sandbox.EngineHome, record.AdoptedEngineHome);
        Assert.Equal(["-d", "."], record.AdoptedEngineArguments);
    }

    [Fact]
    public void The_configuration_is_adopted_with_its_controller_closed_and_the_original_is_untouched()
    {
        var original = File.ReadAllBytes(Path.Combine(_sandbox.EngineHome, "config.yaml"));

        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);

        var adopted = _sandbox.ReadInstalled($"{Prefix}/config/engine/config.yaml");
        Assert.Equal(ControllerLockdown.Apply(ControllerLockdownTests.Configuration).Text, adopted);
        Assert.False(ControllerLockdown.OpensController(adopted));
        Assert.Equal(original, File.ReadAllBytes(Path.Combine(_sandbox.EngineHome, "config.yaml")));

        Assert.Contains("Switched off in the adopted copy (the original file is untouched):", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("external-controller: 127.0.0.1:9090", _sandbox.Said, StringComparison.Ordinal);
        Assert.Equal("127.0.0.1:9090", _sandbox.Record().FormerTcpController);
    }

    // A manifest that is damaged, or is some other file under that name, is refused in words like any folder
    // that does not match. The release verification met an installer that answered one with a stack trace.
    [Theory]
    [InlineData("{$not a manifest")]
    [InlineData("")]
    [InlineData("null")]
    [InlineData("""{"Version":"1.0.0"}""")]
    [InlineData("""{"Files":[]}""")]
    [InlineData("[1, 2, 3]")]
    public void A_manifest_that_cannot_be_read_as_one_is_refused_in_words(string content)
    {
        File.WriteAllText(Path.Combine(_sandbox.Bundle, "manifest.json"), content);

        Assert.False(Stage.Plan(_sandbox.NewRun()), _sandbox.Said);
        Assert.Contains("manifest.json cannot be read as a manifest.", _sandbox.Said, StringComparison.Ordinal);
        Assert.False(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);
        Assert.False(Directory.Exists(_sandbox.Real($"{Prefix}/releases")));
    }

    [Fact]
    public void A_folder_with_no_manifest_is_refused_in_words()
    {
        File.Delete(Path.Combine(_sandbox.Bundle, "manifest.json"));

        Assert.False(Stage.Plan(_sandbox.NewRun()), _sandbox.Said);
        Assert.Contains("There is no release to install in", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("No manifest.json.", _sandbox.Said, StringComparison.Ordinal);
    }

    // The engine that is adopted is running when the installation is staged, and it holds what it remembers
    // locked for itself. The release verification met this the first time it staged beside a running engine:
    // staging stopped, saying the file was in use. Every earlier trial had staged with no engine running. The
    // file is not read around its lock; it is left for the takeover, which copies it once the engine has stopped.
    [Fact]
    public void Memory_that_the_running_engine_holds_is_left_for_the_takeover()
    {
        using (new FileStream(Path.Combine(_sandbox.EngineHome, "cache.db"), FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);
        }

        Assert.Contains("The running engine holds its cache.db", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("It is copied at the takeover", _sandbox.Said, StringComparison.Ordinal);
        Assert.False(File.Exists(_sandbox.Real($"{Prefix}/engine-home/cache.db")));

        // Everything else came along, and nothing is left for a second run to do because of it.
        Assert.Equal("<html>engine ui</html>", _sandbox.ReadInstalled($"{Prefix}/engine-home/ui/index.html"));
        Assert.True(Stage.Plan(_sandbox.NewRun()), _sandbox.Said);
        Assert.DoesNotContain("BLOCKED", _sandbox.Said, StringComparison.Ordinal);
    }

    [Fact]
    public void The_engines_memory_and_the_engine_ui_files_come_along()
    {
        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);

        Assert.Equal("selections-when-staged", _sandbox.ReadInstalled($"{Prefix}/engine-home/cache.db"));
        Assert.Equal("<html>engine ui</html>", _sandbox.ReadInstalled($"{Prefix}/engine-home/ui/index.html"));
        Assert.Equal("engineUi();", _sandbox.ReadInstalled($"{Prefix}/engine-home/ui/assets/app.js"));
        Assert.True(Stat($"{Prefix}/engine-home/ui/assets").Is(PathKind.Directory, "root", "wheel", 700));
    }

    [Fact]
    public void The_running_engine_is_asked_once_for_its_settings_using_the_secret_it_demanded()
    {
        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);

        Assert.Equal(["configs at 127.0.0.1:9090 with secret old-secret"], _sandbox.Controller.Asked);

        var baseline = _sandbox.ReadInstalled($"{Prefix}/state/baseline.json");
        Assert.Contains("\"mixed-port\": \"7890\"", baseline, StringComparison.Ordinal);
        Assert.Contains("\"tun.enable\": \"true\"", baseline, StringComparison.Ordinal);
        Assert.DoesNotContain("utun8", baseline, StringComparison.Ordinal);
    }

    // SECURITY INVARIANT: the old controller's secret is used once and kept only in the adopted configuration, root's alone.
    [Fact]
    public void The_old_secret_is_neither_printed_nor_written_anywhere_but_the_adopted_configuration()
    {
        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);

        Assert.DoesNotContain(Sandbox.OldSecret, _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("secret: [not shown]", _sandbox.Said, StringComparison.Ordinal);

        var holders = _sandbox.InstalledFiles().Where(file => File.ReadAllText(_sandbox.Root + file).Contains(Sandbox.OldSecret, StringComparison.Ordinal));
        Assert.Equal([$"{Prefix}/config/engine/config.yaml"], holders);
    }

    [Fact]
    public void The_jobs_point_at_what_was_installed_and_the_daemon_watches_where_the_controller_used_to_be()
    {
        _sandbox.System.Reopen();
        File.WriteAllText(
            Path.Combine(_sandbox.EngineHome, "config.yaml"),
            ControllerLockdownTests.Configuration.Replace("127.0.0.1:9090", "0.0.0.0:9097", StringComparison.Ordinal));

        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);

        var engine = _sandbox.ReadInstalled("/Library/LaunchDaemons/local.switchboard.engine.plist");
        var daemon = _sandbox.ReadInstalled("/Library/LaunchDaemons/local.switchboard.daemon.plist");
        Assert.Contains($"<string>{Prefix}/engine/current/mihomo</string>", engine, StringComparison.Ordinal);
        Assert.Contains($"<string>{Prefix}/run/engine/mihomo.sock</string>", engine, StringComparison.Ordinal);
        Assert.Contains($"<string>{Prefix}/current/daemon/SwitchBoard.Daemon</string>", daemon, StringComparison.Ordinal);
        Assert.DoesNotContain("DOTNET_ROOT", daemon, StringComparison.Ordinal);
        Assert.Contains("<string>http://127.0.0.1:9097</string>", daemon, StringComparison.Ordinal);

        var web = _sandbox.ReadInstalled("/Library/LaunchDaemons/local.switchboard.web.plist");
        Assert.Contains($"<string>{Prefix}/current/web/SwitchBoard.WebGateway</string>", web, StringComparison.Ordinal);
        Assert.Contains($"<string>{Prefix}/current/dashboard</string>", web, StringComparison.Ordinal);
        Assert.Contains("<string>_switchboard_web</string>", web, StringComparison.Ordinal);
        Assert.Equal("0.0.0.0:9097", _sandbox.Record().FormerTcpController);
    }

    [Fact]
    public void Staging_creates_the_two_accounts_and_does_nothing_else_to_the_running_system()
    {
        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);

        Assert.Equal(
            [
                "create group _switchboard 333", "create role account _switchboard 333",
                "create group _switchboard_web 334", "create role account _switchboard_web 334",
            ],
            _sandbox.System.Actions);
        Assert.Empty(_sandbox.System.LoadedJobs);
        Assert.Contains(Sandbox.OldEngineProcess, _sandbox.System.Alive);
        Assert.Null(_sandbox.Record().CutOverAt);
        Assert.Equal(_sandbox.Time.GetUtcNow(), _sandbox.Record().StagedAt);
    }

    [Fact]
    public void Staging_again_finds_everything_in_place_and_changes_nothing()
    {
        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);
        var written = _sandbox.InstalledFiles().ToDictionary(file => file, file => File.GetLastWriteTimeUtc(_sandbox.Root + file));
        var actions = _sandbox.System.Actions.Count;
        var asked = _sandbox.Controller.Asked.Count;

        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);

        Assert.DoesNotContain("change ", _sandbox.Said, StringComparison.Ordinal);
        Assert.DoesNotContain("BLOCKED", _sandbox.Said, StringComparison.Ordinal);
        Assert.Equal(actions, _sandbox.System.Actions.Count);
        Assert.Equal(asked, _sandbox.Controller.Asked.Count);
        Assert.Equal(written, _sandbox.InstalledFiles().ToDictionary(file => file, file => File.GetLastWriteTimeUtc(_sandbox.Root + file)));
    }

    [Fact]
    public void An_engine_that_is_not_running_can_be_named_instead()
    {
        _sandbox.System.ProcessListing = "1 /sbin/launchd\n";
        _sandbox.Settings = _sandbox.Settings with { EngineBinary = _sandbox.EngineBinary, EngineHome = _sandbox.EngineHome };

        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);

        Assert.Equal(_sandbox.EngineHome, _sandbox.Record().AdoptedEngineHome);
        Assert.Empty(_sandbox.Record().AdoptedEngineArguments);
    }

    [Fact]
    public void Without_a_running_or_named_engine_nothing_of_it_is_installed()
    {
        _sandbox.System.ProcessListing = "1 /sbin/launchd\n";

        Assert.False(Stage.Apply(_sandbox.NewRun()));

        Assert.Contains("No engine is running and none was named. Pass --engine-binary.", _sandbox.Said, StringComparison.Ordinal);
        Assert.False(File.Exists(_sandbox.Real("/Library/LaunchDaemons/local.switchboard.engine.plist")));
    }

    [Fact]
    public void Two_running_engines_are_not_guessed_between()
    {
        _sandbox.System.ProcessListing += "90001 /opt/other/mihomo -d /opt/other/home\n";

        Assert.False(Stage.Plan(_sandbox.NewRun()));

        Assert.Contains("More than one engine is running.", _sandbox.Said, StringComparison.Ordinal);
    }

    [Fact]
    public void SwitchBoards_own_engine_is_never_mistaken_for_one_to_adopt()
    {
        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);
        _sandbox.System.ProcessListing = $"501 {_sandbox.Real($"{Prefix}/engine/current/mihomo")} -d {_sandbox.Real($"{Prefix}/engine-home")} -f x\n";

        var context = _sandbox.NewRun();

        Assert.Empty(context.RunningEngines);
        Assert.True(Stage.Plan(context), _sandbox.Said);
    }

    // SECURITY INVARIANT: a bundle is installed only if it is exactly what its manifest says.
    [Theory]
    [InlineData("daemon/SwitchBoard.Daemon", "does not match its recorded hash")]
    [InlineData("daemon/planted.dylib", "present but not in the manifest")]
    public void A_bundle_that_is_not_what_its_manifest_says_is_not_installed(string file, string problem)
    {
        File.WriteAllText(Path.Combine(_sandbox.Bundle, file), "not what was built");

        Assert.False(Stage.Apply(_sandbox.NewRun()));

        Assert.Contains(problem, _sandbox.Said, StringComparison.Ordinal);
        Assert.False(Directory.Exists(_sandbox.Real(Prefix)));
        Assert.Empty(_sandbox.System.Actions);
    }

    [Fact]
    public void Finder_metadata_in_an_unpacked_bundle_does_not_block_and_is_not_installed()
    {
        File.WriteAllText(Path.Combine(_sandbox.Bundle, ".DS_Store"), "finder");
        File.WriteAllText(Path.Combine(_sandbox.Bundle, "daemon", ".DS_Store"), "finder");

        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);

        Assert.DoesNotContain(_sandbox.InstalledFiles(), file => file.EndsWith(".DS_Store", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("web/SwitchBoard.WebGateway")]
    [InlineData("dashboard/index.html")]
    [InlineData("daemon/SwitchBoard.Daemon")]
    public void A_bundle_that_lacks_a_program_one_of_the_jobs_would_run_is_not_installed(string missing)
    {
        File.Delete(Path.Combine(_sandbox.Bundle, missing));
        File.WriteAllBytes(
            Path.Combine(_sandbox.Bundle, "manifest.json"),
            SwitchBoard.Installer.Release.ReleaseManifest.Describe("1.0.0", _sandbox.Bundle, Sandbox.IsExecutable).ToJson());

        Assert.False(Stage.Apply(_sandbox.NewRun()));

        Assert.Contains($"The release is incomplete. It lacks: {missing}.", _sandbox.Said, StringComparison.Ordinal);
        Assert.False(Directory.Exists(_sandbox.Real(Prefix)));
    }

    // The first run of the installer on a real machine stopped here: the configuration it met wrote its rules
    // in the first column, and each rule was refused as a setting that could not be read.
    [Fact]
    public void A_configuration_whose_lists_start_in_the_first_column_is_planned_and_staged_like_any_other()
    {
        File.WriteAllText(Path.Combine(_sandbox.EngineHome, "config.yaml"), LockdownLayoutTests.ListsInTheFirstColumn);

        Assert.True(Stage.Plan(_sandbox.NewRun()), _sandbox.Said);
        Assert.DoesNotContain("BLOCKED", _sandbox.Said, StringComparison.Ordinal);
        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);

        var adopted = _sandbox.ReadInstalled($"{Prefix}/config/engine/config.yaml");
        Assert.Equal(LockdownLayoutTests.ListsInTheFirstColumn, adopted.Replace(ControllerLockdown.Marker, string.Empty, StringComparison.Ordinal));
        Assert.False(ControllerLockdown.OpensController(adopted));
        Assert.Equal("127.0.0.1:9090", _sandbox.Record().FormerTcpController);
    }

    [Fact]
    public void A_configuration_whose_controller_cannot_be_closed_safely_stops_the_plan()
    {
        File.WriteAllText(Path.Combine(_sandbox.EngineHome, "config.yaml"), "  mixed-port: 7890\n  external-controller: 127.0.0.1:9090\n");

        Assert.False(Stage.Plan(_sandbox.NewRun()));

        Assert.Contains("cannot be adopted as it is. The configuration's top level is indented.", _sandbox.Said, StringComparison.Ordinal);
    }

    // SECURITY INVARIANT: an adopted configuration is checked every time, not trusted because it was closed once.
    [Fact]
    public void An_adopted_configuration_that_opens_a_controller_again_blocks_everything_after_it()
    {
        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);
        File.AppendAllText(_sandbox.Real($"{Prefix}/config/engine/config.yaml"), "external-controller: 0.0.0.0:9090\n");

        Assert.False(Stage.Apply(_sandbox.NewRun()));

        Assert.Contains("opens a controller of its own. SwitchBoard owns that setting", _sandbox.Said, StringComparison.Ordinal);
    }

    [Fact]
    public void A_configuration_the_engine_rejects_is_never_given_a_job()
    {
        File.AppendAllText(Path.Combine(_sandbox.EngineHome, "config.yaml"), "reject-me: true\n");

        Assert.False(Stage.Apply(_sandbox.NewRun()));

        Assert.Contains("The engine rejects the adopted configuration:", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("proxy 3: missing server", _sandbox.Said, StringComparison.Ordinal);
        Assert.False(File.Exists(_sandbox.Real("/Library/LaunchDaemons/local.switchboard.engine.plist")));
        Assert.False(File.Exists(_sandbox.Real($"{Prefix}/state/install.json")));
    }

    [Fact]
    public void An_installed_release_that_differs_from_a_bundle_of_the_same_version_is_not_overwritten()
    {
        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);
        File.WriteAllText(_sandbox.Real($"{Prefix}/releases/1.0.0/daemon/SwitchBoard.Daemon"), "changed after installation");

        Assert.False(Stage.Apply(_sandbox.NewRun()));

        Assert.Contains("already exists and differs from this release at daemon/SwitchBoard.Daemon", _sandbox.Said, StringComparison.Ordinal);
        Assert.Equal("changed after installation", _sandbox.ReadInstalled($"{Prefix}/releases/1.0.0/daemon/SwitchBoard.Daemon"));
    }

    [Fact]
    public void Half_an_account_is_not_completed_by_guessing()
    {
        _sandbox.System.Accounts.Add("group:_switchboard");

        Assert.False(Stage.Apply(_sandbox.NewRun()));

        Assert.Contains("Only one of the group and the user named _switchboard exists.", _sandbox.Said, StringComparison.Ordinal);
        Assert.False(Directory.Exists(_sandbox.Real(Prefix)));
    }

    // Every program of a release has the .NET runtime inside its own file. So nothing is asked of a runtime on
    // the Mac, none is looked for, and no step or line of a plan speaks of one.
    [Fact]
    public void Staging_asks_for_no_runtime_and_says_nothing_of_one()
    {
        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);

        Assert.DoesNotContain("runtime", _sandbox.Said, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("dotnet", _sandbox.Said, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Settings_that_are_not_plain_block_before_anything_is_written()
    {
        _sandbox.Settings = _sandbox.Settings with { LabelPrefix = "local.switchboard</string>" };

        Assert.False(Stage.Apply(_sandbox.NewRun()));

        Assert.Contains("must be dot-separated words", _sandbox.Said, StringComparison.Ordinal);
        Assert.Empty(Directory.EnumerateFileSystemEntries(_sandbox.Root));
    }

    [Fact]
    public void When_the_running_engine_does_not_answer_staging_goes_on_without_a_baseline_and_says_so()
    {
        _sandbox.Controller.OldEngine = null;

        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);

        Assert.Contains("The running engine did not answer at 127.0.0.1:9090. No baseline was recorded.", _sandbox.Said, StringComparison.Ordinal);
        Assert.False(File.Exists(_sandbox.Real($"{Prefix}/state/baseline.json")));
        Assert.True(File.Exists(_sandbox.Real($"{Prefix}/state/install.json")));
    }

    [Fact]
    public void A_baseline_missed_the_first_time_is_recorded_by_a_later_run_from_the_adopted_file_alone()
    {
        _sandbox.Controller.OldEngine = null;
        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);
        _sandbox.Controller.OldEngine = Sandbox.Report(Sandbox.EngineReport);

        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);

        // The secret is gone by now; the address was read back from the line that was switched off.
        Assert.Equal("configs at 127.0.0.1:9090 with no secret", _sandbox.Controller.Asked[^1]);
        Assert.True(File.Exists(_sandbox.Real($"{Prefix}/state/baseline.json")));
    }

    [Fact]
    public void A_new_version_is_installed_beside_the_old_one_and_remembers_it()
    {
        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);
        _sandbox.WriteBundle("1.1.0");

        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);

        Assert.Equal("releases/1.1.0", Stat($"{Prefix}/current").LinkTarget);
        Assert.Equal("daemon 1.0.0", _sandbox.ReadInstalled($"{Prefix}/releases/1.0.0/daemon/SwitchBoard.Daemon"));
        Assert.Equal("daemon 1.1.0", _sandbox.ReadInstalled($"{Prefix}/current/daemon/SwitchBoard.Daemon"));
        Assert.Equal(("1.1.0", "1.0.0"), (_sandbox.Record().Version, _sandbox.Record().PreviousVersion));
    }
}
