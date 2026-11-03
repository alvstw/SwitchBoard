using System.CommandLine;
using System.Text.RegularExpressions;
using SwitchBoard.Installer.Engine;
using SwitchBoard.Installer.Operations;

namespace SwitchBoard.Installer.Tests;

/// <summary>
/// The documents that ship in a release are what a first-time user follows with root's authority. These tests
/// tie what they say to what the installer really does, so that the two cannot drift apart unnoticed.
/// </summary>
public sealed partial class ReleaseDocumentTests : IDisposable
{
    private static readonly string[] Names = ["README.md", "INSTALL.md", "HOW-IT-WORKS.md", "OPERATING.md", "WHAT-THE-INSTALLER-DOES.md", "RELEASE-NOTES.md"];

    private static readonly string Directory = Path.Combine(RepositoryRoot(), "release", "documents");

    private readonly Sandbox _sandbox = new();

    public void Dispose() => _sandbox.Dispose();

    private static string Read(string name) => File.ReadAllText(Path.Combine(Directory, name));

    private static string Everything => string.Join('\n', Names.Select(Read));

    private static string RepositoryRoot()
    {
        var directory = AppContext.BaseDirectory;
        while (!File.Exists(Path.Combine(directory, "SwitchBoard.slnx")))
        {
            directory = Path.GetDirectoryName(directory) ?? throw new InvalidOperationException("The repository root was not found.");
        }

        return directory;
    }

    private static string Prose(string name) => Regex.Replace(Read(name), @"\s+", " ");

    [Fact]
    public void Audit_rollback_uses_the_retained_verifier_with_installed_settings_and_a_trusted_working_directory()
    {
        var text = Read("OPERATING.md");
        Assert.Contains("""
            cd / || exit 1
            /usr/bin/sudo -k -u _switchboard \
              DOTNET_EnableDiagnostics=0 \
              Storage__DataDirectory="$P/data" \
              Mihomo__Controller="unix:$P/run/engine/mihomo.sock" \
              SWITCHBOARD_CLI_STARTUP=InstalledStore \
              "$P/releases/@VERSION@/cli/switchboard" platform audit verify
            """, text, StringComparison.Ordinal);
        var prose = Prose("OPERATING.md");
        Assert.Contains("handler reads the chain and keeps no integrity observation", prose, StringComparison.Ordinal);
        Assert.Contains("this command is not generally read-only", prose, StringComparison.Ordinal);
        Assert.Contains("does not repair or clear beta.4's warning", prose, StringComparison.Ordinal);
        Assert.Contains("Do not apply the EF Down migration after v2 writes", prose, StringComparison.Ordinal);
        Assert.Contains("Do not replace the current database with an older snapshot", prose, StringComparison.Ordinal);
    }

    [Fact]
    public void A_refused_purge_keeps_the_data_after_removing_the_jobs_and_the_command_as_documented()
    {
        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);
        foreach (var definition in new[] { _sandbox.Layout.EnginePlist, _sandbox.Layout.DaemonPlist, _sandbox.Layout.WebPlist })
        {
            Assert.True(_sandbox.System.BootstrapJob(definition).Succeeded);
        }

        _sandbox.System.ProcessesByAccount[_sandbox.Settings.ServiceAccount] = [87399];
        var quick = new CutoverPatience(TimeSpan.FromMilliseconds(10), TimeSpan.FromMilliseconds(10), TimeSpan.FromMilliseconds(1));
        Assert.False(Maintenance.Uninstall(_sandbox.NewRun(), purge: true, quick));
        Assert.Empty(_sandbox.System.LoadedJobs);
        Assert.All(new[] { _sandbox.Layout.EnginePlist, _sandbox.Layout.DaemonPlist, _sandbox.Layout.WebPlist, _sandbox.Layout.Wrapper },
            path => Assert.False(_sandbox.System.Stat(path).Exists));
        Assert.True(_sandbox.System.Stat(_sandbox.Layout.EngineConfig).Exists);
        Assert.True(_sandbox.System.UserExists(_sandbox.Settings.ServiceAccount));
        Assert.True(_sandbox.System.UserExists(_sandbox.Settings.WebAccount));
        Assert.Contains("After unloading the three jobs and removing their definitions and the command", Prose("WHAT-THE-INSTALLER-DOES.md"), StringComparison.Ordinal);
        Assert.Contains("already unloaded the three jobs and removed their definitions and the command", Prose("OPERATING.md"), StringComparison.Ordinal);
        Assert.All(new[] { "OPERATING.md", "WHAT-THE-INSTALLER-DOES.md" }, name =>
            Assert.Contains("keeps the remaining data, configuration, releases, keys and certificates, logs, and both accounts", Prose(name), StringComparison.Ordinal));
    }

    [Fact]
    public void Undoing_staging_leaves_the_hand_started_engine_running_as_documented()
    {
        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);
        Assert.True(Maintenance.Uninstall(_sandbox.NewRun(), purge: false), _sandbox.Said);
        Assert.Contains(Sandbox.OldEngineProcess, _sandbox.System.Alive);
        Assert.All(new[] { "INSTALL.md", "OPERATING.md" }, name =>
            Assert.Contains("If you stopped at staging, your hand-started engine is still running; if the takeover stopped it", Prose(name), StringComparison.Ordinal));
        Assert.Contains("`cutover` interrupts your network, and so does `uninstall` after the takeover", Prose("WHAT-THE-INSTALLER-DOES.md"), StringComparison.Ordinal);
        Assert.DoesNotContain("start programs", Read("HOW-IT-WORKS.md"), StringComparison.Ordinal);
    }

    [Fact]
    public void The_controller_boundary_and_recovery_promises_name_what_is_enforced()
    {
        Assert.Contains("any other address stops staging before anything is written or sent", Prose("WHAT-THE-INSTALLER-DOES.md"), StringComparison.Ordinal);
        Assert.Contains("one that this Mac's interfaces hold at that moment", Prose("WHAT-THE-INSTALLER-DOES.md"), StringComparison.Ordinal);
        Assert.Contains("while adopting a configuration", Prose("WHAT-THE-INSTALLER-DOES.md"), StringComparison.Ordinal);
        Assert.Contains("If a configuration is being adopted, `external-controller`", Prose("WHAT-THE-INSTALLER-DOES.md"), StringComparison.Ordinal);
        Assert.Contains("loads again every job the upgrade unloaded, from its earlier definition", Prose("WHAT-THE-INSTALLER-DOES.md"), StringComparison.Ordinal);
        Assert.Contains("loading again every job it unloaded from its earlier definition", Prose("OPERATING.md"), StringComparison.Ordinal);
        Assert.All(new[] { "WHAT-THE-INSTALLER-DOES.md", "OPERATING.md" }, name =>
            Assert.Contains("It says if launchd cannot start a job on the earlier release", Prose(name), StringComparison.Ordinal));
    }

    [Fact]
    public void The_first_trust_instruction_in_each_document_says_which_browser_accepts_it()
    {
        Assert.All(new[] { "INSTALL.md", "OPERATING.md", "WHAT-THE-INSTALLER-DOES.md" }, name =>
        {
            var text = Prose(name);
            var trustAt = text.IndexOf(Layout.TrustWord, StringComparison.Ordinal);
            Assert.True(trustAt >= 0);
            var instruction = text[trustAt..Math.Min(text.Length, trustAt + 600)];
            Assert.Contains("Safari then accepts", instruction, StringComparison.Ordinal);
            Assert.Contains("Chrome keeps its warning because it does not read a trust limited to one name", instruction, StringComparison.Ordinal);
        });
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Staging_repairs_a_generated_definition_but_refuses_a_changed_or_missing_release_file_as_documented(bool missing)
    {
        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);
        File.AppendAllText(_sandbox.Real(_sandbox.Layout.DaemonPlist), "<!-- changed -->");
        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);
        var file = _sandbox.Real(Path.Combine(_sandbox.Layout.ReleaseDirectory("1.0.0"), Layout.DaemonProgram));
        if (missing)
        {
            File.Delete(file);
        }
        else
        {
            File.AppendAllText(file, "changed");
        }

        Assert.False(Stage.Apply(_sandbox.NewRun()));
        Assert.Contains("already exists and differs from this release", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("A release's own files that are missing or changed are refused", Prose("OPERATING.md"), StringComparison.Ordinal);

        // Follow the documented way back with made-up files only.
        Assert.True(Maintenance.Uninstall(_sandbox.NewRun(), purge: false), _sandbox.Said);
        _sandbox.System.Delete(_sandbox.Layout.ReleaseDirectory("1.0.0"));
        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);
    }

    [Fact]
    public async Task Plan_and_verify_run_the_copied_engines_check_as_documented()
    {
        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);
        _sandbox.System.Ran.Clear();
        Assert.True(Stage.Plan(_sandbox.NewRun()), _sandbox.Said);
        Assert.Contains(_sandbox.Real(_sandbox.Layout.EngineBinary), _sandbox.System.Ran);
        _sandbox.System.Ran.Clear();
        Assert.False(await Maintenance.VerifyAsync(_sandbox.NewRun(), CancellationToken.None));
        Assert.Contains(_sandbox.Real(_sandbox.Layout.EngineBinary), _sandbox.System.Ran);
        Assert.All(new[] { "INSTALL.md", "WHAT-THE-INSTALLER-DOES.md" }, name =>
        {
            Assert.Contains("nothing of the installation", Prose(name), StringComparison.Ordinal);
            Assert.Contains("can fetch a data file the configuration names if it is missing", Prose(name), StringComparison.Ordinal);
        });
    }

    [Fact]
    public void The_commented_controller_secret_is_kept_only_in_roots_copy_as_documented()
    {
        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);
        Assert.Contains(ControllerLockdown.Marker + File.ReadAllLines(Path.Combine(_sandbox.EngineHome, "config.yaml")).Single(line => line.StartsWith("secret:", StringComparison.Ordinal)), _sandbox.ReadInstalled(_sandbox.Layout.EngineConfig), StringComparison.Ordinal);
        Assert.True(_sandbox.System.Stat(_sandbox.Layout.EngineConfig).Is(Hosting.PathKind.File, "root", "wheel", 600));
        Assert.DoesNotContain(Sandbox.OldSecret, _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("original line is kept as a comment in the copied configuration, readable only by root", Prose("WHAT-THE-INSTALLER-DOES.md"), StringComparison.Ordinal);
        Assert.Contains("secret is never shown or logged", Prose("WHAT-THE-INSTALLER-DOES.md"), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("ui", true)]
    [InlineData("/ui", false)]
    [InlineData("../ui", false)]
    [InlineData("./ui", false)]
    [InlineData("ui//assets", false)]
    public void Only_a_plain_relative_engine_ui_directory_is_copied_as_documented(string directory, bool copied)
    {
        File.WriteAllText(Path.Combine(_sandbox.EngineHome, "config.yaml"),
            ControllerLockdownTests.Configuration.Replace("external-ui: ui", $"external-ui: '{directory}'", StringComparison.Ordinal));
        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);
        Assert.Equal(copied, _sandbox.System.Stat(Path.Combine(_sandbox.Layout.EngineHome, "ui", "index.html")).Exists);
        Assert.Contains("A full path or one that leaves that home is not copied", Prose("HOW-IT-WORKS.md"), StringComparison.Ordinal);
        Assert.Contains("no empty, `.` or `..` part", Prose("HOW-IT-WORKS.md"), StringComparison.Ordinal);
    }

    [Fact]
    public void The_audit_promises_distinguish_commands_from_requests_and_a_trim_from_a_hard_limit()
    {
        var how = Prose("HOW-IT-WORKS.md");
        Assert.Contains("Once the request becomes a command", how, StringComparison.Ordinal);
        Assert.Contains("Every request that becomes a command is recorded", how, StringComparison.Ordinal);
        Assert.Equal(2, Regex.Matches(how, "no token or too little permission is counted in the log of refusals, not in the trail").Count);
        Assert.Contains($"a new database only when the upgrade replaces the store of {Layout.OldestUpgradable}", how, StringComparison.Ordinal);
        Assert.Contains("an upgrade that keeps the same store keeps the earlier entries too", how, StringComparison.Ordinal);
        Assert.All(new[] { "HOW-IT-WORKS.md", "OPERATING.md" }, name =>
        {
            Assert.Contains("newest 100,000 entries within the last year", Prose(name), StringComparison.Ordinal);
            Assert.Contains("can exceed that count between trims", Prose(name), StringComparison.Ordinal);
            Assert.DoesNotContain("at most", Prose(name)[Prose(name).IndexOf("newest 100,000", StringComparison.Ordinal)..].Split('.')[0], StringComparison.Ordinal);
        });
    }

    [Fact]
    public void The_log_instructions_name_the_installed_directories_and_the_actual_defaults()
    {
        var layout = _sandbox.Layout;
        var operating = Read("OPERATING.md");
        Assert.Contains($"tail -f {layout.EngineLog}", operating, StringComparison.Ordinal);
        Assert.Contains($"tail -f {layout.DaemonLogDirectory}/daemon.log", operating, StringComparison.Ordinal);
        Assert.Contains($"tail -f {layout.WebLogDirectory}/web.log", operating, StringComparison.Ordinal);
        Assert.Contains("startup output goes to `/Library/Logs/SwitchBoard/daemon.log` and `web.log`", Prose("OPERATING.md"), StringComparison.Ordinal);
        Assert.DoesNotContain("Logs are not rotated", operating, StringComparison.Ordinal);
        Assert.Contains($"{layout.DaemonLogDirectory}/daemon.log", Read("HOW-IT-WORKS.md"), StringComparison.Ordinal);
        Assert.Contains($"{layout.WebLogDirectory}/web.log", Read("HOW-IT-WORKS.md"), StringComparison.Ordinal);

        static int Number(string path, string name) => int.Parse(Regex.Match(File.ReadAllText(Path.Combine(RepositoryRoot(), path)), $@"const int {name} = (\d+);").Groups[1].Value, global::System.Globalization.CultureInfo.InvariantCulture);
        var daemon = "src/executables/SwitchBoard.Daemon/Hosting/DaemonOptions.cs";
        var web = "src/executables/SwitchBoard.WebGateway/Logging/LogLimits.cs";
        var megabytes = Number(daemon, "DefaultLogFileMegabytes");
        var files = Number(daemon, "DefaultLogFiles");
        var days = Number(daemon, "DefaultLogDays");
        Assert.Equal(megabytes, Number(web, "DefaultFileMegabytes"));
        Assert.Equal(files, Number(web, "DefaultFiles"));
        Assert.Equal(days, Number(web, "DefaultDays"));
        Assert.Contains($"roll their own log at {megabytes} MiB, keep {files switch { 5 => "five", _ => files.ToString(global::System.Globalization.CultureInfo.InvariantCulture) }} files, and remove rolled files older than {days} days", Prose("OPERATING.md"), StringComparison.Ordinal);
    }

    [Fact]
    public void The_upgrade_document_says_when_the_dashboard_certificate_changes_and_where_to_trust_it()
    {
        var text = Read("OPERATING.md");
        var upgrade = text[text.IndexOf("Every upgrade makes the daemon's key", StringComparison.Ordinal)..];
        Assert.Contains("thirty days or less", upgrade, StringComparison.Ordinal);
        Assert.Contains("Looking after it", upgrade, StringComparison.Ordinal);
        Assert.DoesNotContain("dashboard's certificate is kept across upgrades, so", upgrade, StringComparison.Ordinal);
    }

    [Fact]
    public void The_release_guides_say_what_has_run_only_against_stand_ins_and_what_a_hash_cannot_protect()
    {
        var guides = Path.Combine(RepositoryRoot(), "guides");
        var releases = File.ReadAllText(Path.Combine(guides, "releases.md"));
        var commands = File.ReadAllText(Path.Combine(guides, "commands.md"));
        Assert.Contains("on a tag, where it built and published", commands, StringComparison.Ordinal);
        Assert.DoesNotContain("not yet run", commands, StringComparison.Ordinal);
        Assert.Contains("has run only against stand-ins", releases, StringComparison.Ordinal);
        Assert.Contains("The rule covers tags only", releases, StringComparison.Ordinal);
        Assert.Contains("as a kept release", releases, StringComparison.Ordinal);
        Assert.Contains("same account", releases, StringComparison.Ordinal);
        Assert.Contains("before any hash is taken", releases, StringComparison.Ordinal);
        Assert.Contains("cancelled or killed", releases, StringComparison.Ordinal);
        Assert.Contains("Adding a step", releases, StringComparison.Ordinal);
    }

    [Fact]
    public void The_release_guides_require_publication_tag_protection_and_describe_offline_recording()
    {
        var guides = Path.Combine(RepositoryRoot(), "guides");
        var releases = File.ReadAllText(Path.Combine(guides, "releases.md"));
        var commands = File.ReadAllText(Path.Combine(guides, "commands.md"));
        Assert.Contains("must hold `refs/tags/v*` and", releases, StringComparison.Ordinal);
        Assert.Contains("`refs/tags/published/*` against updates and deletions", releases, StringComparison.Ordinal);
        Assert.Contains("tool does not check that the rule is there", releases, StringComparison.Ordinal);
        Assert.Contains("hold it to the", releases, StringComparison.Ordinal);
        Assert.Contains("Pushing the tag is the owner's to do", releases, StringComparison.Ordinal);
        Assert.Contains("-- record <published zip>", commands, StringComparison.Ordinal);
        Assert.Contains("Asks GitHub nothing and pushes nothing", commands, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("release/documents/OPERATING.md")]
    [InlineData("release/macos/README.md")]
    [InlineData("guides/rootful.md")]
    [InlineData("guides/security.md")]
    public void The_help_promise_names_each_exact_alias_and_the_first_terminator(string path)
    {
        var text = File.ReadAllText(Path.Combine(RepositoryRoot(), path));
        Assert.Contains("before the first `--`", text, StringComparison.Ordinal);
        Assert.All(new[] { "--help", "-h", "-?" }, alias => Assert.Contains($"`{alias}`", text, StringComparison.Ordinal));
    }

    [GeneratedRegex(@"(?<![\w-])--[a-z][a-z-]+")]
    private static partial Regex LongOption();

    [GeneratedRegex("@[A-Z_]+@")]
    private static partial Regex Placeholder();

    [GeneratedRegex(@"^(?<path>/.+?) (?:is|exists as) (?<owner>[a-z_]+:[a-z_]+) (?<mode>\d{3})")]
    private static partial Regex OwnedPath();

    [Fact]
    public void The_documents_are_exactly_these_and_each_is_named_in_the_first_one()
    {
        Assert.Equal(Names.Order(StringComparer.Ordinal), System.IO.Directory.EnumerateFiles(Directory, "*.md").Select(Path.GetFileName).Order(StringComparer.Ordinal));
        Assert.All(Names, name => Assert.Contains($"`{name}`", Read("README.md"), StringComparison.Ordinal));
    }

    // The notes are kept as the work is done: what is not yet released sits under a heading that the release
    // tool fills in with the version it is building. Every release that has been made keeps its own section.
    [Fact]
    public void The_release_notes_open_with_the_release_being_made_and_keep_every_one_before_it()
    {
        var notes = Read("RELEASE-NOTES.md");
        var headings = Regex.Matches(notes, "^## (.+)$", RegexOptions.Multiline).Select(match => match.Groups[1].Value.Trim()).ToList();

        Assert.Equal("@VERSION@", headings[0]);
        Assert.Equal(["0.2.1", "0.2.0", "0.1.0"], headings.Skip(1).TakeLast(3));

        // Newest first, and no version twice.
        var released = headings.Skip(1).Select(Version.Parse).ToList();
        Assert.Equal(released.OrderDescending(), released);
        Assert.Equal(released.Count, released.Distinct().Count());

        // The oldest release that can be upgraded is the one the installer names, here and in the operating guide.
        Assert.Contains($"Upgrading in place is supported from release {Layout.OldestUpgradable} onwards", notes, StringComparison.Ordinal);
        Assert.Contains($"Upgrading in place is supported from release {Layout.OldestUpgradable} onwards", Read("OPERATING.md"), StringComparison.Ordinal);
        Assert.Contains(Version.Parse(Layout.OldestUpgradable), released);

        // Every section says something, and every section but the first release says how to move to it.
        var sections = Regex.Split(notes, "^## .+$", RegexOptions.Multiline).Skip(1).ToList();
        Assert.All(sections, section => Assert.True(section.Trim().Length > 40, "A release has no notes."));
        Assert.All(sections.SkipLast(1), section => Assert.Contains("**Moving from ", section, StringComparison.Ordinal));
    }

    [Fact]
    public void The_only_words_left_to_fill_in_are_the_version_and_the_releases_name()
    {
        Assert.All(Placeholder().Matches(Everything), word => Assert.Contains(word.Value, new[] { "@VERSION@", "@RELEASE@" }));
        Assert.Contains("@VERSION@", Read("INSTALL.md"), StringComparison.Ordinal);
        Assert.Contains("@RELEASE@", Read("INSTALL.md"), StringComparison.Ordinal);
    }

    // The first release's documents kept the installer's command line in a shell variable and then used the
    // variable as the command. The default shell on a Mac does not split a variable into words, so not one of
    // the commands could be run as written. Every command is now written out in full.
    [Fact]
    public void No_command_is_kept_in_a_shell_variable()
    {
        Assert.DoesNotContain("$I", Everything, StringComparison.Ordinal);
        Assert.DoesNotMatch(@"(?m)^\w+=""sudo ", Everything);
        Assert.DoesNotMatch(@"(?m)^\$[A-Za-z]+ (plan|stage|cutover|verify|upgrade|rollback|uninstall|docs)\b", Everything);
        Assert.Contains($"sudo ./{Layout.InstallerProgram} plan", Read("INSTALL.md"), StringComparison.Ordinal);
    }

    // A release's programs carry no developer identity, so what macOS may do with them, and what to do then, has
    // to be in the guide the person installing it reads.
    [Fact]
    public void The_install_guide_says_how_to_make_macos_run_the_programs_and_in_which_order()
    {
        var guide = Read("INSTALL.md");

        Assert.Contains("## If macOS will not run it", guide, StringComparison.Ordinal);
        Assert.Contains("shasum -a 256 @RELEASE@.zip", guide, StringComparison.Ordinal);
        Assert.Contains("unzip @RELEASE@.zip", guide, StringComparison.Ordinal);
        Assert.Contains($"chmod +x {Layout.InstallerProgram}", guide, StringComparison.Ordinal);
        Assert.Contains("xattr -dr com.apple.quarantine .", guide, StringComparison.Ordinal);
        Assert.Contains($"codesign --verify --verbose {Layout.InstallerProgram}", guide, StringComparison.Ordinal);
        Assert.Contains("Background Items Added", guide, StringComparison.Ordinal);

        // Comparing the hash comes before unpacking, and before any advice to remove the mark.
        Assert.True(guide.IndexOf("shasum -a 256 @RELEASE@.zip", StringComparison.Ordinal) < guide.IndexOf("unzip @RELEASE@.zip", StringComparison.Ordinal));
        Assert.True(guide.IndexOf("shasum -a 256 @RELEASE@.zip", StringComparison.Ordinal) < guide.IndexOf("xattr -dr com.apple.quarantine", StringComparison.Ordinal));
        Assert.Contains("Do not turn Gatekeeper off", guide, StringComparison.Ordinal);
    }

    // The release is five parts, and the documents say which.
    [Fact]
    public void The_five_parts_of_a_release_are_named_where_a_reader_first_looks()
    {
        var first = Read("README.md");

        Assert.All(new[] { "`installer/`", "`daemon/`", "`cli/`", "`web/`", "`dashboard/`" }, part => Assert.Contains(part, first, StringComparison.Ordinal));
        Assert.All(
            new[] { Layout.InstallerProgram, Layout.DaemonProgram, Layout.CliProgram, Layout.WebProgram },
            program => Assert.Contains($"`{program}`", first, StringComparison.Ordinal));
    }

    [Fact]
    public void Every_command_of_the_installer_is_explained_and_no_other_is_invented()
    {
        var commands = InstallerCli.Create().Subcommands.Select(command => command.Name).ToList();
        var explained = Read("WHAT-THE-INSTALLER-DOES.md");

        Assert.Equal(["plan", "stage", "cutover", "verify", "upgrade", "rollback", "uninstall"], commands);
        Assert.All(commands, command => Assert.Contains($"| `{command}` |", explained, StringComparison.Ordinal));
        Assert.All(commands, command => Assert.Contains($"`{command}`", Read("INSTALL.md"), StringComparison.Ordinal));
    }

    [Fact]
    public void Every_option_they_mention_exists_and_every_option_of_the_installer_is_mentioned()
    {
        var installer = InstallerCli.Create();
        var allInstallerOptions = installer.Options.Concat(installer.Subcommands.SelectMany(command => command.Options))
            .Select(option => option.Name)
            .ToHashSet(StringComparer.Ordinal);
        var ofTheInstaller = allInstallerOptions.Except(["--help", "--version"]).ToHashSet(StringComparer.Ordinal);

        // Options of the other programs the documents show: the operator command, the bundle, and curl, which a
        // script names the daemon's certificate to.
        string[] ofOtherPrograms = ["--name", "--permission", "--expires-in-days", "--never-expires", "--certificate", "--version", "--verify", "--verbose", "--cacert"];

        // An option the installer had and has no more. The release notes say that it is gone, and no other
        // document names it: a document that still did would send its reader to an option that is refused.
        string[] gone = ["--dotnet-root"];

        var mentioned = LongOption().Matches(Everything).Select(match => match.Value).ToHashSet(StringComparer.Ordinal);

        Assert.Empty(mentioned.Except(allInstallerOptions).Except(ofOtherPrograms).Except(gone));
        Assert.Empty(gone.Intersect(ofTheInstaller));
        Assert.All(gone, option => Assert.All(Names.Where(name => name != "RELEASE-NOTES.md"), name => Assert.DoesNotContain(option, Read(name), StringComparison.Ordinal)));
        Assert.Empty(ofTheInstaller.Except(LongOption().Matches(Read("INSTALL.md")).Select(match => match.Value)).Except(["--bundle"]));
    }

    [Fact]
    public void The_defaults_they_name_are_the_installers_defaults()
    {
        var defaults = new InstallSettings();
        var layout = new Layout(defaults);
        var install = Read("INSTALL.md");

        Assert.Contains($"| `--prefix` | `{defaults.Prefix}` |", install, StringComparison.Ordinal);
        Assert.Contains($"| `--api-port` | `{defaults.ApiPort}` |", install, StringComparison.Ordinal);
        Assert.Contains($"| `--web-port` | `{defaults.WebPort}` |", install, StringComparison.Ordinal);
        Assert.Contains($"| `--engine-ui-port` | `{defaults.EngineUiPort}` |", install, StringComparison.Ordinal);
        Assert.Contains($"| `--service-account` | `{defaults.ServiceAccount}` |", install, StringComparison.Ordinal);
        Assert.Contains($"| `--web-account` | `{defaults.WebAccount}` |", install, StringComparison.Ordinal);
        Assert.Contains($"| `--label-prefix` | `{defaults.LabelPrefix}` |", install, StringComparison.Ordinal);

        Assert.All(
            new[] { layout.EnginePlist, layout.DaemonPlist, layout.WebPlist, layout.Wrapper },
            file => Assert.Contains($"| `{file}` | `root:wheel` |", Read("WHAT-THE-INSTALLER-DOES.md"), StringComparison.Ordinal));
        Assert.Contains($"https://switchboard.localhost:{defaults.WebPort}", Read("README.md"), StringComparison.Ordinal);
        Assert.Contains($"https://127.0.0.1:{defaults.ApiPort}", Read("README.md"), StringComparison.Ordinal);
        Assert.All(
            from document in new[] { "README.md", "INSTALL.md", "OPERATING.md", "HOW-IT-WORKS.md", "WHAT-THE-INSTALLER-DOES.md" }
            from port in new[] { defaults.ApiPort, defaults.WebPort }
            select (Document: document, Plain: $"http://127.0.0.1:{port}"),
            said => Assert.DoesNotContain(said.Plain, Read(said.Document), StringComparison.Ordinal));
        Assert.Contains($"CERT='{layout.DaemonCertificate}'", Read("OPERATING.md"), StringComparison.Ordinal);
        Assert.Contains($"system/{layout.EngineLabel}", Read("OPERATING.md"), StringComparison.Ordinal);
        Assert.Contains($"system/{layout.DaemonLabel}", Read("OPERATING.md"), StringComparison.Ordinal);
        Assert.Contains($"system/{layout.WebLabel}", Read("OPERATING.md"), StringComparison.Ordinal);
    }

    // The table of what is created, for whom, and with which permissions is checked against the steps
    // themselves: every directory and log file the installer makes is in it with the owner and mode it really gets.
    [Fact]
    public void Every_directory_and_log_the_installer_creates_is_listed_with_its_real_owner_and_mode()
    {
        var document = Read("WHAT-THE-INSTALLER-DOES.md");
        var prefix = new InstallSettings().Prefix;
        var created = Stage.Steps(_sandbox.NewRun())
            .Select(step => OwnedPath().Match(step.Title))
            .Where(match => match.Success)
            .ToList();

        Assert.Equal(24, created.Count);
        Assert.All(created, match =>
        {
            var path = match.Groups["path"].Value;
            var shown = path.StartsWith(prefix, StringComparison.Ordinal) ? "…" + path[prefix.Length..] : path;
            Assert.Contains($"| `{shown}` | `{match.Groups["owner"].Value}` | `{match.Groups["mode"].Value}` |", document, StringComparison.Ordinal);
        });
    }

    // SECURITY INVARIANT: who may read a key is what the user is told, for every file of the two identities:
    // the table is checked against what the installer makes them as.
    [Fact]
    public void Every_key_and_certificate_the_installer_makes_is_listed_with_its_real_owner_and_mode()
    {
        var document = Read("WHAT-THE-INSTALLER-DOES.md");
        var context = _sandbox.NewRun();
        var prefix = new InstallSettings().Prefix;
        string Shown(string path) => "…" + path[prefix.Length..];

        foreach (var identity in new[] { Steps.Identity.OfDaemon(context), Steps.Identity.OfDashboard(context) })
        {
            Assert.Contains($"| `{Shown(identity.Certificate)}` | `root:wheel` | `{Steps.Identity.CertificateMode}` |", document, StringComparison.Ordinal);
            Assert.Contains($"| `{Shown(identity.Key)}` | `root:{identity.Group}` | `{Steps.Identity.KeyMode}` |", document, StringComparison.Ordinal);
            if (identity.Previous is { } previous)
            {
                Assert.Contains($"| `{Shown(previous)}` | `root:wheel` | `{Steps.Identity.CertificateMode}` |", document, StringComparison.Ordinal);
            }

            // What the step itself is called says the same, so the plan and the document cannot differ.
            Assert.Contains($"{identity.Certificate} root:wheel 644, {identity.Key} root:{identity.Group} 640", new Steps.IdentityStep(identity).Title, StringComparison.Ordinal);
        }

        // What the document says of the two certificates is what their scopes are.
        Assert.Equal(["localhost"], Transport.CertificateScope.Daemon.Names);
        Assert.Equal(["127.0.0.1", "::1"], Transport.CertificateScope.Daemon.Addresses.Select(address => address.ToString()));
        Assert.Contains("for `localhost`, `127.0.0.1`, and `::1`", document, StringComparison.Ordinal);
        Assert.Equal(["switchboard.localhost"], Transport.CertificateScope.Dashboard.Names);
        Assert.Empty(Transport.CertificateScope.Dashboard.Addresses);
        Assert.Equal(365, Transport.CertificateScope.Dashboard.Lifetime.Days);
        Assert.Contains("for `switchboard.localhost` and no other name, for one year", document, StringComparison.Ordinal);
        Assert.Equal(30, Transport.CertificateScope.RenewedWithin.Days);
        Assert.Contains("A certificate that runs out within 30 days, or has run out, is not", document, StringComparison.Ordinal);
    }

    // The words an account runs for itself are the ones the installer prints, and the ones the documents give.
    [Fact]
    public void The_words_that_trust_and_untrust_the_dashboards_certificate_are_the_ones_the_installer_prints()
    {
        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);
        Assert.Contains($"      {Layout.TrustWord}\n", _sandbox.Said, StringComparison.Ordinal);
        Assert.True(Maintenance.Uninstall(_sandbox.NewRun(), purge: true), _sandbox.Said);
        Assert.Contains(Layout.UntrustWord, _sandbox.Said, StringComparison.Ordinal);

        Assert.All(new[] { "WHAT-THE-INSTALLER-DOES.md", "INSTALL.md", "OPERATING.md" }, name =>
        {
            Assert.Contains($"`{Layout.TrustWord}`", Read(name), StringComparison.Ordinal);
            Assert.Contains($"`{Layout.UntrustWord}`", Read(name), StringComparison.Ordinal);
        });
        Assert.Contains("It does not read or\nchange anyone's trust settings.", Read("WHAT-THE-INSTALLER-DOES.md"), StringComparison.Ordinal);
    }

    // SECURITY INVARIANT: the settings the installer switches off are the ones the user is told about, all of them.
    [Fact]
    public void Every_setting_the_installer_switches_off_is_named_and_none_that_it_leaves_alone()
    {
        var explained = Read("HOW-IT-WORKS.md");
        var listed = Regex.Matches(explained, @"^\| `(external-[a-z-]+|secret)` \|", RegexOptions.Multiline).Select(match => match.Groups[1].Value);

        Assert.Equal(ControllerLockdown.OwnedKeys.Order(StringComparer.Ordinal), listed.Order(StringComparer.Ordinal));
    }

    [Fact]
    public void What_the_documents_say_is_written_is_what_the_rendered_job_definitions_contain()
    {
        var engine = System.Text.Encoding.UTF8.GetString(Launchd.JobTemplates.EnginePlist(new InstallSettings()));

        // "Those are its only arguments, and it is given no environment variables."
        Assert.Contains("-ext-ctl-unix", Read("HOW-IT-WORKS.md"), StringComparison.Ordinal);
        Assert.Contains("<string>-ext-ctl-unix</string>", engine, StringComparison.Ordinal);
        Assert.DoesNotContain("<key>EnvironmentVariables</key>", engine, StringComparison.Ordinal);
        Assert.Contains("it is given no environment variables", Read("HOW-IT-WORKS.md"), StringComparison.Ordinal);
    }

    [Fact]
    public void The_marker_they_show_is_the_marker_the_installer_writes()
    {
        Assert.Contains(ControllerLockdown.Marker.TrimEnd(), Read("HOW-IT-WORKS.md"), StringComparison.Ordinal);
        Assert.Contains(ControllerLockdown.Marker.TrimEnd(), Read("OPERATING.md"), StringComparison.Ordinal);
        Assert.Contains(ControllerLockdown.Marker.TrimEnd(), Read("WHAT-THE-INSTALLER-DOES.md"), StringComparison.Ordinal);
    }

    // What the documents quote from the installer is what the installer says, in the case they quote it for.
    [Fact]
    public async Task What_they_quote_from_an_undone_takeover_and_from_a_changed_engine_binary_is_what_the_installer_says()
    {
        var quick = new CutoverPatience(TimeSpan.FromMilliseconds(150), TimeSpan.FromMilliseconds(150), TimeSpan.FromMilliseconds(10));
        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);

        _sandbox.Controller.InstalledEngine = null;
        Assert.False(await Cutover.RunAsync(_sandbox.NewRun(), false, CancellationToken.None, quick));
        Assert.Contains("The takeover was undone.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("No engine is running.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("`cutover` said \"The takeover was undone\"", Read("OPERATING.md"), StringComparison.Ordinal);
        Assert.Contains("**The installer does not start your old engine again.**", Read("WHAT-THE-INSTALLER-DOES.md"), StringComparison.Ordinal);
        Assert.Contains("**no engine is running**", Read("INSTALL.md"), StringComparison.Ordinal);
        Assert.Contains("no longer starts your old engine again", Read("RELEASE-NOTES.md"), StringComparison.Ordinal);

        File.AppendAllText(_sandbox.Real($"{new InstallSettings().Prefix}/engine/current/mihomo"), "# changed\n");
        Assert.False(Stage.Plan(_sandbox.NewRun()));
        Assert.Contains("is not the engine binary that was staged", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("\"is not the engine binary that was staged\"", Read("OPERATING.md"), StringComparison.Ordinal);
    }

    // The install guide's table of what blocks a plan quotes the installer. Each line it quotes is produced here.
    [Fact]
    public void What_the_install_guide_says_can_block_a_plan_is_what_the_installer_says()
    {
        var guide = Read("INSTALL.md");

        _sandbox.System.Owners[Sandbox.OldEngineProcess] = ProcessOwner.Ordinary("somebody");
        Assert.False(Stage.Plan(_sandbox.NewRun()));
        Assert.Contains("No engine runs as root.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("| No engine runs as root |", guide, StringComparison.Ordinal);
        _sandbox.System.Owners.Clear();

        File.Delete(Path.Combine(_sandbox.EngineHome, "config.yaml"));
        File.CreateSymbolicLink(Path.Combine(_sandbox.EngineHome, "config.yaml"), _sandbox.WriteRootsSecret());
        Assert.False(Stage.Plan(_sandbox.NewRun()));
        Assert.Contains("is not adopted.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("is a symbolic link", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("| Something \"is not adopted\": it is a symbolic link, has 2 links, or is not a regular file |", guide, StringComparison.Ordinal);

        Assert.Contains("is older than release 2.0.0, which is installed", Release.ReleaseOrder.Refusal("2.0.0", "1.0.0"), StringComparison.Ordinal);
        Assert.Contains("| Release … is older than release …, which is installed |", guide, StringComparison.Ordinal);
    }

    [Fact]
    public void The_limits_they_name_for_what_is_adopted_are_the_installers_limits()
    {
        const long Megabyte = 1024 * 1024;
        var limits = Hosting.AdoptionLimits.Default;

        Assert.Contains(
            $"reads no file larger than {limits.FileBytes / Megabyte} MB, no `config.yaml` larger than {limits.ConfigurationBytes / Megabyte} MB, and from the web interface's directory\n"
            + $"no more than {limits.TreeEntries.ToString("N0", System.Globalization.CultureInfo.InvariantCulture)} files and directories, {limits.TreeBytes / Megabyte} MB in all, {limits.TreeDepth} directories deep.",
            Read("WHAT-THE-INSTALLER-DOES.md"),
            StringComparison.Ordinal);
    }

    [Fact]
    public void How_much_of_what_a_program_said_is_read_and_shown_is_what_they_say()
    {
        Assert.Contains(
            $"| `tail -c {Services.OutputBytesRead}` | To show the last of what the program said. At most {Services.OutputLinesShown} lines are shown, each cut at {Services.LongestOutputLineShown} characters |",
            Read("WHAT-THE-INSTALLER-DOES.md"),
            StringComparison.Ordinal);
    }

    [Fact]
    public void The_waits_they_promise_are_the_waits_the_takeover_keeps()
    {
        var takeover = Read("WHAT-THE-INSTALLER-DOES.md");

        Assert.Contains($"waits up to {CutoverPatience.Default.Shutdown.TotalSeconds} seconds", takeover, StringComparison.Ordinal);
        Assert.Contains($"Waits up to {CutoverPatience.Default.Startup.TotalSeconds} seconds", takeover, StringComparison.Ordinal);
    }

    // The owner: two release notes. The public ones ship in every release and are for whoever uses SwitchBoard:
    // they begin with what is being built, under the heading the release tool fills in, and below that they
    // have versions only. An alpha, a beta, or a dev build never has a heading of its own there.
    [Fact]
    public void The_public_notes_begin_with_what_is_being_built_and_have_versions_only_below_that()
    {
        var headings = Read("RELEASE-NOTES.md").Split('\n').Where(line => line.StartsWith("## ", StringComparison.Ordinal)).Select(line => line[3..]).ToList();

        Assert.True(headings.Count >= 2, "The public notes' headings were not found.");
        Assert.True(headings[0] == "@VERSION@" || Release.ReleaseOrder.Place(headings[0]) is { Stage: Release.ReleaseStage.Version, DevTime: null }, $"The public notes begin with '## {headings[0]}'.");
        Assert.All(headings.Skip(1), heading => Assert.True(
            Release.ReleaseOrder.Place(heading) is { Stage: Release.ReleaseStage.Version, DevTime: null },
            $"The public notes have the heading '## {heading}', which is not a version itself."));
    }

    // The private ones have every release there has been, alphas and betas too, newest first by the installer's
    // own order of releases, and no dev build. Every section says something, and every version the public notes
    // have a section for has one here. They are beside what a release carries, and in none.
    [Fact]
    public void The_private_notes_have_every_release_newest_first_each_saying_something_and_no_dev_build()
    {
        var path = Path.Combine(RepositoryRoot(), "release", "RELEASE-NOTES-PRIVATE.md");
        var lines = File.ReadAllLines(path);
        var sections = lines.Select((line, index) => (line, index)).Where(at => at.line.StartsWith("## ", StringComparison.Ordinal)).ToList();
        var headings = sections.Select(at => at.line[3..]).ToList();

        Assert.StartsWith("# Release notes, private", lines[0], StringComparison.Ordinal);
        Assert.NotEmpty(headings);
        Assert.All(headings, heading => Assert.True(
            Release.ReleaseOrder.Place(heading) is { DevTime: null },
            $"The private notes have the heading '## {heading}', which is not a version, an alpha, or a beta."));
        Assert.Equal(headings.Count, headings.Distinct(StringComparer.Ordinal).Count());
        Assert.Equal(headings.OrderByDescending(heading => Release.ReleaseOrder.Place(heading)!.Value), headings);

        for (var section = 0; section < sections.Count; section++)
        {
            var to = section + 1 < sections.Count ? sections[section + 1].index : lines.Length;
            Assert.True(lines[(sections[section].index + 1)..to].Any(line => !string.IsNullOrWhiteSpace(line)), $"The private notes' section '{sections[section].line}' says nothing.");
        }

        var ofThePublicNotes = Read("RELEASE-NOTES.md").Split('\n').Where(line => line.StartsWith("## ", StringComparison.Ordinal) && line != "## @VERSION@").Select(line => line[3..]);
        Assert.All(ofThePublicNotes, heading => Assert.Contains(heading, headings));

        // It is not among the documents a release carries, which are all that is copied into one.
        Assert.False(File.Exists(Path.Combine(Directory, "RELEASE-NOTES-PRIVATE.md")));
        Assert.DoesNotContain("RELEASE-NOTES-PRIVATE.md", Names);
    }
}
