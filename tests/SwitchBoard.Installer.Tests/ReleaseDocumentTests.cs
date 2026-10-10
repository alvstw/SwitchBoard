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
    private static readonly string[] Names = ["README.md", "INSTALL.md", "HOW-IT-WORKS.md", "OPERATING.md", "WHAT-THE-INSTALLER-DOES.md"];

    private static readonly string Directory = Path.Combine(RepositoryRoot(), "deploy", "bundle");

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
        var ofTheInstaller = installer.Options.Concat(installer.Subcommands.SelectMany(command => command.Options))
            .Select(option => option.Name)
            .Where(name => name is not ("--help" or "--version"))
            .ToHashSet(StringComparer.Ordinal);

        // Options of the other programs the documents show: the operator command, the runtime, and the bundle.
        string[] ofOtherPrograms = ["--name", "--permission", "--expires-in-days", "--never-expires", "--list-runtimes", "--version", "--verify", "--verbose"];

        var mentioned = LongOption().Matches(Everything).Select(match => match.Value).ToHashSet(StringComparer.Ordinal);

        Assert.Empty(mentioned.Except(ofTheInstaller).Except(ofOtherPrograms));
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
        Assert.Contains($"| `--dotnet-root` | `{defaults.DotnetRoot}` |", install, StringComparison.Ordinal);

        Assert.All(
            new[] { layout.EnginePlist, layout.DaemonPlist, layout.WebPlist, layout.Wrapper },
            file => Assert.Contains($"| `{file}` | `root:wheel` |", Read("WHAT-THE-INSTALLER-DOES.md"), StringComparison.Ordinal));
        Assert.Contains($"http://127.0.0.1:{defaults.WebPort}", Read("README.md"), StringComparison.Ordinal);
        Assert.Contains($"http://127.0.0.1:{defaults.ApiPort}", Read("README.md"), StringComparison.Ordinal);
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

        Assert.Equal(15, created.Count);
        Assert.All(created, match =>
        {
            var path = match.Groups["path"].Value;
            var shown = path.StartsWith(prefix, StringComparison.Ordinal) ? "…" + path[prefix.Length..] : path;
            Assert.Contains($"| `{shown}` | `{match.Groups["owner"].Value}` | `{match.Groups["mode"].Value}` |", document, StringComparison.Ordinal);
        });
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

    [Fact]
    public void The_waits_they_promise_are_the_waits_the_takeover_keeps()
    {
        var takeover = Read("WHAT-THE-INSTALLER-DOES.md");

        Assert.Contains($"waits up to {CutoverPatience.Default.Shutdown.TotalSeconds} seconds", takeover, StringComparison.Ordinal);
        Assert.Contains($"Waits up to {CutoverPatience.Default.Startup.TotalSeconds} seconds", takeover, StringComparison.Ordinal);
    }
}
