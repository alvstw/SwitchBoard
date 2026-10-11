using System.Diagnostics;
using SwitchBoard.Installer.Hosting;
using SwitchBoard.Installer.Operations;

namespace SwitchBoard.Installer.Tests;

/// <summary>
/// What the installer adopts lies where an account other than root can write: the old engine's binary, its
/// configuration, its state, and the files of its web UI. Whoever can write there can put a link, a second name
/// for a file, or a pipe in the way, also between the plan and the copy. These tests plant each of them, with
/// a file that stands in for one only root may read.
/// </summary>
public sealed class AdoptionTests : IDisposable
{
    private const string Prefix = "/Library/Application Support/SwitchBoard";
    private const string Rule = "Root copies only a regular file that has one name, and follows no symbolic link on the way to it.";

    private static readonly CutoverPatience Quick = new(TimeSpan.FromMilliseconds(150), TimeSpan.FromMilliseconds(150), TimeSpan.FromMilliseconds(10));

    private readonly Sandbox _sandbox = new();

    public void Dispose() => _sandbox.Dispose();

    private string Old(params string[] parts) => Path.Combine([_sandbox.EngineHome, .. parts]);

    private static void Link(string path, string target)
    {
        File.Delete(path);
        File.CreateSymbolicLink(path, target);
    }

    private static void SecondName(string path, string existing)
    {
        File.Delete(path);
        Run("/bin/ln", existing, path);
    }

    private static void Run(string program, params string[] arguments)
    {
        using var process = Process.Start(new ProcessStartInfo(program, arguments) { UseShellExecute = false })!;
        process.WaitForExit();
        Assert.Equal(0, process.ExitCode);
    }

    // SECURITY INVARIANT: root follows no link where the old engine keeps its files.
    [Fact]
    public void A_configuration_that_is_a_link_is_not_adopted_and_the_link_is_named()
    {
        var secret = _sandbox.WriteRootsSecret();
        Link(Old("config.yaml"), secret);

        Assert.False(Stage.Plan(_sandbox.NewRun()), _sandbox.Said);
        Assert.Contains($"The configuration is not adopted. {Old("config.yaml")} is a symbolic link, to {secret}. {Rule}", _sandbox.Said, StringComparison.Ordinal);

        Assert.False(Stage.Apply(_sandbox.NewRun()));
        Assert.False(File.Exists(_sandbox.Real($"{Prefix}/config/engine/config.yaml")));
        Assert.Empty(_sandbox.InstalledFilesHoldingRootsSecret());
    }

    [Theory]
    [InlineData("cache.db")]
    [InlineData("Country.mmdb")]
    [InlineData("geoip.metadb")]
    [InlineData("GeoIP.dat")]
    [InlineData("GeoSite.dat")]
    [InlineData("ASN.mmdb")]
    public void A_state_file_of_the_engine_that_is_a_link_stops_the_plan_and_is_named(string name)
    {
        Link(Old(name), _sandbox.WriteRootsSecret());

        Assert.False(Stage.Plan(_sandbox.NewRun()), _sandbox.Said);
        Assert.Contains($"The engine's {name} is not adopted. {Old(name)} is a symbolic link", _sandbox.Said, StringComparison.Ordinal);

        Assert.False(Stage.Apply(_sandbox.NewRun()));
        Assert.Empty(_sandbox.InstalledFilesHoldingRootsSecret());
        Assert.False(File.Exists(_sandbox.Real($"{Prefix}/config/engine/config.yaml")));
    }

    // The link is not there when the plan is made. It is put in the way of the copy itself, which opens the
    // file again and examines what it has open, so a look that was right a moment ago decides nothing.
    [Fact]
    public void A_link_put_in_the_way_between_the_plan_and_the_copy_stops_the_step_and_the_next_run_starts_it_again()
    {
        var secret = _sandbox.WriteRootsSecret();
        File.WriteAllText(Old("GeoSite.dat"), "sites");
        var looks = 0;
        _sandbox.System.BeforeAdopting = path =>
        {
            if (path == Old("GeoSite.dat") && ++looks == 2)
            {
                Link(path, secret);
            }
        };

        Assert.False(Stage.Apply(_sandbox.NewRun()));

        Assert.Contains($"This step failed: The engine's GeoSite.dat is not adopted. {Old("GeoSite.dat")} is a symbolic link", _sandbox.Said, StringComparison.Ordinal);
        Assert.Empty(_sandbox.InstalledFilesHoldingRootsSecret());

        // The adopted configuration is what says the step is done, and it was not written.
        Assert.False(File.Exists(_sandbox.Real($"{Prefix}/config/engine/config.yaml")));

        _sandbox.System.BeforeAdopting = null;
        File.Delete(Old("GeoSite.dat"));
        File.WriteAllText(Old("GeoSite.dat"), "sites");
        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);
        Assert.Equal("sites", _sandbox.ReadInstalled($"{Prefix}/engine-home/GeoSite.dat"));
    }

    [Fact]
    public void A_directory_on_the_way_that_is_a_link_is_not_passed_through()
    {
        Directory.CreateDirectory(_sandbox.Elsewhere);
        var byAnotherName = Path.Combine(_sandbox.Elsewhere, "home-by-another-name");
        Directory.CreateSymbolicLink(byAnotherName, _sandbox.EngineHome);
        _sandbox.System.ProcessListing = "1 /sbin/launchd\n";
        _sandbox.Settings = _sandbox.Settings with { EngineBinary = _sandbox.EngineBinary, EngineHome = byAnotherName };

        Assert.False(Stage.Plan(_sandbox.NewRun()), _sandbox.Said);

        Assert.Contains(
            $"The configuration is not adopted. {byAnotherName}, on the way to {byAnotherName}/config.yaml, is a symbolic link, to {_sandbox.EngineHome}.",
            _sandbox.Said,
            StringComparison.Ordinal);
    }

    // SECURITY INVARIANT: what is copied as the engine binary is installed for everyone to read. A link there,
    // to a file only root may read, would publish that file.
    [Fact]
    public void An_engine_binary_that_is_a_link_is_not_adopted_whether_it_was_named_or_found()
    {
        Directory.CreateDirectory(Path.Combine(_sandbox.Elsewhere, "bin"));
        var link = Path.Combine(_sandbox.Elsewhere, "bin", "mihomo");
        File.CreateSymbolicLink(link, _sandbox.WriteRootsSecret());

        // Named.
        _sandbox.Settings = _sandbox.Settings with { EngineBinary = link, EngineHome = _sandbox.EngineHome };
        Assert.False(Stage.Apply(_sandbox.NewRun()));
        Assert.Contains($"The engine binary is not adopted. {link} is a symbolic link, to ", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains($"{Rule} Name the file itself with --engine-binary.", _sandbox.Said, StringComparison.Ordinal);

        // Found: an engine root started by that path, where the system does not say which file it runs.
        _sandbox.Settings = _sandbox.Settings with { EngineBinary = null, EngineHome = null };
        _sandbox.System.ProcessListing = $"{Sandbox.OldEngineProcess} {link} -d {_sandbox.EngineHome}\n";
        _sandbox.System.Executables.Clear();
        Assert.False(Stage.Apply(_sandbox.NewRun()));
        Assert.Contains($"The engine binary is not adopted. {link} is a symbolic link, to ", _sandbox.Said, StringComparison.Ordinal);

        Assert.Empty(_sandbox.System.ListDirectory($"{Prefix}/engine/versions"));
        Assert.Empty(_sandbox.InstalledFilesHoldingRootsSecret());
    }

    // An engine installed by a package manager is started through a link to the file. The system names the file
    // itself for a process that runs, and that is what is adopted: nobody has to say where it is.
    [Fact]
    public void An_engine_started_through_a_link_is_adopted_from_the_file_the_system_says_it_runs()
    {
        Directory.CreateDirectory(Path.Combine(_sandbox.Elsewhere, "bin"));
        var link = Path.Combine(_sandbox.Elsewhere, "bin", "mihomo");
        File.CreateSymbolicLink(link, _sandbox.EngineBinary);
        _sandbox.System.ProcessListing = $"{Sandbox.OldEngineProcess} {link} -d {_sandbox.EngineHome}\n";

        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);

        Assert.Equal(_sandbox.EngineBinary, _sandbox.Record().AdoptedEngineProgram);
        Assert.Equal(File.ReadAllBytes(_sandbox.EngineBinary), File.ReadAllBytes(_sandbox.Real($"{Prefix}/engine/current/mihomo")));
    }

    // A second name for a file is a link that no look at the name can tell from the file itself.
    [Fact]
    public void A_file_that_is_known_by_a_second_name_is_not_adopted()
    {
        var secret = _sandbox.WriteRootsSecret();
        SecondName(Old("config.yaml"), secret);

        Assert.False(Stage.Apply(_sandbox.NewRun()));

        Assert.Contains($"The configuration is not adopted. {Old("config.yaml")} has 2 links: the same file is known by another name. {Rule}", _sandbox.Said, StringComparison.Ordinal);
        Assert.Empty(_sandbox.InstalledFilesHoldingRootsSecret());
    }

    // SECURITY INVARIANT: the engine UI's files are served to whoever opens it, without its secret. What is not
    // a plain file among them is left out and said; the engine works without them, so the step goes on.
    [Fact]
    public void What_is_not_a_plain_file_among_the_engine_uis_files_is_left_out_and_said_and_the_rest_is_copied()
    {
        var secret = _sandbox.WriteRootsSecret();
        Link(Old("ui", "planted.html"), secret);
        SecondName(Old("ui", "second-name.html"), secret);
        Run("/usr/bin/mkfifo", Old("ui", "pipe"));
        Directory.CreateDirectory(Path.Combine(_sandbox.Elsewhere, "tree"));
        File.WriteAllText(Path.Combine(_sandbox.Elsewhere, "tree", "inside.html"), Sandbox.RootsSecret);
        Directory.CreateSymbolicLink(Old("ui", "linked-directory"), Path.Combine(_sandbox.Elsewhere, "tree"));
        Directory.CreateSymbolicLink(Old("ui", "assets", "deeper"), Path.Combine(_sandbox.Elsewhere, "tree"));

        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);

        Assert.Equal(["assets", "index.html"], _sandbox.System.ListDirectory($"{Prefix}/engine-home/ui"));
        Assert.Equal(["app.js"], _sandbox.System.ListDirectory($"{Prefix}/engine-home/ui/assets"));
        Assert.Equal("engineUi();", _sandbox.ReadInstalled($"{Prefix}/engine-home/ui/assets/app.js"));
        Assert.Empty(_sandbox.InstalledFilesHoldingRootsSecret());

        const string NotCopied = "Not copied into the engine UI's files: ";
        Assert.Contains($"{NotCopied}{Old("ui", "planted.html")} is a symbolic link.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains($"{NotCopied}{Old("ui", "linked-directory")} is a symbolic link.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains($"{NotCopied}{Old("ui", "assets", "deeper")} is a symbolic link.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains($"{NotCopied}{Old("ui", "second-name.html")} has 2 links", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains($"{NotCopied}{Old("ui", "pipe")} is a named pipe, not a regular file.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains($"{Rule} The engine runs without what was left out", _sandbox.Said, StringComparison.Ordinal);

        // Nothing is left for a second run to do because of it.
        Assert.True(Stage.Plan(_sandbox.NewRun()), _sandbox.Said);
        Assert.DoesNotContain("BLOCKED", _sandbox.Said, StringComparison.Ordinal);
    }

    // A file's name is whatever its owner chose, and on a Mac that may hold a backslash and dots. It is one
    // name: nothing that is copied lands outside the engine UI's own directory because of how it is called.
    [Fact]
    public void A_name_that_looks_like_a_way_out_is_one_name_and_what_is_copied_stays_among_the_engine_uis_files()
    {
        const string Name = @"..\..\state\install.json";
        File.WriteAllText(Old("ui", Name), "not a record");
        File.WriteAllText(Old("ui", "..."), "three dots");

        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);

        Assert.Equal(["...", Name, "assets", "index.html"], _sandbox.System.ListDirectory($"{Prefix}/engine-home/ui"));
        Assert.Equal("not a record", File.ReadAllText(Path.Combine(_sandbox.Real($"{Prefix}/engine-home/ui"), Name)));
        Assert.Equal(["cache.db", "ui"], _sandbox.System.ListDirectory($"{Prefix}/engine-home"));
        Assert.DoesNotContain("not a record", _sandbox.ReadInstalled($"{Prefix}/state/install.json"), StringComparison.Ordinal);
    }

    [Fact]
    public void An_engine_ui_directory_that_is_itself_a_link_is_not_entered()
    {
        Directory.Delete(Old("ui"), recursive: true);
        Directory.CreateDirectory(Path.Combine(_sandbox.Elsewhere, "tree"));
        File.WriteAllText(Path.Combine(_sandbox.Elsewhere, "tree", "inside.html"), Sandbox.RootsSecret);
        Directory.CreateSymbolicLink(Old("ui"), Path.Combine(_sandbox.Elsewhere, "tree"));

        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);

        Assert.Contains($"Not copied into the engine UI's files: {Old("ui")} is a symbolic link, to ", _sandbox.Said, StringComparison.Ordinal);
        Assert.False(Directory.Exists(_sandbox.Real($"{Prefix}/engine-home/ui")));
        Assert.Empty(_sandbox.InstalledFilesHoldingRootsSecret());
    }

    // Whoever made a file chose its name, and the installer says it on an administrator's terminal.
    [Fact]
    public void A_name_that_is_said_cannot_steer_the_terminal_it_is_said_on()
    {
        var escape = ((char)0x1b).ToString();
        Link(Old("ui", $"{escape}[2Jwipe.html"), _sandbox.WriteRootsSecret());

        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);

        Assert.DoesNotContain(escape, _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("?[2Jwipe.html is a symbolic link.", _sandbox.Said, StringComparison.Ordinal);
    }

    // The old engine has stopped by then, so the takeover goes on: an engine has to run again. What the link
    // names is not copied, and that is said.
    [Fact]
    public async Task A_link_put_where_the_engines_memory_was_is_not_followed_at_the_takeover()
    {
        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);
        Link(Old("cache.db"), _sandbox.WriteRootsSecret());

        Assert.True(await Cutover.RunAsync(_sandbox.NewRun(), false, CancellationToken.None, Quick), _sandbox.Said);

        Assert.Contains($"The old engine's cache.db is not copied. {Old("cache.db")} is a symbolic link", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("The copy made at staging is used.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Equal("selections-when-staged", _sandbox.ReadInstalled($"{Prefix}/engine-home/cache.db"));
        Assert.Empty(_sandbox.InstalledFilesHoldingRootsSecret());
    }

    // The plan shows the hash of the file that will be run as root. What is installed is that file, or nothing.
    [Fact]
    public void An_engine_binary_that_changes_between_the_plan_and_the_copy_is_not_installed()
    {
        var looks = 0;
        _sandbox.System.BeforeAdopting = path =>
        {
            if (path == _sandbox.EngineBinary && ++looks == 2)
            {
                File.AppendAllText(path, "# changed after it was hashed\n");
            }
        };

        Assert.False(Stage.Apply(_sandbox.NewRun()));

        Assert.Contains($"This step failed: {_sandbox.EngineBinary} changed while it was being installed.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Empty(_sandbox.System.ListDirectory($"{Prefix}/engine/versions"));
    }

    // What root reads from a place another account can write is bounded, as named values.
    [Fact]
    public void What_is_adopted_is_bounded_in_size_in_number_and_in_depth()
    {
        const long Megabyte = 1024 * 1024;
        Assert.Equal(new AdoptionLimits(256 * Megabyte, 16 * Megabyte, 5_000, 256 * Megabyte, 16), AdoptionLimits.Default);

        // A file that is all hole takes no room, and is as long as it says.
        using (var configuration = new FileStream(Old("config.yaml"), FileMode.Open, FileAccess.Write))
        {
            configuration.SetLength(AdoptionLimits.Default.ConfigurationBytes + 1);
        }

        Assert.False(Stage.Plan(_sandbox.NewRun()), _sandbox.Said);
        Assert.Contains($"The configuration is not adopted. {Old("config.yaml")} is larger than 16 MB.", _sandbox.Said, StringComparison.Ordinal);
    }

    [Fact]
    public void A_directory_is_read_no_further_than_its_limits()
    {
        var system = new MacSystem(_sandbox.Root);
        foreach (var file in new[] { "a.html", "b.html", "c.html", "one/two/three/deep.html" })
        {
            Directory.CreateDirectory(Path.GetDirectoryName(Old("ui", file))!);
            File.WriteAllText(Old("ui", file), "123456");
        }

        // By depth: what lies deeper is named and not entered.
        var byDepth = system.ReadTreeForAdoption(Old("ui"), new AdoptionLimits(100, 100, 100, 1000, TreeDepth: 2));
        Assert.Contains(byDepth, entry => entry.RelativePath == "one/two" && entry.What is Adopted.Refused { Met: var met } && met.EndsWith("is more than 2 directories deep.", StringComparison.Ordinal));
        Assert.DoesNotContain(byDepth, entry => entry.RelativePath.EndsWith("deep.html", StringComparison.Ordinal));
        Assert.Equal(5, byDepth.Count(entry => entry.What is Adopted.Content));

        // By number: six entries, one more in "assets", and the one in "one" is one too many. Reading stops at
        // the directory that holds it, and says so.
        var byNumber = system.ReadTreeForAdoption(Old("ui"), new AdoptionLimits(100, 100, TreeEntries: 7, 1000, 16));
        Assert.Equal(["a.html", "assets/app.js", "b.html", "c.html", "index.html", "one"], byNumber.Select(entry => entry.RelativePath));
        Assert.Equal(
            $"{Old("ui")} holds more than 7 files and directories. Nothing from {Old("ui", "one")} on was read.",
            Assert.IsType<Adopted.Refused>(byNumber[^1].What).Met);

        // However many there are, no more names are taken in than may be read.
        var atOnce = system.ReadTreeForAdoption(Old("ui"), new AdoptionLimits(100, 100, TreeEntries: 2, 1000, 16));
        Assert.StartsWith($"{Old("ui")} holds more than 2 files and directories.", Assert.IsType<Adopted.Refused>(Assert.Single(atOnce).What).Met, StringComparison.Ordinal);

        // By size in all, and by the size of one file.
        var bySize = system.ReadTreeForAdoption(Old("ui"), new AdoptionLimits(100, 100, 100, TreeBytes: 10, 16));
        Assert.Equal(1, bySize.Count(entry => entry.What is Adopted.Content));
        Assert.Contains($"{Old("ui")} holds more than 10 bytes.", ((Adopted.Refused)bySize[^1].What).Met, StringComparison.Ordinal);

        var byFileSize = system.ReadTreeForAdoption(Old("ui"), new AdoptionLimits(FileBytes: 5, 100, 100, 1000, 16));
        Assert.Contains(byFileSize, entry => entry.RelativePath == "a.html" && entry.What is Adopted.Refused { Met: var met } && met.EndsWith("a.html is larger than 5 bytes.", StringComparison.Ordinal));
    }

    [Fact]
    public void A_file_is_read_as_what_it_is_when_it_is_open()
    {
        var system = new MacSystem(_sandbox.Root);

        Assert.Equal("selections-when-staged", System.Text.Encoding.UTF8.GetString(Assert.IsType<Adopted.Content>(system.ReadForAdoption(Old("cache.db"), 1000)).Bytes));
        Assert.IsType<Adopted.Missing>(system.ReadForAdoption(Old("no-such-file"), 1000));
        Assert.IsType<Adopted.Missing>(system.ReadForAdoption(Old("config.yaml", "beneath-a-file"), 1000));
        Assert.EndsWith("is a directory, not a regular file.", Assert.IsType<Adopted.Refused>(system.ReadForAdoption(Old("ui"), 1000)).Met, StringComparison.Ordinal);
        Assert.Empty(system.ReadTreeForAdoption(Old("no-such-directory"), AdoptionLimits.Default));
        Assert.EndsWith("cache.db is not a directory.", Assert.IsType<Adopted.Refused>(Assert.Single(system.ReadTreeForAdoption(Old("cache.db"), AdoptionLimits.Default)).What).Met, StringComparison.Ordinal);

        // What another process holds for itself is not read around its lock.
        using (new FileStream(Old("cache.db"), FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            Assert.IsType<Adopted.Held>(system.ReadForAdoption(Old("cache.db"), 1000));
        }
    }
}

/// <summary>
/// A process is called by the engine's name because whoever started it called it that. Which account runs it is
/// what says whether it could be the engine this Mac depends on.
/// </summary>
public sealed class EngineOwnerTests : IDisposable
{
    private const string Prefix = "/Library/Application Support/SwitchBoard";
    private const int Theirs = 90001;

    private static readonly CutoverPatience Quick = new(TimeSpan.FromMilliseconds(150), TimeSpan.FromMilliseconds(150), TimeSpan.FromMilliseconds(10));

    private readonly Sandbox _sandbox = new();

    public void Dispose() => _sandbox.Dispose();

    // A home and a binary of an ordinary account's own, made up like the old engine's.
    private (string Binary, string Home) AnotherAccountsEngine()
    {
        var home = Path.Combine(_sandbox.Elsewhere, "their-home");
        var binary = Path.Combine(_sandbox.Elsewhere, "their-bin", "mihomo");
        Directory.CreateDirectory(home);
        Directory.CreateDirectory(Path.GetDirectoryName(binary)!);
        File.WriteAllText(Path.Combine(home, "config.yaml"), "mixed-port: 7890\nmode: rule\n# theirs\n");
        File.Copy(_sandbox.EngineBinary, binary);
        File.SetUnixFileMode(binary, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);

        _sandbox.System.Alive.Add(Theirs);
        _sandbox.System.Owners[Theirs] = ProcessOwner.Ordinary("somebody");
        _sandbox.System.WorkingDirectories[Theirs] = home;
        _sandbox.System.Executables[Theirs] = binary;
        return (binary, home);
    }

    // SECURITY INVARIANT: what is adopted becomes what root runs at every boot. A process that another account
    // started under the engine's name is not adopted for its name.
    [Fact]
    public void A_process_another_account_runs_under_the_engines_name_is_not_adopted_and_what_was_found_is_said()
    {
        var (binary, _) = AnotherAccountsEngine();
        _sandbox.System.ProcessListing = $"{Theirs} {binary} -d .\n";

        Assert.False(Stage.Plan(_sandbox.NewRun()), _sandbox.Said);

        Assert.Contains($"No engine runs as root. Process {Theirs}, {binary}, runs as somebody, not as root.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("A process of another account is not adopted for its name: say which engine to adopt with --engine-binary and --engine-home.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("Its configuration is not adopted for its name. Pass --engine-home.", _sandbox.Said, StringComparison.Ordinal);

        Assert.False(Stage.Apply(_sandbox.NewRun()));
        Assert.Empty(_sandbox.System.ListDirectory($"{Prefix}/engine/versions"));
        Assert.False(File.Exists(_sandbox.Real($"{Prefix}/config/engine/config.yaml")));
    }

    // A program that takes root's authority by itself runs as root whoever starts it. Who started it is the
    // other of its two user ids.
    [Fact]
    public void A_process_that_runs_as_root_and_was_started_by_another_account_is_not_adopted_either()
    {
        var (binary, _) = AnotherAccountsEngine();
        _sandbox.System.ProcessListing = $"{Theirs} {binary} -d .\n";
        _sandbox.System.Owners[Theirs] = ProcessOwner.OrdinaryThroughASetUserIdProgram;

        var context = _sandbox.NewRun();

        Assert.False(Assert.Single(context.RunningEngines).RunsAsRoot);
        Assert.Empty(context.AdoptableEngines);
        Assert.False(Stage.Plan(context), _sandbox.Said);
        Assert.Contains("No engine runs as root.", _sandbox.Said, StringComparison.Ordinal);
    }

    [Fact]
    public void The_engine_root_runs_is_adopted_without_question_beside_one_that_another_account_runs()
    {
        var (binary, _) = AnotherAccountsEngine();
        _sandbox.System.ProcessListing += $"{Theirs} {binary} -d .\n";

        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);

        Assert.Equal(_sandbox.EngineBinary, _sandbox.Record().AdoptedEngineProgram);
        Assert.Equal(_sandbox.EngineHome, _sandbox.Record().AdoptedEngineHome);
        Assert.DoesNotContain("# theirs", _sandbox.ReadInstalled($"{Prefix}/config/engine/config.yaml"), StringComparison.Ordinal);
    }

    [Fact]
    public void An_engine_of_another_account_is_adopted_when_it_is_named_and_what_is_named_is_read_with_the_same_care()
    {
        var (binary, home) = AnotherAccountsEngine();
        _sandbox.System.ProcessListing = $"{Theirs} {binary} -d .\n";
        _sandbox.Settings = _sandbox.Settings with { EngineBinary = binary, EngineHome = home };

        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);
        Assert.Equal((binary, home), (_sandbox.Record().AdoptedEngineProgram, _sandbox.Record().AdoptedEngineHome));
        Assert.Contains("# theirs", _sandbox.ReadInstalled($"{Prefix}/config/engine/config.yaml"), StringComparison.Ordinal);
    }

    [Fact]
    public void What_is_named_for_an_engine_of_another_account_is_not_followed_through_a_link()
    {
        var (binary, home) = AnotherAccountsEngine();
        _sandbox.System.ProcessListing = $"{Theirs} {binary} -d .\n";
        File.Delete(Path.Combine(home, "config.yaml"));
        File.CreateSymbolicLink(Path.Combine(home, "config.yaml"), _sandbox.WriteRootsSecret());
        _sandbox.Settings = _sandbox.Settings with { EngineBinary = binary, EngineHome = home };

        Assert.False(Stage.Apply(_sandbox.NewRun()));

        Assert.Contains($"The configuration is not adopted. {Path.Combine(home, "config.yaml")} is a symbolic link", _sandbox.Said, StringComparison.Ordinal);
        Assert.Empty(_sandbox.InstalledFilesHoldingRootsSecret());
    }

    // SECURITY INVARIANT: root stops a process for being the engine only if root started it, or if it runs on
    // the home that was named when the installation was staged.
    [Fact]
    public async Task At_the_takeover_a_process_of_another_account_that_was_not_named_is_said_and_left_running()
    {
        var (binary, _) = AnotherAccountsEngine();
        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);
        _sandbox.System.ProcessListing += $"{Theirs} {binary} -d .\n";
        _sandbox.System.Actions.Clear();

        Assert.True(await Cutover.RunAsync(_sandbox.NewRun(), false, CancellationToken.None, Quick), _sandbox.Said);

        Assert.Contains($"terminate {Sandbox.OldEngineProcess}", _sandbox.System.Actions);
        Assert.DoesNotContain($"terminate {Theirs}", _sandbox.System.Actions);
        Assert.Contains(Theirs, _sandbox.System.Alive);
        Assert.Contains($"Process {Theirs}, {binary}, runs as somebody, not as root. It was not named when the installation was staged, so it is not stopped.", _sandbox.Said, StringComparison.Ordinal);
    }

    [Fact]
    public async Task At_the_takeover_the_engine_of_another_account_that_was_named_is_the_one_that_is_stopped()
    {
        var (binary, home) = AnotherAccountsEngine();
        _sandbox.System.ProcessListing = $"{Theirs} {binary} -d .\n";
        _sandbox.Settings = _sandbox.Settings with { EngineBinary = binary, EngineHome = home };
        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);
        _sandbox.System.Actions.Clear();

        Assert.True(await Cutover.RunAsync(_sandbox.NewRun(), true, CancellationToken.None, Quick), _sandbox.Said);

        Assert.Equal($"terminate {Theirs}", _sandbox.System.Actions[0]);
        Assert.DoesNotContain(Theirs, _sandbox.System.Alive);
    }
}
