using System.Reflection;
using SwitchBoard.Installer.Engine;
using SwitchBoard.Installer.Hosting;
using SwitchBoard.Installer.Steps;

namespace SwitchBoard.Installer.Tests;

/// <summary>What is installed is run as root at every boot, so nobody else may be able to rearrange the way to it.</summary>
public sealed class SafeLocationTests : IDisposable
{
    private static readonly PathInfo RootsDirectory = new(PathKind.Directory, "root", "wheel", 755, null);

    private readonly Sandbox _sandbox = new();

    public SafeLocationTests()
    {
        // The checks a rehearsal skips, run against what this machine really reports for these directories.
        _sandbox.System.IsPrivileged = true;
        foreach (var directory in new[] { "/", "/Library", "/Library/LaunchDaemons", "/Library/Logs", "/usr", "/usr/local", "/usr/local/bin" })
        {
            _sandbox.System.RealPaths[directory] = RootsDirectory;
        }

        _sandbox.System.RealPaths["/Library/Application Support"] = RootsDirectory with { Group = "admin" };
    }

    public void Dispose() => _sandbox.Dispose();

    private StepState Check() => new SafeLocationStep().Check(_sandbox.NewRun());

    [Fact]
    public void Directories_that_are_roots_alone_are_accepted()
    {
        Assert.IsType<StepState.Satisfied>(Check());
    }

    // SECURITY INVARIANT: no directory on the way may be a link, or writable by anyone but root.
    [Theory]
    [InlineData("/Library/Application Support", PathKind.Directory, "x", 755, "owned by x")]
    [InlineData("/Library/LaunchDaemons", PathKind.Directory, "root", 775, "with mode 775")]
    [InlineData("/Library/Logs", PathKind.Directory, "root", 757, "with mode 757")]
    [InlineData("/usr/local", PathKind.Directory, "root", 1777, "with mode 1777")]
    [InlineData("/usr/local/bin", PathKind.SymbolicLink, "root", 755, "is not a real directory")]
    [InlineData("/Library", PathKind.File, "root", 644, "is not a real directory")]
    public void A_directory_someone_else_could_rearrange_blocks_the_installation(string directory, PathKind kind, string owner, int mode, string reason)
    {
        _sandbox.System.RealPaths[directory] = new PathInfo(kind, owner, "wheel", mode, kind == PathKind.SymbolicLink ? "/opt/elsewhere" : null);

        var blocked = Assert.IsType<StepState.Blocked>(Check());
        Assert.Contains(directory, blocked.Reason, StringComparison.Ordinal);
        Assert.Contains(reason, blocked.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public void A_prefix_whose_socket_path_the_system_would_refuse_is_not_accepted()
    {
        var problems = SettingsValidator.Validate(new InstallSettings { Prefix = "/opt/" + new string('s', 80) });

        Assert.Contains(problems, problem => problem.Contains("socket would be at a path of more than 103 bytes", StringComparison.Ordinal));
    }
}

public sealed class RunningEngineTests
{
    private static readonly ScriptedSystem System = new(Path.GetTempPath());

    private static IReadOnlyList<RunningEngine> Discover(string listing, string own = "/Library/Application Support/SwitchBoard/engine/current/mihomo")
    {
        System.ProcessListing = listing;
        return RunningEngine.Discover(System, own);
    }

    [Fact]
    public void Only_processes_whose_program_is_the_engine_are_found()
    {
        var found = Discover("""
              1 /sbin/launchd
            501 sudo mihomo -d .
            502 /opt/homebrew/bin/mihomo -d /Users/x/engine -f /Users/x/engine/alt.yaml
            503 /usr/bin/grep mihomo
            504 /Applications/Other.app/Contents/MacOS/mihomo-helper --flag
            """);

        var engine = Assert.Single(found);
        Assert.Equal(502, engine.ProcessId);
        Assert.Equal("/opt/homebrew/bin/mihomo", engine.Program);
        Assert.Equal(["-d", "/Users/x/engine", "-f", "/Users/x/engine/alt.yaml"], engine.Arguments);
        Assert.Equal("/Users/x/engine", engine.Home);
        Assert.Equal("/opt/homebrew/bin/mihomo", engine.ResolveProgram(System));
    }

    // SECURITY INVARIANT: a process is found with the account it runs as. Its name proves nothing: only one
    // that root started and that runs as root can be the engine this Mac depends on.
    [Fact]
    public void An_engine_is_found_with_the_account_that_runs_it_and_only_roots_own_runs_as_root()
    {
        System.Owners[502] = ProcessOwner.Ordinary("somebody");
        System.Owners[503] = ProcessOwner.OrdinaryThroughASetUserIdProgram;
        System.Owners[504] = new ProcessOwner("_a_role_account_with_a_long_name", 311, 311);
        try
        {
            var found = Discover("""
                501 /opt/engine/mihomo -d /var/root/engine
                502 /opt/their own tools/mihomo -d /opt/theirs
                503 /opt/engine/mihomo -d /opt/theirs
                504 mihomo
                """);

            Assert.Equal(
                [(501, "root", true), (502, "somebody", false), (503, "root", false), (504, "_a_role_account_with_a_long_name", false)],
                found.Select(engine => (engine.ProcessId, engine.Account, engine.RunsAsRoot)));
            Assert.Equal("/opt/their own tools/mihomo", found[1].Program);
            Assert.Equal(
                "Process 501, /opt/engine/mihomo, runs as root. Process 502, /opt/their own tools/mihomo, runs as somebody, not as root.",
                RunningEngine.Describe(found.Take(2)));
        }
        finally
        {
            System.Owners.Clear();
        }
    }

    [Fact]
    public void An_engine_started_without_a_home_or_from_an_unseen_directory_has_no_known_home()
    {
        Assert.Null(Assert.Single(Discover("700 mihomo\n")).Home);
        Assert.Null(Assert.Single(Discover("701 mihomo -d .\n")).Home);
        Assert.Null(Assert.Single(Discover("701 mihomo -d .\n")).ResolveProgram(System));
    }

    // The installed path contains a space, so it cannot be recognised by splitting the command into words.
    [Fact]
    public void SwitchBoards_own_engine_is_left_out_even_though_its_path_contains_a_space()
    {
        Assert.Empty(Discover("800 /Library/Application Support/SwitchBoard/engine/current/mihomo -d /Library/Application Support/SwitchBoard/engine-home\n"));
        Assert.Empty(Discover("800 /Library/Application Support/SwitchBoard/engine/current/mihomo\n"));
    }

    [Fact]
    public void An_engine_at_another_path_with_a_space_is_found_and_would_be_stopped_at_the_takeover()
    {
        var engine = Assert.Single(Discover("801 /Users/x/My Tools/mihomo -d /Users/x/engine\n"));

        Assert.Equal("/Users/x/My Tools/mihomo", engine.Program);
        Assert.Equal(["-d", "/Users/x/engine"], engine.Arguments);
        Assert.Equal("/Users/x/engine", engine.Home);
    }
}

public sealed class LockdownLayoutTests
{
    private const string Closed = "mixed-port: 7890\n" + ControllerLockdown.Marker;

    // Layouts under which a line in the first column does not mean a top-level setting. Each could hide a
    // controller setting from a line-by-line reading, so each is refused and counts as "not shown to be closed".
    public static TheoryData<string, string> UnusualLayouts => new()
    {
        { "indented top level", "  mixed-port: 7890\n  external-controller: 127.0.0.1:9090\n" },
        { "indented after a comment", "# my config\n\n  external-controller: 127.0.0.1:9090\n" },
        { "carriage returns alone", "mixed-port: 7890\rexternal-controller: 127.0.0.1:9090\r" },
        { "next line character", $"mixed-port: 7890{(char)0x85}external-controller: 127.0.0.1:9090\n" },
        { "line separator character", $"mixed-port: 7890{(char)0x2028}external-controller: 127.0.0.1:9090\n" },
        { "paragraph separator character", $"mixed-port: 7890{(char)0x2029}external-controller: 127.0.0.1:9090\n" },
        { "address as a block", "external-controller: |\n  127.0.0.1:9090\n" },
        { "address as an alias", "base: &a 127.0.0.1:9090\nexternal-controller: *a\n" },
        { "secret as a block", "secret: >\n  abc\n" },
        { "name with an escape", "\"external\\x2dcontroller\": 127.0.0.1:9090\n" },
    };

    [Theory]
    [MemberData(nameof(UnusualLayouts))]
    public void A_layout_that_could_hide_a_controller_setting_is_refused_and_never_counted_as_closed(string layout, string configuration)
    {
        Assert.Throws<ControllerLockdownException>(() => ControllerLockdown.Apply(configuration));
        Assert.True(ControllerLockdown.OpensController(configuration), layout);
    }

    // Many working configurations write their lists with the entries in the first column. The first real run of
    // the installer met one, and refused it as if each entry were a setting it could not read.
    internal const string ListsInTheFirstColumn = """
        mixed-port: 7890
        external-controller: 127.0.0.1:9090
        secret: old-secret
        proxies:
        - name: node-a
          type: wireguard
          secret: nested-value-must-stay
        - {name: node-b, type: direct}
        - secret: an-entry-that-merely-starts-with-an-owned-name
        proxy-groups:
        - name: Exit
          type: select
          proxies:
          - node-a
          - DIRECT
        rules:
        - DOMAIN-KEYWORD,example,Exit
        # a comment between two entries
        - MATCH,Exit

        """;

    [Fact]
    public void Lists_whose_entries_start_in_the_first_column_are_adopted_and_left_exactly_as_they_were()
    {
        var result = ControllerLockdown.Apply(ListsInTheFirstColumn);

        Assert.Equal(["external-controller: 127.0.0.1:9090", "secret: old-secret"], result.ClosedLines);
        Assert.Equal("127.0.0.1:9090", result.TcpController);
        Assert.Equal(ListsInTheFirstColumn, result.Text.Replace(ControllerLockdown.Marker, string.Empty, StringComparison.Ordinal));
        Assert.Contains("\n- secret: an-entry-that-merely-starts-with-an-owned-name\n", result.Text, StringComparison.Ordinal);
        Assert.Contains("\n- DOMAIN-KEYWORD,example,Exit\n", result.Text, StringComparison.Ordinal);
        Assert.False(ControllerLockdown.OpensController(result.Text));
        Assert.Equal("127.0.0.1:9090", ControllerLockdown.FormerTcpController(result.Text));
    }

    // SECURITY INVARIANT: an owned setting is switched off whole. If part of its value were left behind, that
    // part would attach itself to whatever setting came before.
    [Theory]
    [InlineData("mode: rule\nexternal-controller-cors:\n  allow-origins:\n  - \"*\"\n# who may call\n  allow-private-network: true\nmixed-port: 7890\n",
        new[] { "external-controller-cors:", "  allow-origins:", "  - \"*\"", "  allow-private-network: true" })]
    [InlineData("mode: rule\nexternal-doh-server:\n- /dns-query\n# between the entries\n- /other\nmixed-port: 7890\n",
        new[] { "external-doh-server:", "- /dns-query", "- /other" })]
    [InlineData("mode: rule\nsecret: abc\n  continued on the next line\n\n  and after a blank one\nmixed-port: 7890\n",
        new[] { "secret: abc", "  continued on the next line", "  and after a blank one" })]
    public void Everything_that_belongs_to_an_owned_setting_is_switched_off_with_it_and_nothing_after(string configuration, string[] switchedOff)
    {
        var result = ControllerLockdown.Apply(configuration);

        Assert.Equal(switchedOff, result.ClosedLines);
        Assert.Equal(configuration, result.Text.Replace(ControllerLockdown.Marker, string.Empty, StringComparison.Ordinal));

        // What remains is exactly the settings that were never the installer's, untouched and in order.
        var remaining = result.Text.Split('\n').Where(line => line.Length > 0 && line[0] != '#').ToArray();
        Assert.Equal(["mode: rule", "mixed-port: 7890"], remaining);
        Assert.False(ControllerLockdown.OpensController(result.Text));
    }

    [Theory]
    [InlineData("- mixed-port: 7890\n- external-controller: 127.0.0.1:9090\n")]
    [InlineData("# a comment first\n\n- MATCH,DIRECT\n")]
    public void A_configuration_that_is_a_list_and_not_a_set_of_settings_is_refused(string configuration)
    {
        Assert.Throws<ControllerLockdownException>(() => ControllerLockdown.Apply(configuration));
        Assert.True(ControllerLockdown.OpensController(configuration));
    }

    [Fact]
    public void A_byte_order_mark_stays_where_it_was_and_does_not_hide_the_first_setting()
    {
        var mark = ((char)0xFEFF).ToString();
        var configuration = mark + "external-controller: 127.0.0.1:9090\nmode: rule\n";

        var result = ControllerLockdown.Apply(configuration);

        Assert.Equal(mark + ControllerLockdown.Marker + "external-controller: 127.0.0.1:9090\nmode: rule\n", result.Text);
        Assert.Equal("127.0.0.1:9090", result.TcpController);
        Assert.False(ControllerLockdown.OpensController(result.Text));
        Assert.Equal("127.0.0.1:9090", ControllerLockdown.FormerTcpController(result.Text));
    }

    [Theory]
    [InlineData("External-Controller: 127.0.0.1:9090")]
    [InlineData("SECRET: abc")]
    [InlineData("external-UI-url: https://example.test/ui.zip")]
    public void A_setting_name_in_another_case_is_switched_off_as_well(string line)
    {
        var result = ControllerLockdown.Apply($"mode: rule\n{line}\n");

        Assert.Equal([line], result.ClosedLines);
        Assert.False(ControllerLockdown.OpensController(result.Text));
    }

    [Theory]
    [InlineData("external-controller:")]
    [InlineData("external-controller: ''")]
    [InlineData("external-controller:   # none")]
    [InlineData("secret: \"\"")]
    public void An_empty_setting_is_switched_off_and_reported_as_nothing(string line)
    {
        var result = ControllerLockdown.Apply($"mode: rule\n{line}\n");

        Assert.Equal([line], result.ClosedLines);
        Assert.Null(result.TcpController);
        Assert.Null(result.Secret);
    }

    [Fact]
    public void The_address_that_was_switched_off_can_be_read_back_from_the_closed_file()
    {
        var closed = ControllerLockdown.Apply(ControllerLockdownTests.Configuration).Text;

        Assert.Equal("127.0.0.1:9090", ControllerLockdown.FormerTcpController(closed));
        Assert.Equal("127.0.0.1:9090", ControllerLockdown.FormerTcpController(closed.Replace("\n", "\r\n", StringComparison.Ordinal)));
        Assert.Null(ControllerLockdown.FormerTcpController(ControllerLockdownTests.Configuration));
        Assert.Null(ControllerLockdown.FormerTcpController("mode: rule\n"));
        Assert.Null(ControllerLockdown.FormerTcpController(Closed + "secret: abc\n"));

        // Only a top-level line that was switched off counts, not one that merely mentions the marker.
        Assert.Null(ControllerLockdown.FormerTcpController("proxies:\n  " + ControllerLockdown.Marker + "external-controller: 1.2.3.4:1\n"));
    }
}

/// <summary>
/// The installer is the one program that runs as root. It stands apart from everything else in the repository
/// and brings as little with it as possible.
/// </summary>
public sealed class InstallerBoundaryTests
{
    private static readonly Assembly Installer = typeof(InstallSettings).Assembly;

    private static IEnumerable<string> References => Installer.GetReferencedAssemblies().Select(reference => reference.Name!);

    [Fact]
    public void The_reference_scan_sees_what_the_installer_is_known_to_use()
    {
        Assert.Contains("System.CommandLine", References);
        Assert.Contains("System.Diagnostics.Process", References);
        Assert.Contains("System.Net.Http", References);
    }

    // SECURITY INVARIANT: nothing of SwitchBoard's runtime, and no framework that discovers or generates code, is
    // loaded into the process that runs as root. The assemblies of ours it does use are the two of the
    // foundation, which every program may share and which depend on nothing: the output library, and the
    // transport library, which says what a certificate of SwitchBoard's may be and how a client binds to a key.
    [Fact]
    public void The_only_assemblies_of_ours_the_installer_uses_are_the_two_of_the_foundation()
    {
        Assert.Equal(
            ["SwitchBoard.Output", "SwitchBoard.Transport"],
            References.Where(reference => reference.StartsWith("SwitchBoard", StringComparison.Ordinal)).Order(StringComparer.Ordinal));
        Assert.All(
            new[] { typeof(SwitchBoard.Output.IOutput).Assembly, typeof(SwitchBoard.Transport.ServerPin).Assembly },
            foundation => Assert.DoesNotContain(foundation.GetReferencedAssemblies(), reference => !reference.Name!.StartsWith("System.", StringComparison.Ordinal)));
    }

    // SECURITY INVARIANT: this is everything the installer can do to the machine, by name. Nothing on it
    // starts a program and leaves it running: what the installer runs, it waits for, and what runs after the
    // installer has ended is a job of launchd. A new way to act on the machine is added here on purpose.
    [Fact]
    public void Everything_the_installer_can_do_to_the_machine_is_on_this_list()
    {
        Assert.Equal(
            [
                "BootOutJob", "BootstrapJob", "CreateDirectory", "CreateGroup", "CreateRoleAccount", "Delete", "DeleteAccountAndGroup",
                "GroupExists", "JobIsLoaded", "ListDirectory", "ListSourceFiles", "Locate", "Move", "NextFreeRoleId", "ProcessIsRunning",
                "ProcessesOf", "ReadFile", "ReadForAdoption", "ReadSourceFile", "ReadTreeForAdoption", "ReplaceLink", "RestartJob", "Run",
                "SourceExists", "Stat", "Terminate", "UserExists", "WriteFile", "get_IsPrivileged",
            ],
            typeof(ISystem).GetMethods().Select(method => method.Name).Order(StringComparer.Ordinal));

        // The one that starts a program waits for it, and hands back what it said.
        Assert.Equal(typeof(CommandResult), typeof(ISystem).GetMethod(nameof(ISystem.Run))!.ReturnType);
    }

    // SECURITY INVARIANT: the installer never reads or changes an account's trust settings. The tools of the
    // system that it names are these, each by its full path, and the one that knows of trust settings and
    // keychains is not among them; nor does anything in it name the system's own calls for either. A tool
    // that is added is added here on purpose.
    [Fact]
    public void The_systems_tools_the_installer_names_are_these_and_none_knows_of_anybodys_trust_settings()
    {
        var directory = AppContext.BaseDirectory;
        while (!File.Exists(Path.Combine(directory, "SwitchBoard.slnx")))
        {
            directory = Path.GetDirectoryName(directory) ?? throw new InvalidOperationException("The repository root was not found.");
        }

        var sources = Directory.EnumerateFiles(Path.Combine(directory, "src", "executables-rootful", "SwitchBoard.Installer"), "*.cs", SearchOption.AllDirectories)
            .Where(file => !file.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal)
                && !file.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", StringComparison.Ordinal))
            .Select(File.ReadAllText)
            .ToList();
        Assert.True(sources.Count >= 20, "The installer's sources were not found.");

        var named = sources
            .SelectMany(text => global::System.Text.RegularExpressions.Regex.Matches(text, "\"(/(?:usr/bin|bin|usr/sbin|sbin)/[A-Za-z0-9_.-]+)\""))
            .Select(match => match.Groups[1].Value)
            .Distinct(StringComparer.Ordinal)
            .Order(StringComparer.Ordinal);

        Assert.Equal(
            [
                "/bin/kill", "/bin/launchctl", "/bin/ps", "/usr/bin/dscl", "/usr/bin/false", "/usr/bin/id", "/usr/bin/stat", "/usr/bin/tail",
                "/usr/sbin/chown", "/usr/sbin/lsof",
            ],
            named);
        Assert.All(sources, text => Assert.DoesNotMatch("SecTrust|SecKeychain|SecItem|Security\\.framework|add-trusted-cert|remove-trusted-cert|TrustSettings", text));
    }

    [Theory]
    [InlineData("Wolverine")]
    [InlineData("JasperFx")]
    [InlineData("Microsoft.EntityFrameworkCore")]
    [InlineData("Microsoft.Data.Sqlite")]
    [InlineData("Microsoft.AspNetCore")]
    [InlineData("Microsoft.Extensions")]
    [InlineData("FastEndpoints")]
    [InlineData("CSharpFunctionalExtensions")]
    [InlineData("Yarp")]
    [InlineData("Serilog")]
    public void The_installer_uses_nothing_of(string prefix)
    {
        Assert.DoesNotContain(References, reference => reference == prefix || reference.StartsWith(prefix + ".", StringComparison.Ordinal));
    }

    // The installer is compiled to native code, and what compiles it is in its lock file beside the one package
    // it uses: the compiler and the linker that removes what is not used. They take part in the build, are
    // pinned by hash like any package, and are not something the installer calls.
    [Fact]
    public void Its_only_package_is_the_command_line_parser_beside_what_compiles_it()
    {
        var directory = AppContext.BaseDirectory;
        while (!File.Exists(Path.Combine(directory, "SwitchBoard.slnx")))
        {
            directory = Path.GetDirectoryName(directory) ?? throw new InvalidOperationException("The repository root was not found.");
        }

        using var lockFile = global::System.Text.Json.JsonDocument.Parse(File.ReadAllText(Path.Combine(directory, "src", "executables-rootful", "SwitchBoard.Installer", "packages.lock.json")));
        var packages = lockFile.RootElement.GetProperty("dependencies").GetProperty("net10.0").EnumerateObject()
            .Where(entry => entry.Value.GetProperty("type").GetString() != "Project")
            .Select(package => package.Name);

        Assert.Equal(["Microsoft.DotNet.ILCompiler", "Microsoft.NET.ILLink.Tasks", "System.CommandLine"], packages);
    }
}
