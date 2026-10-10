using System.Text.Json;
using System.Xml.Linq;
using SwitchBoard.Installer.Engine;
using SwitchBoard.Installer.Hosting;
using SwitchBoard.Installer.Launchd;
using SwitchBoard.Installer.Release;
using SwitchBoard.Installer.Steps;

namespace SwitchBoard.Installer.Tests;

public sealed class EngineFingerprintTests
{
    private static IReadOnlyDictionary<string, string> Read(string json)
    {
        using var document = JsonDocument.Parse(json);
        return EngineFingerprint.Read(document.RootElement);
    }

    private const string Before = """{"mixed-port":7890,"allow-lan":true,"mode":"rule","ipv6":false,"interface-name":"en0","tun":{"enable":true,"device":"utun8","stack":"gVisor","dns-hijack":["any:53","tcp://any:53"],"auto-route":true,"inet4-address":["198.18.0.0/30"]}}""";

    [Fact]
    public void An_engine_that_reports_the_same_settings_has_no_differences_even_on_another_tunnel_device()
    {
        var after = Before.Replace("utun8", "utun11", StringComparison.Ordinal);

        Assert.Empty(EngineFingerprint.Differences(Read(Before), Read(after)));
    }

    [Fact]
    public void An_interface_the_engine_picked_for_itself_may_differ_but_one_that_was_set_may_not()
    {
        var picked = Before.Replace("\"auto-route\":true", "\"auto-route\":true,\"auto-detect-interface\":true", StringComparison.Ordinal);
        var pinned = Before.Replace("\"auto-route\":true", "\"auto-route\":true,\"auto-detect-interface\":false", StringComparison.Ordinal);
        static string OnCable(string report) => report.Replace("\"en0\"", "\"en7\"", StringComparison.Ordinal);

        Assert.Empty(EngineFingerprint.Differences(Read(picked), Read(OnCable(picked))));
        Assert.Equal(["interface-name: \"en0\" -> \"en7\""], EngineFingerprint.Differences(Read(pinned), Read(OnCable(pinned))));

        // Switching the detection itself off is a change, and then the interface counts again.
        Assert.Equal(2, EngineFingerprint.Differences(Read(picked), Read(OnCable(pinned))).Count);
    }

    [Theory]
    [InlineData("\"mixed-port\":7890", "\"mixed-port\":7891", "mixed-port: 7890 -> 7891")]
    [InlineData("\"allow-lan\":true", "\"allow-lan\":false", "allow-lan: true -> false")]
    [InlineData("\"stack\":\"gVisor\"", "\"stack\":\"system\"", "tun.stack: \"gVisor\" -> \"system\"")]
    [InlineData("\"enable\":true", "\"enable\":false", "tun.enable: true -> false")]
    [InlineData("\"any:53\",", "", "tun.dns-hijack: [\"any:53\",\"tcp://any:53\"] -> [\"tcp://any:53\"]")]
    [InlineData("\"interface-name\":\"en0\",", "", "interface-name: \"en0\" -> (absent)")]
    public void Any_setting_that_makes_the_engine_work_here_is_noticed_when_it_changes(string original, string changed, string expected)
    {
        var differences = EngineFingerprint.Differences(Read(Before), Read(Before.Replace(original, changed, StringComparison.Ordinal)));

        Assert.Equal([expected], differences);
    }
}

public sealed class ReleaseManifestTests : IDisposable
{
    private readonly string _bundle = Directory.CreateTempSubdirectory("switchboard-manifest-").FullName;
    private readonly MacSystem _system = new(Directory.CreateTempSubdirectory("switchboard-manifest-root-").FullName);

    public ReleaseManifestTests()
    {
        Directory.CreateDirectory(Path.Combine(_bundle, "daemon"));
        File.WriteAllText(Path.Combine(_bundle, "daemon", "SwitchBoard.Daemon.dll"), "daemon");
        File.WriteAllText(Path.Combine(_bundle, "daemon", "appsettings.json"), "{}");
    }

    public void Dispose() => Directory.Delete(_bundle, recursive: true);

    private ReleaseManifest Describe() => ReleaseManifest.Describe("1.0.0", _bundle, path => path.EndsWith(".dll", StringComparison.Ordinal));

    [Fact]
    public void A_bundle_that_matches_its_manifest_verifies_and_round_trips()
    {
        var manifest = ReleaseManifest.Parse(Describe().ToJson());

        Assert.Equal(["daemon/SwitchBoard.Daemon.dll", "daemon/appsettings.json"], manifest.Files.Select(file => file.Path));
        Assert.True(manifest.Files[0].Executable);
        Assert.Empty(manifest.Verify(_system, _bundle));
    }

    // SECURITY INVARIANT: a bundle is installed only if it is exactly what its manifest says.
    [Fact]
    public void A_changed_a_missing_and_an_unlisted_file_are_each_reported()
    {
        var manifest = Describe();
        File.WriteAllText(Path.Combine(_bundle, "daemon", "SwitchBoard.Daemon.dll"), "tampered");
        File.Delete(Path.Combine(_bundle, "daemon", "appsettings.json"));
        File.WriteAllText(Path.Combine(_bundle, "daemon", "extra.dylib"), "planted");

        var problems = manifest.Verify(_system, _bundle);

        Assert.Equal(
            [
                "daemon/SwitchBoard.Daemon.dll: does not match its recorded hash.",
                "daemon/appsettings.json: missing.",
                "daemon/extra.dylib: present but not in the manifest.",
            ],
            problems);
    }

    // Finder writes this file into any folder it shows. It is the one exception, by exact name.
    [Fact]
    public void Finder_metadata_is_neither_listed_nor_a_reason_to_refuse_a_bundle()
    {
        File.WriteAllText(Path.Combine(_bundle, ".DS_Store"), "finder");
        File.WriteAllText(Path.Combine(_bundle, "daemon", ".DS_Store"), "finder");

        var manifest = Describe();

        Assert.Equal(["daemon/SwitchBoard.Daemon.dll", "daemon/appsettings.json"], manifest.Files.Select(file => file.Path));
        Assert.Empty(manifest.Verify(_system, _bundle));
    }

    [Theory]
    [InlineData("daemon/.DS_Store.dylib")]
    [InlineData("daemon/x.DS_Store")]
    [InlineData("daemon/.ds_store")]
    [InlineData("daemon/._SwitchBoard.Daemon.dll")]
    public void Nothing_that_merely_resembles_finder_metadata_is_exempt(string path)
    {
        var manifest = Describe();
        File.WriteAllText(Path.Combine(_bundle, path), "planted");

        Assert.Equal([$"{path}: present but not in the manifest."], manifest.Verify(_system, _bundle));
    }

    [Theory]
    [InlineData("../outside")]
    [InlineData("/etc/passwd")]
    [InlineData("daemon/../../outside")]
    [InlineData("daemon//double")]
    [InlineData("daemon\\backslash")]
    public void A_manifest_that_names_a_path_outside_the_bundle_is_refused(string path)
    {
        var manifest = new ReleaseManifest("1.0.0", [new ManifestFile(path, new string('0', 64), false)]);

        Assert.Contains(manifest.Verify(_system, _bundle), problem => problem.Contains("not a plain relative path", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("1.0.0", true)]
    [InlineData("2026.10.10-a1b2c3", true)]
    [InlineData("", false)]
    [InlineData("..", false)]
    [InlineData("1.0/../../x", false)]
    [InlineData("1.0 beta", false)]
    public void A_version_must_be_a_plain_name_because_it_becomes_a_directory(string version, bool safe)
    {
        Assert.Equal(safe, ReleaseManifest.IsSafeVersion(version));
    }
}

public sealed class JobTemplateTests
{
    private static readonly InstallSettings Defaults = new();

    private static XElement Dict(byte[] plist) => XDocument.Parse(System.Text.Encoding.UTF8.GetString(plist)).Root!.Element("dict")!;

    private static XElement Value(XElement dict, string key) =>
        dict.Elements("key").Single(element => element.Value == key).ElementsAfterSelf().First();

    // SECURITY INVARIANT: the engine's job has no environment and exactly these arguments.
    [Fact]
    public void The_engine_job_has_a_fixed_command_line_and_no_environment()
    {
        var dict = Dict(JobTemplates.EnginePlist(Defaults));

        Assert.Equal("local.switchboard.engine", Value(dict, "Label").Value);
        Assert.Equal(
            [
                "/Library/Application Support/SwitchBoard/engine/current/mihomo",
                "-d", "/Library/Application Support/SwitchBoard/engine-home",
                "-f", "/Library/Application Support/SwitchBoard/config/engine/config.yaml",
                "-ext-ctl-unix", "/Library/Application Support/SwitchBoard/run/engine/mihomo.sock",
            ],
            Value(dict, "ProgramArguments").Elements("string").Select(element => element.Value));
        Assert.DoesNotContain(dict.Elements("key"), key => key.Value is "EnvironmentVariables" or "UserName" or "GroupName");
        Assert.Equal("true", Value(dict, "RunAtLoad").Name.LocalName);
        Assert.Equal("true", Value(dict, "KeepAlive").Name.LocalName);
    }

    [Fact]
    public void The_daemon_job_runs_as_the_service_account_on_the_socket_with_the_engine_ui_merely_allowed()
    {
        var dict = Dict(JobTemplates.DaemonPlist(Defaults, formerControllerPort: 9097));
        var environment = Value(dict, "EnvironmentVariables");

        Assert.Equal("_switchboard", Value(dict, "UserName").Value);
        Assert.Equal("_switchboard", Value(dict, "GroupName").Value);
        Assert.Equal(
            ["/Library/Application Support/SwitchBoard/current/daemon/SwitchBoard.Daemon"],
            Value(dict, "ProgramArguments").Elements("string").Select(element => element.Value));
        Assert.Equal("unix:/Library/Application Support/SwitchBoard/run/engine/mihomo.sock", Value(environment, "Mihomo__Controller").Value);
        Assert.Equal("http://127.0.0.1:9097", Value(environment, "Mihomo__WatchedTcpControllers__0").Value);
        Assert.Equal("/Library/Application Support/SwitchBoard/data", Value(environment, "Storage__DataDirectory").Value);
        Assert.Equal("7780", Value(environment, "App__Port").Value);
        Assert.Equal("9090", Value(environment, "EngineUi__Port").Value);
        Assert.Equal("0", Value(environment, "DOTNET_EnableDiagnostics").Value);
        Assert.Equal("Production", Value(environment, "ASPNETCORE_ENVIRONMENT").Value);

        // The program is one executable that finds the root-owned runtime through this.
        Assert.Equal("/usr/local/share/dotnet", Value(environment, "DOTNET_ROOT").Value);
        Assert.Equal("true", Value(dict, "RunAtLoad").Name.LocalName);
    }

    // SECURITY INVARIANT: what a browser talks to runs as an account of its own, and is told only where the
    // dashboard's files are and which loopback port the daemon is on.
    [Fact]
    public void The_web_gateway_job_runs_as_its_own_account_and_knows_only_the_dashboard_and_the_daemons_port()
    {
        var dict = Dict(JobTemplates.WebPlist(Defaults));
        var environment = Value(dict, "EnvironmentVariables");

        Assert.Equal("local.switchboard.web", Value(dict, "Label").Value);
        Assert.Equal("_switchboard_web", Value(dict, "UserName").Value);
        Assert.Equal("_switchboard_web", Value(dict, "GroupName").Value);
        Assert.Equal(
            ["/Library/Application Support/SwitchBoard/current/web/SwitchBoard.WebGateway"],
            Value(dict, "ProgramArguments").Elements("string").Select(element => element.Value));
        Assert.Equal("7781", Value(environment, "Web__Port").Value);
        Assert.Equal("7780", Value(environment, "Web__DaemonPort").Value);
        Assert.Equal("/Library/Application Support/SwitchBoard/current/dashboard", Value(environment, "Web__DashboardDirectory").Value);
        Assert.Equal("0", Value(environment, "DOTNET_EnableDiagnostics").Value);

        // Nothing about the engine, its socket, or the database is given to it.
        Assert.DoesNotContain(environment.Elements("key"), key => key.Value.StartsWith("Mihomo", StringComparison.Ordinal) || key.Value.StartsWith("Storage", StringComparison.Ordinal) || key.Value.StartsWith("EngineUi", StringComparison.Ordinal));
        Assert.DoesNotContain("mihomo.sock", dict.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("/data", dict.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void Other_settings_are_filled_in_everywhere_and_no_template_word_is_left()
    {
        var settings = new InstallSettings
        {
            Prefix = "/opt/switchboard",
            LogDirectory = "/var/log/switchboard",
            LabelPrefix = "dev.example.sb",
            ServiceAccount = "_sbtest",
            DotnetRoot = "/opt/dotnet",
            ApiPort = 7001,
            EngineUiPort = 7002,
        };

        var rendered = new[] { JobTemplates.EnginePlist(settings), JobTemplates.DaemonPlist(settings, 7002), JobTemplates.Wrapper(settings), JobTemplates.WebPlist(settings) }
            .Select(System.Text.Encoding.UTF8.GetString)
            .ToList();

        Assert.All(rendered, text =>
        {
            Assert.DoesNotMatch("@[A-Z_]+@", text);
            Assert.DoesNotContain("/Library/Application Support", text, StringComparison.Ordinal);
            Assert.DoesNotContain("local.switchboard", text, StringComparison.Ordinal);
        });
        Assert.Contains("<string>dev.example.sb.engine</string>", rendered[0], StringComparison.Ordinal);
        Assert.Contains("<string>/opt/switchboard/engine/current/mihomo</string>", rendered[0], StringComparison.Ordinal);
        Assert.Contains("<string>_sbtest</string>", rendered[1], StringComparison.Ordinal);
        Assert.Contains("exec /usr/bin/sudo -u _sbtest", rendered[2], StringComparison.Ordinal);
        Assert.Contains("DOTNET_ROOT=\"/opt/dotnet\"", rendered[2], StringComparison.Ordinal);
        Assert.Contains("\"$PREFIX/current/cli/switchboard\" \"$@\"", rendered[2], StringComparison.Ordinal);
    }

    [Fact]
    public void The_system_itself_accepts_the_job_definitions_and_the_wrapper()
    {
        var directory = Directory.CreateTempSubdirectory("switchboard-templates-").FullName;
        try
        {
            var system = new MacSystem(directory);
            foreach (var (name, content) in new[] { ("engine.plist", JobTemplates.EnginePlist(Defaults)), ("daemon.plist", JobTemplates.DaemonPlist(Defaults, 9090)), ("web.plist", JobTemplates.WebPlist(Defaults)) })
            {
                File.WriteAllBytes(Path.Combine(directory, name), content);
                var lint = system.Run("/usr/bin/plutil", "-lint", Path.Combine(directory, name));
                Assert.True(lint.Succeeded, lint.Output + lint.Error);
            }

            File.WriteAllBytes(Path.Combine(directory, "switchboard"), JobTemplates.Wrapper(Defaults));
            var syntax = system.Run("/bin/sh", "-n", Path.Combine(directory, "switchboard"));
            Assert.True(syntax.Succeeded, syntax.Error);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }
}

public sealed class SettingsValidatorTests
{
    [Fact]
    public void The_default_settings_are_valid()
    {
        Assert.Empty(SettingsValidator.Validate(new InstallSettings()));
    }

    // SECURITY INVARIANT: no setting can add a key, a quote, or a command to a root-owned file.
    [Theory]
    [InlineData("/opt/switch\"board")]
    [InlineData("/opt/switch$(id)board")]
    [InlineData("/opt/switch`id`board")]
    [InlineData("/opt/switch\nboard")]
    [InlineData("/opt/switchboard</string><string>-post-up")]
    [InlineData("/opt/../etc")]
    [InlineData("relative/path")]
    [InlineData("/opt/switchboard/")]
    [InlineData("/opt/switch;board")]
    public void A_path_that_is_not_plain_is_refused(string path)
    {
        Assert.NotEmpty(SettingsValidator.Validate(new InstallSettings { Prefix = path }));
        Assert.NotEmpty(SettingsValidator.Validate(new InstallSettings { DotnetRoot = path }));
        Assert.NotEmpty(SettingsValidator.Validate(new InstallSettings { LogDirectory = path }));
    }

    [Theory]
    [InlineData("root")]
    [InlineData("work")]
    [InlineData("_root")]
    [InlineData("_Switch")]
    [InlineData("_sb -u root")]
    [InlineData("_")]
    public void The_service_account_must_be_a_role_account_name_of_its_own(string account)
    {
        Assert.NotEmpty(SettingsValidator.Validate(new InstallSettings { ServiceAccount = account }));
    }

    // SECURITY INVARIANT: the web gateway never shares the daemon's account.
    [Fact]
    public void The_web_account_must_be_a_role_account_other_than_the_daemons()
    {
        Assert.NotEmpty(SettingsValidator.Validate(new InstallSettings { WebAccount = "_switchboard" }));
        Assert.NotEmpty(SettingsValidator.Validate(new InstallSettings { WebAccount = "work" }));
        Assert.NotEmpty(SettingsValidator.Validate(new InstallSettings { WebAccount = "_www" }));
        Assert.Empty(SettingsValidator.Validate(new InstallSettings { WebAccount = "_sb_web", ServiceAccount = "_sb" }));
    }

    [Theory]
    [InlineData(7780)]
    [InlineData(9090)]
    [InlineData(80)]
    public void The_web_port_must_be_unprivileged_and_its_own(int port)
    {
        Assert.NotEmpty(SettingsValidator.Validate(new InstallSettings { WebPort = port }));
    }

    [Theory]
    [InlineData("local switchboard")]
    [InlineData("local.switchboard</string>")]
    [InlineData(".leading")]
    [InlineData("")]
    public void A_label_prefix_must_be_dot_separated_words(string label)
    {
        Assert.NotEmpty(SettingsValidator.Validate(new InstallSettings { LabelPrefix = label }));
    }

    [Theory]
    [InlineData(80, 9090)]
    [InlineData(7780, 70000)]
    [InlineData(7780, 7780)]
    public void Ports_must_be_unprivileged_and_distinct(int api, int engineUi)
    {
        Assert.NotEmpty(SettingsValidator.Validate(new InstallSettings { ApiPort = api, EngineUiPort = engineUi }));
    }

    [Theory]
    [InlineData(755, false)]
    [InlineData(750, false)]
    [InlineData(700, false)]
    [InlineData(775, true)]
    [InlineData(757, true)]
    [InlineData(1777, true)]
    public void A_directory_others_can_write_is_recognised(int mode, bool writable)
    {
        Assert.Equal(writable, SafeLocationStep.IsWritableByOthers(mode));
    }
}
