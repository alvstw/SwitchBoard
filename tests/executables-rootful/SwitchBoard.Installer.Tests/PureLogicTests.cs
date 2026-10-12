using System.Diagnostics;
using System.Text.Json;
using System.Xml.Linq;
using SwitchBoard.Installer.Engine;
using SwitchBoard.Installer.Hosting;
using SwitchBoard.Installer.Launchd;
using SwitchBoard.Installer.Release;
using SwitchBoard.Installer.Steps;
using SwitchBoard.Transport;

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

public sealed class ReleaseOrderTests
{
    /// <summary>
    /// Releases as the order has them, lowest first. For one number: each alpha, then each beta, then the version
    /// itself. A dev build stands just below what it is on the way to, and above everything below that. Numbers
    /// come before all of it, and are numbers: 0.10.0 is above 0.9.0, and alpha.10 above alpha.2.
    /// </summary>
    private static readonly string[] LowestFirst =
    [
        "0.2.0",
        "0.2.1",
        "0.3.0-alpha.1",
        "0.3.0-alpha.2",
        "0.3.0-alpha.10",
        "0.3.0-beta.1",
        "0.3.0-beta.2-dev.20261012T004501Z",
        "0.3.0-beta.2-dev.20261012T004502Z",
        "0.3.0-beta.2",
        "0.3.0-dev.20261011T000000Z",
        "0.3.0",
        "0.3.1-alpha.1-dev.20261101T120000Z",
        "0.3.1-alpha.1",
        "0.3.1",
        "0.9.0",
        "0.10.0-beta.1",
        "0.10.0",
        "1.0.0-dev.20270101T000000Z",
        "1.0.0",
    ];

    public static TheoryData<string, string> EveryPair()
    {
        var pairs = new TheoryData<string, string>();
        for (var lower = 0; lower < LowestFirst.Length; lower++)
        {
            for (var higher = lower + 1; higher < LowestFirst.Length; higher++)
            {
                pairs.Add(LowestFirst[lower], LowestFirst[higher]);
            }
        }

        return pairs;
    }

    // SECURITY INVARIANT: an installation only moves forward. A release that stands lower in the order than the
    // one installed is never installed over it, and that holds between the stages of one version as between
    // versions: an alpha is older than a beta, a beta is older than the version it led to, and a dev build is
    // older than what it was on the way to. Every pair of the order is tried, each way.
    [Theory]
    [MemberData(nameof(EveryPair))]
    public void A_release_that_stands_higher_may_follow_and_one_that_stands_lower_is_refused_with_the_way_back(string lower, string higher)
    {
        Assert.Null(ReleaseOrder.Refusal(installed: lower, offered: higher));

        var refusal = ReleaseOrder.Refusal(installed: higher, offered: lower);
        Assert.NotNull(refusal);
        Assert.Contains($"Release {lower} is older than release {higher}, which is installed", refusal, StringComparison.Ordinal);
        Assert.Contains("use 'rollback'", refusal, StringComparison.Ordinal);
    }

    // The same release may be installed again, whatever its name is: that changes nothing in the order.
    [Theory]
    [InlineData("1.0.0")]
    [InlineData("0.3.0-beta.1")]
    [InlineData("0.3.0-alpha.2")]
    [InlineData("0.3.0-beta.2-dev.20261012T004502Z")]
    [InlineData("nightly")]
    public void The_same_release_may_be_installed_again(string release)
    {
        Assert.Null(ReleaseOrder.Refusal(release, release));
    }

    // What the owner asked of the order: a beta is never installed over the release it led to, nor an alpha over
    // a beta. Before the order knew of stages, 0.3.0-beta.1 and 0.3.0 were one place and either went over the other.
    [Theory]
    [InlineData("0.3.0", "0.3.0-beta.1")]
    [InlineData("0.3.0", "0.3.0-beta.2")]
    [InlineData("0.3.0", "0.3.0-alpha.1")]
    [InlineData("0.3.0-beta.1", "0.3.0-alpha.9")]
    [InlineData("0.3.0-beta.2", "0.3.0-beta.1")]
    [InlineData("0.3.0-alpha.3", "0.3.0-alpha.2")]
    public void A_stage_of_a_version_is_not_installed_over_what_came_after_it(string installed, string offered)
    {
        Assert.Contains($"Release {offered} is older than release {installed}", ReleaseOrder.Refusal(installed, offered), StringComparison.Ordinal);
        Assert.Null(ReleaseOrder.Refusal(installed: offered, offered: installed));
    }

    // The way a Mac takes from the oldest release that can be upgraded to a version: each step forward goes,
    // and each step back is refused.
    [Theory]
    [InlineData("0.2.1", "0.3.0-beta.1")]
    [InlineData("0.3.0-beta.1", "0.3.0-beta.2")]
    [InlineData("0.3.0-beta.2", "0.3.0")]
    public void The_way_from_the_oldest_upgradable_release_to_a_version_goes_forward_and_never_back(string from, string to)
    {
        Assert.Null(ReleaseOrder.Refusal(installed: from, offered: to));
        Assert.Contains($"Release {from} is older than release {to}", ReleaseOrder.Refusal(installed: to, offered: from), StringComparison.Ordinal);
    }

    // A dev build is on the way to a version, so it is installed over the release before that version, and
    // that version's own release is installed over it. This is not semantic versioning's own precedence, which
    // would put what follows "beta.2" above beta.2: here nothing may go backwards.
    [Theory]
    [InlineData("0.3.0-beta.1", "0.3.0-beta.2-dev.20261012T004502Z", "0.3.0-beta.2")]
    [InlineData("0.3.0-beta.2", "0.3.0-dev.20261012T004502Z", "0.3.0")]
    [InlineData("0.2.1", "0.3.0-alpha.1-dev.20261012T004502Z", "0.3.0-alpha.1")]
    [InlineData("0.3.0", "0.3.1-dev.20261012T004502Z", "0.3.1")]
    public void A_dev_build_goes_over_the_release_before_it_and_under_the_release_it_leads_to(string before, string dev, string leadsTo)
    {
        Assert.Null(ReleaseOrder.Refusal(installed: before, offered: dev));
        Assert.Null(ReleaseOrder.Refusal(installed: dev, offered: leadsTo));
        Assert.NotNull(ReleaseOrder.Refusal(installed: dev, offered: before));
        Assert.NotNull(ReleaseOrder.Refusal(installed: leadsTo, offered: dev));
    }

    [Fact]
    public void Two_dev_builds_of_one_version_are_ordered_by_their_time()
    {
        var (earlier, later) = ("0.3.0-dev.20261012T004502Z", "0.3.0-dev.20261012T004503Z");

        Assert.Null(ReleaseOrder.Refusal(installed: earlier, offered: later));
        Assert.Contains($"Release {earlier} is older than release {later}", ReleaseOrder.Refusal(installed: later, offered: earlier), StringComparison.Ordinal);

        // By the day before the hour: a build of the last second of a year is before one of the next year's first.
        Assert.Null(ReleaseOrder.Refusal(installed: "0.3.0-dev.20261231T235959Z", offered: "0.3.0-dev.20270101T000000Z"));
    }

    // Two names that are not in an order: neither is installed over the other. A name is in the order only in
    // the forms a version and a dev build have, written the one way each is written.
    [Theory]
    [InlineData("nightly")]
    [InlineData("v2")]
    [InlineData("2")]
    [InlineData("1.0")]
    [InlineData("1.2.3.4")]
    [InlineData("01.2.3")]
    [InlineData("1.0.0+rebuilt")]
    [InlineData("2.0.0-check")]
    [InlineData("2.0.0-next")]
    [InlineData("2.0.0-try")]
    [InlineData("2.0.0-rc.1")]
    [InlineData("2.0.0-beta")]
    [InlineData("2.0.0-beta.0")]
    [InlineData("2.0.0-beta.01")]
    [InlineData("2.0.0-Beta.1")]
    [InlineData("2.0.0-beta.1-alpha.1")]
    [InlineData("2.0.0-adhoc.20261011T134502Z")]
    [InlineData("2.0.0-dev")]
    [InlineData("2.0.0-dev.2026")]
    [InlineData("2.0.0-dev.20261012T004502Z-beta.1")]
    [InlineData("2.0.0 ")]
    [InlineData("")]
    [InlineData("1.0.0\n")]
    [InlineData("2.0.0\n")]
    [InlineData("2.0.0-beta.1\n")]
    [InlineData("2.0.0-dev.20261012T004502Z\n")]
    [InlineData("\n2.0.0")]
    [InlineData("2.0.0-dev.20261399T996199Z")]
    [InlineData("2.0.0-dev.20260230T000000Z")]
    [InlineData("2.0.0-dev.20270229T000000Z")]
    [InlineData("2.0.0-dev.20260431T120000Z")]
    [InlineData("2.0.0-dev.20261012T240000Z")]
    [InlineData("2.0.0-dev.20261012T126000Z")]
    [InlineData("2.0.0-dev.20261012T120060Z")]
    [InlineData("2.0.0-dev.20260012T120000Z")]
    [InlineData("2.0.0-dev.20261300T120000Z")]
    [InlineData("2.0.0-dev.00000101T000000Z")]
    public void A_name_that_cannot_be_placed_is_refused_both_ways_and_never_taken_for_newer(string unplaced)
    {
        Assert.Contains("one of the two names is not a version", ReleaseOrder.Refusal(installed: "1.0.0", offered: unplaced), StringComparison.Ordinal);
        Assert.Contains("one of the two names is not a version", ReleaseOrder.Refusal(installed: unplaced, offered: "1.0.0"), StringComparison.Ordinal);
        Assert.Null(ReleaseOrder.Numbered(unplaced));
        Assert.Null(ReleaseOrder.Place(unplaced));
    }

    // SECURITY INVARIANT: a name is in the order only as itself, to its very end. A name with a line's end after it
    // is another name, which the order does not place: were it taken for the name without, the two would stand
    // in one place, and each would be installed over the other.
    [Theory]
    [InlineData("1.0.0")]
    [InlineData("0.3.0-beta.1")]
    [InlineData("0.3.0-beta.2-dev.20261012T004502Z")]
    public void A_name_with_a_lines_end_after_it_is_not_the_name_without(string name)
    {
        Assert.NotNull(ReleaseOrder.Place(name));
        Assert.All(new[] { "\n", "\r\n", "\r" }, ending =>
        {
            Assert.Null(ReleaseOrder.Place(name + ending));
            Assert.Contains("one of the two names is not a version", ReleaseOrder.Refusal(installed: name, offered: name + ending), StringComparison.Ordinal);
            Assert.Contains("one of the two names is not a version", ReleaseOrder.Refusal(installed: name + ending, offered: name), StringComparison.Ordinal);
        });
    }

    // SECURITY INVARIANT: a dev build's time is a moment that was, in UTC, and not only eight digits and six. A
    // time that never was, a thirteenth month, a ninety-ninth day, a sixty-first minute, would stand above every
    // dev build really made that year, and nothing built after it could be installed over it.
    [Theory]
    [InlineData("20261012T004502Z")]
    [InlineData("20280229T235959Z")]
    [InlineData("20261231T235959Z")]
    [InlineData("20270101T000000Z")]
    public void A_dev_builds_time_is_a_real_moment(string time)
    {
        Assert.Equal(time, ReleaseOrder.Place("0.3.0-dev." + time)!.Value.DevTime);
        Assert.Equal(time, ReleaseOrder.Place("0.3.0-beta.2-dev." + time)!.Value.DevTime);
    }

    // And one that is no moment never stands above one that is: it is not in the order at all.
    [Theory]
    [InlineData("20261399T996199Z")]
    [InlineData("20269999T999999Z")]
    public void A_time_that_never_was_does_not_stand_above_a_dev_build_that_was_made(string never)
    {
        var (made, unreal) = ("0.3.0-dev.20261231T235959Z", "0.3.0-dev." + never);

        Assert.Null(ReleaseOrder.Place(unreal));
        Assert.NotNull(ReleaseOrder.Refusal(installed: made, offered: unreal));
        Assert.NotNull(ReleaseOrder.Refusal(installed: unreal, offered: made));
        Assert.Null(ReleaseOrder.Refusal(installed: made, offered: "0.3.0"));
    }

    // The number of a release is asked where only the number matters: whether an installation is of the oldest
    // release that can be upgraded in place, or of a later one, whatever stage or build of it it is.
    [Theory]
    [InlineData("0.2.1", "0.2.1")]
    [InlineData("0.3.0-beta.1", "0.3.0")]
    [InlineData("0.3.0-alpha.12", "0.3.0")]
    [InlineData("0.3.0-beta.2-dev.20261012T004502Z", "0.3.0")]
    [InlineData("10.20.30", "10.20.30")]
    public void The_number_of_a_release_is_its_three_numbers_whatever_follows_them(string release, string number)
    {
        Assert.Equal(Version.Parse(number), ReleaseOrder.Numbered(release));
    }
}

public sealed class ReleaseManifestTests : IDisposable
{
    private readonly string _bundle = Directory.CreateTempSubdirectory("switchboard-manifest-").FullName;
    private readonly string _root = Directory.CreateTempSubdirectory("switchboard-manifest-root-").FullName;
    private readonly MacSystem _system;

    public ReleaseManifestTests()
    {
        _system = new MacSystem(_root);
        Directory.CreateDirectory(Path.Combine(_bundle, "daemon"));
        File.WriteAllText(Path.Combine(_bundle, "daemon", "SwitchBoard.Daemon.dll"), "daemon");
        File.WriteAllText(Path.Combine(_bundle, "daemon", "appsettings.json"), "{}");
    }

    public void Dispose()
    {
        Directory.Delete(_bundle, recursive: true);
        Directory.Delete(_root, recursive: true);
    }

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

        // The program is one executable with the .NET runtime inside its own file, so its job names none on the
        // Mac, and nothing of the job's is for the "dotnet" command, which no program of a release is run through.
        Assert.DoesNotContain(environment.Elements("key"), key => key.Value.StartsWith("DOTNET_ROOT", StringComparison.Ordinal) || key.Value == "DOTNET_CLI_TELEMETRY_OPTOUT");
        Assert.Equal("true", Value(dict, "RunAtLoad").Name.LocalName);
    }

    // What a job is told is exactly where the installer puts it: the two are written in different files, and
    // a program that is told of a path that is not there does not start.
    [Fact]
    public void The_daemon_job_names_the_identity_the_scratch_directory_and_the_log_directory_the_installer_makes()
    {
        var layout = new Layout(Defaults);
        var environment = Value(Dict(JobTemplates.DaemonPlist(Defaults, formerControllerPort: 9090)), "EnvironmentVariables");

        Assert.Equal(layout.DaemonCertificate, Value(environment, "Transport__Certificate").Value);
        Assert.Equal(layout.DaemonKey, Value(environment, "Transport__Key").Value);
        Assert.Equal(layout.DaemonKeyScratch, Value(environment, "Transport__KeyScratch").Value);
        Assert.Equal(layout.DaemonLogDirectory, Value(environment, "App__LogDirectory").Value);

        Assert.Equal("/Library/Application Support/SwitchBoard/identity/daemon.crt", layout.DaemonCertificate);
        Assert.Equal("/Library/Application Support/SwitchBoard/identity/daemon/daemon.key", layout.DaemonKey);
        Assert.Equal("/Library/Application Support/SwitchBoard/run/daemon/scratch", layout.DaemonKeyScratch);
        Assert.Equal("/Library/Logs/SwitchBoard/daemon", layout.DaemonLogDirectory);

        // The program takes that directory under one name and no other, and empties it at every start.
        Assert.Equal(ServingKeyScratch.DirectoryName, Path.GetFileName(layout.DaemonKeyScratch));
        Assert.Equal(ServingKeyScratch.DirectoryName, Path.GetFileName(layout.WebKeyScratch));

        // What launchd itself writes stays beside the program's own log, for what is said before it can log.
        Assert.Equal("/Library/Logs/SwitchBoard/daemon.log", Value(Dict(JobTemplates.DaemonPlist(Defaults, 9090)), "StandardErrorPath").Value);
    }

    [Fact]
    public void The_web_gateway_job_names_its_own_identity_and_of_the_daemon_only_the_certificate()
    {
        var layout = new Layout(Defaults);
        var dict = Dict(JobTemplates.WebPlist(Defaults));
        var environment = Value(dict, "EnvironmentVariables");

        Assert.Equal(layout.DashboardCertificate, Value(environment, "Transport__Certificate").Value);
        Assert.Equal(layout.DashboardKey, Value(environment, "Transport__Key").Value);
        Assert.Equal(layout.WebKeyScratch, Value(environment, "Transport__KeyScratch").Value);
        Assert.Equal(layout.DaemonCertificate, Value(environment, "Web__DaemonCertificate").Value);
        Assert.Equal(layout.WebLogDirectory, Value(environment, "Web__LogDirectory").Value);

        Assert.Equal("/Library/Application Support/SwitchBoard/identity/dashboard.crt", layout.DashboardCertificate);
        Assert.Equal("/Library/Application Support/SwitchBoard/identity/web/dashboard.key", layout.DashboardKey);
        Assert.Equal("/Library/Application Support/SwitchBoard/identity/dashboard.previous.crt", layout.PreviousDashboardCertificate);
        Assert.Equal("/Library/Application Support/SwitchBoard/run/web/scratch", layout.WebKeyScratch);
        Assert.Equal("/Library/Logs/SwitchBoard/web", layout.WebLogDirectory);

        // SECURITY INVARIANT: what a browser talks to is never told where the daemon's key is.
        Assert.DoesNotContain(layout.DaemonKey, dict.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(layout.DaemonKeyDirectory + "/", dict.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(layout.DaemonKeyScratch, dict.ToString(), StringComparison.Ordinal);
    }

    private static List<Dictionary<string, string>> Sockets(XElement dict, string name) =>
        [
            .. Value(Value(dict, "Sockets"), name).Elements("dict").Select(socket => socket.Elements("key").ToDictionary(
                key => key.Value,
                key => key.ElementsAfterSelf().First().Value)),
        ];

    // launchd makes these sockets when the job is loaded and hands them to the program, which asks for them
    // by the name they are declared under.
    [Fact]
    public void Each_serving_job_declares_two_stream_sockets_on_its_own_port_under_the_name_its_program_asks_by()
    {
        var daemon = Dict(JobTemplates.DaemonPlist(Defaults, 9090));
        var web = Dict(JobTemplates.WebPlist(Defaults));

        Assert.Equal([SocketNames.Daemon], Value(daemon, "Sockets").Elements("key").Select(key => key.Value));
        Assert.Equal([SocketNames.Dashboard], Value(web, "Sockets").Elements("key").Select(key => key.Value));

        foreach (var (sockets, port) in new[] { (Sockets(daemon, SocketNames.Daemon), "7780"), (Sockets(web, SocketNames.Dashboard), "7781") })
        {
            Assert.Equal(2, sockets.Count);
            Assert.Equal(["127.0.0.1", "::1"], sockets.Select(socket => socket["SockNodeName"]));
            Assert.Equal(["IPv4", "IPv6"], sockets.Select(socket => socket["SockFamily"]));
            Assert.All(sockets, socket =>
            {
                Assert.Equal("stream", socket["SockType"]);
                Assert.Equal("TCP", socket["SockProtocol"]);
                Assert.Equal(port, socket["SockServiceName"]);
            });
        }

        // The engine listens for itself, on what its own configuration says, and declares nothing here.
        Assert.DoesNotContain(Dict(JobTemplates.EnginePlist(Defaults)).Elements("key"), key => key.Value == "Sockets");
    }

    public static TheoryData<string, InstallSettings> SettingsOfEveryKind => new()
    {
        { "the defaults", new InstallSettings() },
        { "other ports", new InstallSettings { ApiPort = 18080, WebPort = 18081, EngineUiPort = 18082 } },
        { "another place", new InstallSettings { Prefix = "/opt/0.0.0.0", LogDirectory = "/var/log/0.0.0.0", LabelPrefix = "example.any" } },
        { "other accounts", new InstallSettings { ServiceAccount = "_sb", WebAccount = "_sb_web" } },

        // Settings the installer would refuse before it wrote anything. Even these open nothing.
        { "an address for a place", new InstallSettings { Prefix = "/0.0.0.0", LogDirectory = "/192.168.1.20", LabelPrefix = "0.0.0.0" } },
        { "markup for a place", new InstallSettings { Prefix = "/x</string><key>SockNodeName</key><string>0.0.0.0", LabelPrefix = "a</string></dict><dict><key>SockNodeName</key><string>0.0.0.0" } },
        { "a port that is none", new InstallSettings { ApiPort = 0, WebPort = -1 } },
    };

    // SECURITY INVARIANT: a socket that a job declares is on this Mac's loopback and on nothing else, whatever
    // the settings say. The addresses are written in the definition and are no setting's to change; every
    // socket names one, because a socket that names none is bound to every interface; and no job declares a
    // socket of any other kind.
    [Theory]
    [MemberData(nameof(SettingsOfEveryKind))]
    public void A_socket_a_job_declares_is_on_loopback_and_on_nothing_else_whatever_the_settings_say(string what, InstallSettings settings)
    {
        string[] allowed = ["SockType", "SockProtocol", "SockFamily", "SockNodeName", "SockServiceName"];
        var declared = 0;

        foreach (var rendered in new[] { JobTemplates.EnginePlist(settings), JobTemplates.DaemonPlist(settings, settings.EngineUiPort), JobTemplates.WebPlist(settings) })
        {
            var document = XDocument.Parse(System.Text.Encoding.UTF8.GetString(rendered));

            // Wherever in the definition it is said, not only where it is expected: every dictionary that says
            // anything about a socket is one of the two declared under Sockets, and says only this.
            var sockets = document.Descendants("dict").Where(dict => dict.Elements("key").Any(key => key.Value.StartsWith("Sock", StringComparison.Ordinal) && key.Value != "Sockets")).ToList();
            Assert.True(document.Descendants("key").Count(key => key.Value == "Sockets") <= 1, $"With {what}, a definition declares sockets in more than one place.");
            Assert.All(sockets, socket =>
            {
                var said = socket.Elements("key").ToDictionary(key => key.Value, key => key.ElementsAfterSelf().First().Value);
                Assert.True(said.Keys.All(allowed.Contains), $"With {what}, a socket says {string.Join(", ", said.Keys)}.");
                Assert.True(said.TryGetValue("SockNodeName", out var address), $"With {what}, a socket names no address, and would be bound to every one.");
                Assert.True(System.Net.IPAddress.TryParse(address, out var parsed) && System.Net.IPAddress.IsLoopback(parsed), $"With {what}, a socket is on {address}.");
                Assert.Contains(address, new[] { "127.0.0.1", "::1" });
                Assert.Equal("stream", said["SockType"]);
                Assert.Equal("Sockets", socket.Parent!.Parent!.ElementsBeforeSelf("key").Last().Value);
                declared++;
            });

            // And nothing in a definition says it by another key that launchd knows a socket or a listener by.
            Assert.DoesNotContain(document.Descendants("key"), key => key.Value is "SockPathName" or "SockPassive" or "Bonjour" or "MulticastGroup" or "SecureSocketWithKey" or "inetdCompatibility" or "MachServices");
        }

        Assert.Equal(4, declared);
    }

    // A setting that is not plain never reaches a definition: the installer refuses it first. Rendered all the
    // same, it is text in a string and adds no key.
    [Fact]
    public void A_setting_that_carries_markup_adds_nothing_to_a_definition()
    {
        var hostile = new InstallSettings { Prefix = "/x</string><key>SockNodeName</key><string>0.0.0.0" };

        Assert.NotEmpty(SettingsValidator.Validate(hostile));
        var environment = Value(Dict(JobTemplates.DaemonPlist(hostile, 9090)), "EnvironmentVariables");
        Assert.Equal("/x</string><key>SockNodeName</key><string>0.0.0.0/identity/daemon.crt", Value(environment, "Transport__Certificate").Value);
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
        Assert.Contains("exec /usr/bin/sudo -k -u _sbtest", rendered[2], StringComparison.Ordinal);

        // Nothing that is written for a Mac names a .NET runtime on it: every program has its own inside it.
        Assert.All(rendered, text => Assert.DoesNotContain("DOTNET_ROOT", text, StringComparison.Ordinal));
        Assert.Contains("DOTNET_EnableDiagnostics=0", rendered[2], StringComparison.Ordinal);
        Assert.Contains("\"$PREFIX/current/cli/switchboard\" \"$@\"", rendered[2], StringComparison.Ordinal);
    }

    // SECURITY INVARIANT: every run through sudo asks again. sudo is told, with -k, to leave alone the ticket
    // it keeps for a few minutes after a password: it neither uses one nor renews one.
    [Fact]
    public void The_wrapper_runs_the_command_through_sudo_once_and_never_on_a_ticket_sudo_kept()
    {
        var commands = System.Text.Encoding.UTF8.GetString(JobTemplates.Wrapper(Defaults))
            .Split('\n')
            .Where(line => !line.TrimStart().StartsWith('#') && line.Contains("sudo", StringComparison.Ordinal))
            .ToList();

        Assert.Equal(["exec /usr/bin/sudo -k -u _switchboard \\"], commands);
    }

    // SECURITY INVARIANT: the command never runs from the directory it was typed in. It goes to one that only
    // root can write before anything else is started, so that nothing found beside the caller is loaded as the
    // service's account.
    [Fact]
    public void The_wrapper_leaves_the_callers_directory_before_it_starts_anything()
    {
        var steps = System.Text.Encoding.UTF8.GetString(JobTemplates.Wrapper(Defaults))
            .Split('\n')
            .Select(line => line.Trim())
            .Where(line => line.Length > 0 && !line.StartsWith('#'))
            .ToList();

        Assert.Contains("cd /", steps);
        Assert.True(steps.IndexOf("cd /") < steps.FindIndex(step => step.StartsWith("exec ", StringComparison.Ordinal)));

        // It starts the command in one of two ways and in no third: as whoever typed it for basic words and
        // the three about that account's trust settings, and as the service's account for everything else.
        Assert.Equal(
            ["exec /usr/bin/env -i \\", "exec /usr/bin/sudo -k -u _switchboard \\"],
            steps.Where(step => step.StartsWith("exec ", StringComparison.Ordinal)));
        Assert.DoesNotContain(steps, step => step.Contains("eval ", StringComparison.Ordinal) || step.Contains("$(", StringComparison.Ordinal) || step.Contains('`'));
    }

    /// <summary>
    /// The wrapper as the installer writes it, run for real with stand-ins for the two things it starts: the
    /// installed command, and sudo. Each stand-in writes down how it was started and does nothing else, so no
    /// password is asked and nothing runs as anyone but whoever runs the test.
    /// </summary>
    private sealed class WrapperTrial : IDisposable
    {
        private readonly string _directory = Directory.CreateTempSubdirectory("switchboard-wrapper-").FullName;

        public WrapperTrial()
        {
            Prefix = Path.Combine(_directory, "prefix");
            var command = Path.Combine(Prefix, "current", "cli", "switchboard");
            var sudo = Path.Combine(_directory, "sudo");
            Directory.CreateDirectory(Path.GetDirectoryName(command)!);

            Script(command, $$"""
                #!/usr/bin/perl
                use strict;
                use warnings;
                use Cwd qw(getcwd);
                open my $record, '>', '{{Written}}' or die "Could not write the trial record";
                print {$record} "started=as whoever typed it\ndirectory=", getcwd(), "\n";
                for my $field ([certificate => 'SWITCHBOARD_DASHBOARD_CERTIFICATE'], [port => 'Web__Port'],
                    [diagnostics => 'DOTNET_EnableDiagnostics'], [store => 'Storage__DataDirectory'],
                    [engine => 'Mihomo__Controller'], [fallback => 'SWITCHBOARD_DATA_DIR'], [startup => 'SWITCHBOARD_CLI_STARTUP']) {
                    print {$record} $field->[0], "=", $ENV{$field->[1]} // 'not said', "\n";
                }
                print {$record} "count=", scalar(@ARGV), "\n";
                for my $word (@ARGV) { print {$record} "word=", unpack('H*', $word), "\n"; }
                open my $environment, '>', '{{_directory}}/environment' or die "Could not write the trial environment";
                for my $name (sort keys %ENV) { print {$environment} "$name=$ENV{$name}\n"; }
                """);
            Script(sudo, $$"""
                #!/usr/bin/perl
                use strict;
                use warnings;
                use Cwd qw(getcwd);
                print STDERR "sudo stand-in started\n";
                open my $record, '>', '{{Written}}' or die "Could not write the trial record";
                print {$record} "started=through sudo\ndirectory=", getcwd(), "\ncount=", scalar(@ARGV), "\n";
                for my $word (@ARGV) { print {$record} "word=", unpack('H*', $word), "\n"; }
                """);

            var rendered = System.Text.Encoding.UTF8.GetString(JobTemplates.Wrapper(new InstallSettings { Prefix = Prefix, WebPort = 7999 }));
            var standingIn = rendered.Replace("/usr/bin/sudo", sudo, StringComparison.Ordinal);

            // The real sudo is never started by a test: the one place that names it now names the stand-in.
            Assert.Contains("exec /usr/bin/sudo -k -u _switchboard \\\n", rendered, StringComparison.Ordinal);
            Assert.DoesNotContain("/usr/bin/sudo", standingIn, StringComparison.Ordinal);
            Assert.DoesNotContain("sudo", standingIn.Replace(sudo, string.Empty, StringComparison.Ordinal).Split('\n').Where(line => !line.TrimStart().StartsWith('#')).Aggregate(string.Empty, string.Concat), StringComparison.Ordinal);

            Script(Path.Combine(_directory, "switchboard"), standingIn.TrimEnd('\n'));
        }

        public string Prefix { get; }

        public Dictionary<string, string> Inherited { get; } = [];

        public bool ClearEnvironment { get; set; }

        public IReadOnlyList<string> Environment => File.ReadAllLines(Path.Combine(_directory, "environment"));

        public bool Marked => File.Exists(Path.Combine(_directory, "mark"));

        public string SearchDirectory => Path.Combine(_directory, "search");

        public void HostileEnvironment(string path)
        {
            var startup = Path.Combine(_directory, "startup");
            File.WriteAllText(startup, $"/usr/bin/touch '{_directory}/mark'\n");
            Directory.CreateDirectory(SearchDirectory);
            foreach (var command in new[] { "sudo", "env", "printf" })
            {
                Script(Path.Combine(SearchDirectory, command), $"#!/bin/dash\n/usr/bin/touch '{_directory}/mark'");
            }

            Inherited["SHELLOPTS"] = "noexec";
            Inherited["BASH_ENV"] = startup;
            Inherited["ENV"] = startup;
            Inherited["IFS"] = "/:x";
            Inherited["PATH"] = path;
            Inherited["CDPATH"] = SearchDirectory;
            foreach (var command in new[] { "cd", "printf", "exec", "unset", "export", "[", "set", "break" })
            {
                Inherited[$"BASH_FUNC_{command}%%"] = $"() {{ /usr/bin/touch '{_directory}/mark'; }}";
            }
        }

        public string Error { get; private set; } = string.Empty;

        private string Written => Path.Combine(_directory, "started");

        /// <summary>Runs the wrapper with words, from a directory that is not the root, and says how the command was started.</summary>
        public IReadOnlyList<string> Run(params string[] words)
        {
            File.Delete(Written);
            var start = new ProcessStartInfo(Path.Combine(_directory, "switchboard"))
            {
                WorkingDirectory = _directory,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            foreach (var word in words)
            {
                start.ArgumentList.Add(word);
            }

            if (ClearEnvironment)
            {
                start.Environment.Clear();
            }

            start.Environment["Storage__DataDirectory"] = "/a caller/store";
            start.Environment["SWITCHBOARD_DATA_DIR"] = "/a caller/fallback";
            start.Environment["Mihomo__Controller"] = "unix:/a caller/controller.sock";
            start.Environment["SWITCHBOARD_CLI_STARTUP"] = "a caller's value";
            foreach (var (name, value) in Inherited)
            {
                start.Environment[name] = value;
            }

            using var process = Process.Start(start) ?? throw new InvalidOperationException("The wrapper trial did not start.");
            var output = process.StandardOutput.ReadToEndAsync();
            var error = process.StandardError.ReadToEndAsync();
            process.WaitForExit();
            Assert.Equal(0, process.ExitCode);
            Assert.Empty(output.GetAwaiter().GetResult());
            Error = error.GetAwaiter().GetResult();
            var lines = File.ReadAllLines(Written);
            var count = Assert.Single(lines, line => line.StartsWith("count=", StringComparison.Ordinal));
            var encoded = lines.Where(line => line.StartsWith("word=", StringComparison.Ordinal)).ToArray();
            Assert.Equal(int.Parse(count["count=".Length..], System.Globalization.CultureInfo.InvariantCulture), encoded.Length);
            Assert.Equal(words.Length + (lines[0] == "started=through sudo" ? 8 : 0), encoded.Length);
            return [.. lines.TakeWhile(line => !line.StartsWith("count=", StringComparison.Ordinal)),
                .. encoded.Select(line => "word=" + System.Text.Encoding.UTF8.GetString(Convert.FromHexString(line["word=".Length..])))];
        }

        public void Dispose() => Directory.Delete(_directory, recursive: true);

        private static void Script(string path, string script)
        {
            File.WriteAllText(path, script + "\n");
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
    }

    // SECURITY INVARIANT: the three words about the dashboard's certificate change the trust settings of
    // whoever runs them, so they run as the person who typed them and never through sudo. They are told where
    // the certificate is and where the dashboard is served, and nothing of the store or of the engine.
    [Theory]
    [InlineData("show")]
    [InlineData("trust")]
    [InlineData("untrust")]
    public void The_three_words_about_the_dashboards_certificate_run_as_whoever_typed_them_and_never_through_sudo(string word)
    {
        using var trial = new WrapperTrial();

        var started = trial.Run("platform", "dashboard", word, "--certificate", "/a path/with spaces.crt");

        Assert.Equal(
            [
                "started=as whoever typed it",
                "directory=/",
                $"certificate={trial.Prefix}/identity/dashboard.crt",
                "port=7999",
                "diagnostics=0",
                "store=not said",
                "engine=not said",
                "fallback=not said",
                "startup=NoStore",
                "word=platform", "word=dashboard", $"word={word}", "word=--certificate", "word=/a path/with spaces.crt",
            ],
            started);
        Assert.Equal(new Layout(new InstallSettings { Prefix = trial.Prefix }).DashboardCertificate, started[2]["certificate=".Length..]);
        Assert.Empty(trial.Error);
    }

    // SECURITY INVARIANT: only the caller allowlist bypasses sudo. Every store word, and certificate words written in any other way,
    // goes through sudo as the service's account, as before: -k first, one account, and the command's own
    // settings said on sudo's command line, where the caller's environment cannot reach them.
    [Theory]
    [InlineData("platform")]
    [InlineData("platform", "dashboard")]
    [InlineData("platform", "dashboard", "showing")]
    [InlineData("platform", "dashboard", "Trust")]
    [InlineData("platform", "dashboard", "trust ")]
    [InlineData("platform", "dashboard", "--certificate", "/x.crt", "untrust")]
    [InlineData("dashboard", "trust")]
    [InlineData("x", "platform", "dashboard", "trust")]
    [InlineData("--data-dir", "/x", "platform", "dashboard", "show")]
    [InlineData("platform", "access", "token", "issue", "--name", "my dashboard", "--permission", "Observe")]
    [InlineData("platform", "access", "dashboard", "trust")]
    [InlineData("network", "recovery", "mode", "show")]
    public void Every_other_word_goes_through_sudo_as_the_services_account(params string[] words)
    {
        using var trial = new WrapperTrial();

        var started = trial.Run(words);

        Assert.Equal(
            [
                "started=through sudo",
                "directory=/",
                "word=-k", "word=-u", "word=_switchboard",
                "word=DOTNET_EnableDiagnostics=0",
                $"word=Storage__DataDirectory={trial.Prefix}/data",
                $"word=Mihomo__Controller=unix:{trial.Prefix}/run/engine/mihomo.sock",
                "word=SWITCHBOARD_CLI_STARTUP=InstalledStore",
                $"word={trial.Prefix}/current/cli/switchboard",
                .. words.Select(word => $"word={word}"),
            ],
            started);
        Assert.Equal("This word needs an administrator: it runs as SwitchBoard's own account.\nsudo stand-in started\n", trial.Error);
    }

    // Every newly exposed word is tried by running the filled-in shell script, with hostile inherited
    // locations and startup. Those values cannot turn caller startup into an installed-store invocation.
    [Theory]
    [InlineData]
    [InlineData("--version")]
    [InlineData("--help")]
    [InlineData("-h")]
    [InlineData("-?")]
    [InlineData("platform", "dashboard", "--help")]
    [InlineData("platform", "access", "token", "issue", "--help")]
    [InlineData("nonsense", "-h")]
    [InlineData("--help", "platform", "access", "token", "list")]
    [InlineData("network", "recovery", "mode", "set", "Watch", "-?")]
    [InlineData("machine", "posture", "show")]
    [InlineData("--help", "--")]
    [InlineData("-h", "--", "--help")]
    [InlineData("platform", "access", "token", "issue", "--name", "--help", "--permission", "Administer", "--")]
    public void Basic_words_run_as_the_caller_without_store_or_engine_locations(params string[] words)
    {
        using var trial = new WrapperTrial();

        var started = trial.Run(words);

        Assert.Equal(
            [
                "started=as whoever typed it", "directory=/",
                $"certificate={trial.Prefix}/identity/dashboard.crt", "port=7999", "diagnostics=0",
                "store=not said", "engine=not said", "fallback=not said", "startup=NoStore",
                .. words.Select(word => $"word={word}"),
            ], started);
        Assert.Empty(trial.Error);
    }

    [Theory]
    [InlineData("dashboard", "platform", "show")]
    [InlineData("platform", "show", "dashboard")]
    [InlineData("platform", "trust", "dashboard")]
    [InlineData("untrust", "platform", "dashboard")]
    [InlineData("machine", "posture")]
    [InlineData("machine", "posture", "show", "extra")]
    [InlineData("machine", "posture", "show", "--")]
    [InlineData("--", "machine", "posture", "show")]
    [InlineData("--", "--help")]
    [InlineData("--version", "platform")]
    [InlineData("--helpful")]
    [InlineData("--help=value")]
    [InlineData("--Help")]
    public void Near_misses_keep_exactly_the_existing_sudo_line_with_only_the_fixed_startup_added(params string[] words) =>
        Every_other_word_goes_through_sudo_as_the_services_account(words);

    public static TheoryData<string, string, string> DashboardWordsInAnotherOrder()
    {
        var cases = new TheoryData<string, string, string>();
        foreach (var word in new[] { "show", "trust", "untrust" })
        {
            cases.Add("platform", word, "dashboard");
            cases.Add("dashboard", "platform", word);
            cases.Add("dashboard", word, "platform");
            cases.Add(word, "platform", "dashboard");
            cases.Add(word, "dashboard", "platform");
        }

        return cases;
    }

    [Theory]
    [MemberData(nameof(DashboardWordsInAnotherOrder))]
    public void Every_other_order_of_the_three_dashboard_words_needs_the_services_account(string first, string second, string third) =>
        Every_other_word_goes_through_sudo_as_the_services_account(first, second, third);

    [Fact]
    public void A_store_word_says_why_before_sudo_can_ask()
    {
        using var trial = new WrapperTrial();

        trial.Run("platform", "access", "token", "list");

        Assert.Equal("This word needs an administrator: it runs as SwitchBoard's own account.\nsudo stand-in started\n", trial.Error);
    }

    // SECURITY INVARIANT: the named shell ignores inherited options, startup files and exported functions.
    // PATH and CDPATH cannot select a command or a working directory on either launch path.
    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void Hostile_shell_environment_cannot_skip_or_replace_either_launch(bool searchedPath, bool throughSudo)
    {
        using var trial = new WrapperTrial();
        trial.HostileEnvironment(searchedPath ? trial.SearchDirectory + ":/usr/bin:/bin" : string.Empty);
        var started = trial.Run(throughSudo ? ["platform", "access", "token", "list"] : ["--help"]);

        Assert.Equal(throughSudo ? "started=through sudo" : "started=as whoever typed it", started[0]);
        Assert.Equal("directory=/", started[1]);
        Assert.False(trial.Marked);
        Assert.Equal(throughSudo ? "This word needs an administrator: it runs as SwitchBoard's own account.\nsudo stand-in started\n" : string.Empty, trial.Error);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Caller_startup_receives_only_the_fixed_environment_and_set_terminal_and_account_values(bool setPermitted)
    {
        using var trial = new WrapperTrial { ClearEnvironment = true };
        string[] permitted = ["HOME", "USER", "LOGNAME", "TERM", "LANG", "LC_ALL", "LC_CTYPE", "NO_COLOR", "COLUMNS", "LINES", "TMPDIR", "__CF_USER_TEXT_ENCODING"];
        foreach (var name in setPermitted ? permitted : [])
        {
            trial.Inherited[name] = name == "NO_COLOR" ? string.Empty : "a value for " + name;
        }

        foreach (var name in new[] { "DOTNET_STARTUP_HOOKS", "DOTNET_ROOT", "DOTNET_EnableDiagnostics", "COMPlus_ReadyToRun", "CORECLR_PROFILER", "COREHOST_TRACE", "Storage__Available", "NOT_ALLOWED" })
        {
            trial.Inherited[name] = "an inherited value";
        }

        trial.Run("--help");
        Assert.Equal(
            (setPermitted ? permitted : []).Select(name => $"{name}={trial.Inherited[name]}").Concat(
            ["SWITCHBOARD_CLI_STARTUP=NoStore", "DOTNET_EnableDiagnostics=0", $"SWITCHBOARD_DASHBOARD_CERTIFICATE={trial.Prefix}/identity/dashboard.crt", "Web__Port=7999"]).Order(StringComparer.Ordinal),
            trial.Environment.Order(StringComparer.Ordinal));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Stand_ins_preserve_empty_newline_spaced_and_many_words_without_ambiguous_records(bool throughSudo)
    {
        using var trial = new WrapperTrial();
        string[] words = [throughSudo ? "a-store-word" : "--help", "", "a\nword=b", "a word with spaces", .. Enumerable.Range(0, 2048).Select(index => "word-" + index)];
        var started = trial.Run(words);
        Assert.Equal(words.Select(word => "word=" + word), started.TakeLast(words.Length));
    }

    [Fact]
    public void The_wrapper_names_dash_and_both_searched_programs_by_full_path()
    {
        var rendered = System.Text.Encoding.UTF8.GetString(JobTemplates.Wrapper(Defaults));
        Assert.StartsWith("#!/bin/dash\n", rendered, StringComparison.Ordinal);
        Assert.Contains("exec /usr/bin/env -i", rendered, StringComparison.Ordinal);
        Assert.Contains("exec /usr/bin/sudo -k -u _switchboard", rendered, StringComparison.Ordinal);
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
            var wrapper = File.ReadAllText(Path.Combine(directory, "switchboard"));
            var shell = wrapper.Split('\n')[0][2..];
            Assert.Equal("/bin/dash", shell);
            var syntax = system.Run(shell, "-n", Path.Combine(directory, "switchboard"));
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
