// Proves that a release works, by using it. A part of tools/release.cs, which includes it: this is what its
// words verify, bundle, and adhoc run, and it is not run by itself.
//
//   dotnet run --file tools/release.cs -- verify <release zip> [--engine-binary <mihomo>] [--from <earlier release zip>]
//
// It takes the zip a release is and does with it what an administrator would, except that everything is installed
// beneath a sandbox directory and nothing needs root:
//
//   1. unzips it the way a person would, and looks at what came out: the five parts, the documents, the installer;
//   2. starts an engine by hand on a made-up configuration, as the one an administrator already runs, and has
//      the installer plan and stage an installation that adopts it;
//   3. has the installer take over, standing in for launchd: in a rehearsal the installer starts nothing, and
//      writes down each job it would load and each restart it would ask for. This starts the engine, the
//      daemon, and the web gateway exactly as the job definitions say, with only the paths moved into the
//      sandbox, when the installer asks for each, and the installer waits for the real thing to answer;
//   4. issues tokens with the installed command and uses every endpoint of the API, including a real change to
//      which proxy a group uses, checked against the engine itself;
//   5. opens the engine's own web interface, uses it, tries what it must refuse, and closes it;
//   6. loads the dashboard and calls the API through the web gateway, under the one name it answers to;
//   7. runs each natively compiled program where no .NET runtime can be found, and has it refuse and fail the
//      way its tests say, because a native program can differ from the tested one without any warning. No
//      program of a release needs a runtime on the Mac, so every one of them, the daemon and the command too,
//      is started throughout with every place a runtime is looked for pointing at an empty directory;
//   8. puts something else on the daemon's port, with no key and with a key of its own, and has the installer
//      and the web gateway take neither for the daemon;
//   9. has the installer upgrade to another release and go back, the engine untouched throughout;
//  10. has the release stop its jobs, and then remove what it installed;
//  11. with each earlier release it is given: installs that release with its own installer, as a Mac that runs
//      it has it, and has this release upgrade it, go back to it, and upgrade it again. What is asked on the
//      way goes by what the earlier release is: one that serves without TLS and keeps a store this release
//      replaces, as 0.2.1 does, or one that serves over TLS and keeps the store this release keeps.
//
// The daemon and the web gateway are asked over TLS throughout, and an answer is taken only from the key of the
// certificate the installer made for that program in the sandbox. What stands in for launchd hands a program no
// socket, so each binds its own port, as it does when run from source; that launchd holds the ports is in the
// job definitions, which are read here, and is proved on a Mac, as root.
//
// The engines are a real mihomo, started without root on test ports, with no tunnel, from a configuration made
// here. They have nothing to do with any engine that is running on this machine, no real configuration is read,
// and the installer, rehearsing, stops no process at all.

using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Xml.Linq;
using SwitchBoard.Installer.Release;
using SwitchBoard.Transport;

/// <summary>The verification of a release: every check, in order, on the zip it is given.</summary>
static class Verification
{
    private static string RealPath(string path)
    {
        var real = "/";
        foreach (var part in Path.GetFullPath(path).Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            var next = new DirectoryInfo(Path.Combine(real, part));
            real = next.ResolveLinkTarget(returnFinalTarget: true)?.FullName ?? next.FullName;
        }
        return real;
    }

    /// <summary>Every variable that tells a program where a .NET runtime is, for this Mac's kind and the other.</summary>
    private static readonly string[] RuntimeLocations = ["DOTNET_ROOT", "DOTNET_ROOT_ARM64", "DOTNET_ROOT_X64"];

    /// <summary>
    /// What is an earlier release's, which may find a .NET runtime: its installer, by its path, and the release
    /// itself, by its name, under which its command is installed.
    /// </summary>
    private static readonly HashSet<string> FromEarlier = new(StringComparer.Ordinal);

    /// <summary>
    /// Verifies the release in <paramref name="candidate"/> against the engine in <paramref name="engineBinary"/>, the file
    /// itself and no link to it, and as an upgrade from each release in <paramref name="earlierZips"/>, in turn.
    /// Answers 0 when every check passed and 1 when one did not.
    /// </summary>
    public static async Task<int> RunAsync(ReleaseZip candidate, string engineBinary, IReadOnlyList<ReleaseZip> earlierZips)
    {
        const string InstalledPrefix = "/Library/Application Support/SwitchBoard";
        const string InstalledLogs = "/Library/Logs/SwitchBoard";
        const string SecretInTheOldConfiguration = "verification-only-secret";

        // The store of this release, and the one an earlier release kept, which this one does not read and deletes.
        const string Store = "switchboard-2.db";
        const string FormerStore = "switchboard.db";

        var name = Path.GetFileNameWithoutExtension(candidate.File);

        // Short on purpose: the engine's socket lives beneath it, and a socket's path has to fit in about a hundred bytes.
        // And the real directory: on a Mac /tmp is a link to it, and the installer follows none.
        var work = RealPath(ReleaseFiles.Scratch("sbv."));
        var root = Path.Combine(work, "root");
        var home = Path.Combine(work, "home");
        Directory.CreateDirectory(home);

        var (apiPort, webPort, engineUiPort, proxyPort, oldControllerPort) = (FreePort(), FreePort(), FreePort(), FreePort(), FreePort());
        var failures = 0;
        var started = new List<Process>();

        // What stands in for launchd keeps: the jobs it has running, by label, in the order they were asked for, and
        // how many times it has started each again, for a restart or for a job that was loaded once more.
        (string Label, string Name)[] jobs = [("local.switchboard.engine", "engine"), ("local.switchboard.daemon", "daemon"), ("local.switchboard.web", "web")];
        var running = new Dictionary<string, Process>(StringComparer.Ordinal);
        var restarts = new Dictionary<string, int>(StringComparer.Ordinal);
        var askedFor = new List<string>();
        HashSet<string>? lastRead = null;
        using var http = new HttpClient(new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false, UseCookies = false }) { Timeout = TimeSpan.FromSeconds(10) };

        // SECURITY INVARIANT: this takes an answer for the daemon's or the web gateway's only from the key of the
        // certificate the installer made for that program, read from the sandbox at the moment of asking, because an
        // upgrade makes the daemon's again. It goes by no name, no authority, and nothing this Mac trusts, and it
        // connects to this machine's loopback whatever name the address has.
        using var daemon = Bound(() => Sandboxed($"{InstalledPrefix}/identity/daemon.crt"));
        using var dashboard = Bound(() => Sandboxed($"{InstalledPrefix}/identity/dashboard.crt"));

        try
        {
            var zip = ReleaseFiles.CopyForVerification(candidate, Path.Combine(work, "candidate"));

            // ---- 1. What comes out of the zip ----------------------------------------------------------------------------
            Section("The release, unzipped as a person would unzip it");
            var unpacked = Path.Combine(work, "unzipped");
            var unzip = Capture("/usr/bin/unzip", "-q", zip, "-d", unpacked);
            var folder = Path.Combine(unpacked, name);
            var installer = Path.Combine(folder, "installer", "switchboard-install");
            Check("it unpacks into one folder named after the release", unzip.ExitCode == 0 && Directory.GetFileSystemEntries(unpacked).Select(Path.GetFileName).SequenceEqual([name]), Last(unzip.Output));

            string[] parts = ["cli", "daemon", "dashboard", "installer", "web"];
            Check("the folder has exactly five parts", Directory.Exists(folder) && Directory.GetDirectories(folder).Select(Path.GetFileName).Order(StringComparer.Ordinal).SequenceEqual(parts),
                Directory.Exists(folder) ? string.Join(", ", Directory.GetDirectories(folder).Select(Path.GetFileName)) : "no folder");

            // The guide for whoever changes the code is no part of a release: not as a file, not copied into one, and
            // not named in one. A program keeps its texts in either of two encodings, so both are looked for.
            byte[][] itsName = [.. new[] { "AGENTS.md", "agents.md" }.SelectMany(text => new[] { Encoding.UTF8.GetBytes(text), Encoding.Unicode.GetBytes(text) })];
            var naming = Directory.EnumerateFiles(folder, "*", SearchOption.AllDirectories)
                .Where(file => Path.GetFileName(file).Contains("AGENTS", StringComparison.OrdinalIgnoreCase)
                    || File.ReadAllBytes(file) is var bytes && itsName.Any(text => bytes.AsSpan().IndexOf(text) >= 0))
                .Select(file => Path.GetRelativePath(folder, file))
                .ToList();
            Check("nothing in it is, holds, or names the guide for whoever changes the code", naming.Count == 0, string.Join(", ", naming));

            // Nor are the private release notes, which have every release there has been and are for whoever
            // makes them: no file of a release has their name, and none begins as they begin.
            var privately = Directory.EnumerateFiles(folder, "*", SearchOption.AllDirectories)
                .Where(file => Path.GetFileName(file).Contains("RELEASE-NOTES-PRIVATE", StringComparison.OrdinalIgnoreCase)
                    || File.ReadAllBytes(file).AsSpan().StartsWith("# Release notes, private"u8))
                .Select(file => Path.GetRelativePath(folder, file))
                .ToList();
            Check("nothing in it is the private release notes, by its name or by how it begins", privately.Count == 0, string.Join(", ", privately));

            string[] programs = ["installer/switchboard-install", "daemon/SwitchBoard.Daemon", "cli/switchboard", "web/SwitchBoard.WebGateway"];
            Check("each of the four programs is one file that can be run, and came out runnable",
                programs.All(program => File.Exists(Path.Combine(folder, program)) && (File.GetUnixFileMode(Path.Combine(folder, program)) & UnixFileMode.UserExecute) != 0));
            Check("the dashboard is there as the web page's files", File.Exists(Path.Combine(folder, "dashboard", "index.html")));

            string[] expected = ["HOW-IT-WORKS.md", "INSTALL.md", "OPERATING.md", "README.md", "RELEASE-NOTES.md", "WHAT-THE-INSTALLER-DOES.md"];
            var written = Directory.Exists(folder) ? Directory.GetFiles(folder, "*.md").Select(Path.GetFileName).Order(StringComparer.Ordinal).ToArray() : [];
            Check("its six documents are in it", written.SequenceEqual(expected), string.Join(", ", written));
            Check("the documents name this release and have nothing left to fill in",
                written.Length > 0
                && Directory.GetFiles(folder, "*.md").All(file => !System.Text.RegularExpressions.Regex.IsMatch(File.ReadAllText(file), "@[A-Z_]+@"))
                && File.ReadAllText(Path.Combine(folder, "INSTALL.md")).Contains($"unzip {name}.zip", StringComparison.Ordinal));
            Check("nothing else is in it but the manifest", Directory.Exists(folder) && Directory.GetFiles(folder).Select(Path.GetFileName).Except(expected).SequenceEqual(["manifest.json"]));

            // A key is made on the Mac it is for, and a release is the same file for everyone.
            string[] ofAKey = [".key", ".crt", ".cer", ".pem", ".p12", ".pfx", ".keychain"];
            var keysInIt = Directory.EnumerateFileSystemEntries(folder, "*", SearchOption.AllDirectories)
                .Where(entry => ofAKey.Contains(Path.GetExtension(entry), StringComparer.OrdinalIgnoreCase) || Path.GetFileName(entry) == "identity")
                .Select(entry => Path.GetRelativePath(folder, entry))
                .ToList();
            Check("no key and no certificate is in it", keysInIt.Count == 0, string.Join(", ", keysInIt));

            // The installer is compiled to native code. Every command it is given from here on is run with every place
            // a .NET runtime is looked for pointing at an empty directory: a program that needed the runtime would stop
            // at the first of them and say so. Its tests run it the ordinary way, so this is where the file a release
            // ships is seen to plan, stage, take over, check, upgrade, go back, and remove.
            var version = Capture(installer, "--version").Output.Trim();
            Check("the installer starts with no .NET runtime to be found, and names its version", version.Length > 0 && name.Contains(version, StringComparison.Ordinal), version);

            // The notes are what someone who already runs an earlier release reads first, so they open with this one.
            var notes = File.Exists(Path.Combine(folder, "RELEASE-NOTES.md")) ? File.ReadAllLines(Path.Combine(folder, "RELEASE-NOTES.md")) : [];
            var firstNoted = notes.FirstOrDefault(line => line.StartsWith("## ", StringComparison.Ordinal));
            Check("its release notes begin with this release", firstNoted == $"## {version}", firstNoted);

            // ---- 2. Plan and stage ------------------------------------------------------------------------------------
            Section("Installing into a sandbox");
            void WriteAConfiguration() => File.WriteAllText(Path.Combine(home, "config.yaml"), $"""
                # Made by tools/release.cs. Not anybody's configuration.
                mixed-port: {proxyPort}
                allow-lan: false
                bind-address: 127.0.0.1
                mode: rule
                log-level: warning
                ipv6: false
                external-controller: 127.0.0.1:{oldControllerPort}
                secret: "{SecretInTheOldConfiguration}"
                profile:
                  store-selected: true
                proxies: []
                proxy-groups:
                - name: Exit
                  type: select
                  proxies:
                  - DIRECT
                  - REJECT
                - name: Auto
                  type: fallback
                  proxies: [DIRECT]
                  url: http://127.0.0.1:1/
                  interval: 3600
                rules:
                - DOMAIN-KEYWORD,switchboard-verification,Auto
                # a comment between two rules
                - MATCH,Exit

                """);

            string[] Installing() =>
            [
                "--sandbox-root", root, "--engine-binary", engineBinary, "--engine-home", home,
                "--api-port", $"{apiPort}", "--web-port", $"{webPort}", "--engine-ui-port", $"{engineUiPort}",
            ];

            WriteAConfiguration();
            var installing = Installing();

            // The engine an administrator already runs: started by hand from its own home, with its controller open on
            // a port and a secret, as the configuration above says.
            var byHand = Start(([engineBinary, "-d", home], [], home), "engine-by-hand");
            Check("an engine started by hand runs on the configuration to be adopted", await Eventually(() => Accepts(oldControllerPort)) && await Eventually(() => Accepts(proxyPort)), Tail("engine-by-hand"));

            var plan = Capture(installer, ["plan", .. installing]);
            Check("the plan finds nothing in the way", plan.ExitCode == 0 && !plan.Output.Contains("BLOCKED", StringComparison.Ordinal), Last(plan.Output));
            Check("and says what no step shows: where the dashboard will be served, and how an account trusts its certificate",
                plan.Output.Contains("Beyond these steps:", StringComparison.Ordinal)
                && plan.Output.Contains($"The dashboard is served at https://switchboard.localhost:{webPort}.", StringComparison.Ordinal)
                && plan.Output.Contains("switchboard platform dashboard trust", StringComparison.Ordinal), Last(plan.Output));
            Check("planning made nothing", !Directory.Exists(Sandboxed(InstalledPrefix)));

            var stage = Capture(installer, ["stage", .. installing]);
            Check("staging succeeds", stage.ExitCode == 0 && stage.Output.Contains("Staged.", StringComparison.Ordinal), Last(stage.Output));
            Check("it shows the controller lines it switched off, and not the secret",
                stage.Output.Contains($"external-controller: 127.0.0.1:{oldControllerPort}", StringComparison.Ordinal)
                && stage.Output.Contains("secret: [not shown]", StringComparison.Ordinal)
                && !stage.Output.Contains(SecretInTheOldConfiguration, StringComparison.Ordinal));

            Check("it asked the running engine for its settings and recorded them as the baseline", File.Exists(Sandboxed($"{InstalledPrefix}/state/baseline.json")), Last(stage.Output));

            // The two identities, made on this machine at staging. Each certificate is held to the scope its program
            // is held to when it starts, by the same code.
            var (daemonCertificate, dashboardCertificate) = (Sandboxed($"{InstalledPrefix}/identity/daemon.crt"), Sandboxed($"{InstalledPrefix}/identity/dashboard.crt"));
            var (daemonKey, dashboardKey) = (Sandboxed($"{InstalledPrefix}/identity/daemon/daemon.key"), Sandboxed($"{InstalledPrefix}/identity/web/dashboard.key"));
            var (daemonScratch, webScratch) = (Sandboxed($"{InstalledPrefix}/run/daemon/scratch"), Sandboxed($"{InstalledPrefix}/run/web/scratch"));
            Check("it made a key and a certificate for the daemon, for this machine's loopback and nothing else",
                Beyond(daemonCertificate, CertificateScope.Daemon) is { Count: 0 }, string.Join(" / ", Beyond(daemonCertificate, CertificateScope.Daemon) ?? ["it cannot be read"]));
            Check("and another for the web gateway, for the name switchboard.localhost and nothing else",
                Beyond(dashboardCertificate, CertificateScope.Dashboard) is { Count: 0 } && Beyond(dashboardCertificate, CertificateScope.Daemon) is { Count: > 0 }
                && PinAt(dashboardCertificate) is { } ofTheDashboard && !ofTheDashboard.Equals(PinAt(daemonCertificate)),
                string.Join(" / ", Beyond(dashboardCertificate, CertificateScope.Dashboard) ?? ["it cannot be read"]));
            Check("each key is its certificate's own, and nobody outside its program's group can read it",
                new[] { (daemonCertificate, daemonKey), (dashboardCertificate, dashboardKey) }.All(pair =>
                    File.Exists(pair.Item2)
                    && (File.GetUnixFileMode(pair.Item2) & (UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute | UnixFileMode.GroupWrite)) == 0
                    && TransportIdentity.Read(pair.Item1, pair.Item2).KeyIsTheCertificatesOwn()));
            Check("each program has a directory of its own for the key it serves with, which nobody else can enter",
                new[] { daemonScratch, webScratch }.All(scratch => ServingKeyScratch.Violations(scratch).Count == 0),
                string.Join(" / ", new[] { daemonScratch, webScratch }.SelectMany(ServingKeyScratch.Violations)));

            var again = Capture(installer, ["plan", .. installing]);
            var pending = again.Output.Split('\n').Where(line => line.StartsWith("  change ", StringComparison.Ordinal)).ToList();
            Check("a second plan finds nothing left to do", again.ExitCode == 0 && pending.Count == 0, string.Join(" / ", pending));

            var adopted = File.ReadAllText(Sandboxed($"{InstalledPrefix}/config/engine/config.yaml"));
            Check("the adopted configuration opens no controller of its own",
                adopted.Split('\n').Count(line => line.StartsWith("# [switchboard: controller closed] ", StringComparison.Ordinal)) == 2
                && !adopted.Split('\n').Any(line => line.StartsWith("external-controller", StringComparison.Ordinal) || line.StartsWith("secret", StringComparison.Ordinal)));
            Check("the original configuration is untouched", File.ReadAllText(Path.Combine(home, "config.yaml")).Contains($"\nexternal-controller: 127.0.0.1:{oldControllerPort}\n", StringComparison.Ordinal));

            // The made-up configuration writes its lists the way many real ones do, with the entries in the first column.
            // Everything after this point runs a real engine on the adopted copy, so it also shows the engine accepts it.
            Check("lists written in the first column are adopted exactly as they were",
                adopted.Contains("\nproxy-groups:\n- name: Exit\n", StringComparison.Ordinal)
                && adopted.Contains("\nrules:\n- DOMAIN-KEYWORD,switchboard-verification,Auto\n", StringComparison.Ordinal)
                && adopted.Replace("# [switchboard: controller closed] ", string.Empty, StringComparison.Ordinal) == File.ReadAllText(Path.Combine(home, "config.yaml")));
            Check("the release is installed under its version", Directory.Exists(Sandboxed($"{InstalledPrefix}/releases/{version}")) && new FileInfo(Sandboxed($"{InstalledPrefix}/current")).LinkTarget == $"releases/{version}");

            // ---- 3. The takeover, with this verification standing in for launchd --------------------------------------
            Section("The job definitions the installer wrote");
            var engineJob = Job("local.switchboard.engine");
            var socket = engineJob.Arguments[^1];
            Check("the engine's job runs the installed copy with exactly: home, configuration, socket",
                engineJob.Arguments.Count == 7 && engineJob.Arguments[1] == "-d" && engineJob.Arguments[3] == "-f" && engineJob.Arguments[5] == "-ext-ctl-unix" && engineJob.Environment.Count == 0,
                string.Join(' ', engineJob.Arguments));
            var daemonJob = Job("local.switchboard.daemon");
            Check("the daemon's job runs one program, and names no .NET runtime for it to run on", daemonJob.Arguments.Count == 1 && !NamesARuntime(daemonJob.Environment), string.Join(' ', daemonJob.Arguments.Concat(daemonJob.Environment.Keys)));
            Check("it is told its key, its certificate, and the directory for the key it serves with",
                daemonJob.Environment.GetValueOrDefault("Transport__Certificate") == daemonCertificate
                && daemonJob.Environment.GetValueOrDefault("Transport__Key") == daemonKey
                && daemonJob.Environment.GetValueOrDefault("Transport__KeyScratch") == daemonScratch
                && daemonJob.Environment.GetValueOrDefault("App__LogDirectory") == Sandboxed($"{InstalledLogs}/daemon"));
            var webJob = Job("local.switchboard.web");
            Check("the web gateway's job is told only its ports, where the dashboard is, its key and certificate, the daemon's certificate, and where it logs",
                webJob.Environment.Keys.Where(key => key.Contains("__", StringComparison.Ordinal)).Order(StringComparer.Ordinal).SequenceEqual(
                    ["Transport__Certificate", "Transport__Key", "Transport__KeyScratch", "Web__DaemonCertificate", "Web__DaemonPort", "Web__DashboardDirectory", "Web__LogDirectory", "Web__Port"])
                && webJob.Environment["Transport__Certificate"] == dashboardCertificate && webJob.Environment["Transport__Key"] == dashboardKey
                && webJob.Environment["Transport__KeyScratch"] == webScratch && webJob.Environment["Web__DaemonCertificate"] == daemonCertificate,
                string.Join(", ", webJob.Environment.Keys.Order(StringComparer.Ordinal)));

            // No program of a release needs a .NET runtime on the Mac: each has what it needs of one inside its own
            // file. So nothing the installer writes names one, and nothing is said for the "dotnet" command, which
            // no program of a release is run through. What is said to the runtime inside a program stays.
            var wrapper = Path.Combine(root, "usr", "local", "bin", "switchboard");
            var wrapped = File.Exists(wrapper) ? File.ReadAllText(wrapper) : string.Empty;
            Check("neither does the web gateway's job, nor the wrapper of the command, and both jobs and the wrapper switch the diagnostics of the runtime inside a program off",
                !NamesARuntime(webJob.Environment) && wrapped.Length > 0 && !wrapped.Contains("DOTNET_ROOT", StringComparison.Ordinal) && !wrapped.Contains("DOTNET_CLI", StringComparison.Ordinal)
                && daemonJob.Environment.GetValueOrDefault("DOTNET_EnableDiagnostics") == "0" && webJob.Environment.GetValueOrDefault("DOTNET_EnableDiagnostics") == "0"
                && wrapped.Split('\n').Count(line => line.Contains("DOTNET_EnableDiagnostics=0", StringComparison.Ordinal)) == 2
                && !daemonJob.Environment.Keys.Concat(webJob.Environment.Keys).Any(key => key.StartsWith("DOTNET_CLI", StringComparison.Ordinal)),
                wrapped.Length == 0 ? $"no wrapper at {wrapper}" : string.Join(", ", webJob.Environment.Keys.Order(StringComparer.Ordinal)));

            // What stands in for launchd hands over no socket. That launchd is to hold each port, on this machine's
            // loopback only, is what the job definitions say, and it is read from them.
            Check("launchd is told to hold the daemon's port and the dashboard's, each on 127.0.0.1 and ::1 and nowhere else",
                Held("local.switchboard.daemon").SequenceEqual([(SocketNames.Daemon, "127.0.0.1", $"{apiPort}"), (SocketNames.Daemon, "::1", $"{apiPort}")])
                && Held("local.switchboard.web").SequenceEqual([(SocketNames.Dashboard, "127.0.0.1", $"{webPort}"), (SocketNames.Dashboard, "::1", $"{webPort}")])
                && Held("local.switchboard.engine").Count == 0,
                string.Join(", ", Held("local.switchboard.daemon").Concat(Held("local.switchboard.web"))));

            Section("The takeover, with this verification standing in for launchd");

            // A rehearsal stops no process, so the engine that was started by hand is stopped here, as the takeover
            // would stop it. Everything after that is the installer's: it asks for each job, and waits for it to answer.
            Stop(byHand);
            Check("the engine that was started by hand is stopped, as the takeover would stop it", await Eventually(async () => !await Accepts(oldControllerPort) && !await Accepts(proxyPort)));

            var takeover = await AsLaunchdWould(installer, ["cutover", .. installing]);
            Check("the takeover completes", takeover.ExitCode == 0 && takeover.Output.Contains("The takeover is complete.", StringComparison.Ordinal), Last(takeover.Output));
            Check("it asked for the engine, then the daemon, then the web gateway, each after the one before had answered", askedFor.SequenceEqual(["engine", "daemon", "web"]), string.Join(", ", askedFor));
            Check("it found the installed engine reporting the same settings as the one started by hand", takeover.Output.Contains("The installed engine reports the same settings as the old one.", StringComparison.Ordinal), takeover.Output);
            Check("it saw for itself that nothing answers where the old controller was", takeover.Output.Contains($"Nothing answers at 127.0.0.1:{oldControllerPort} any more.", StringComparison.Ordinal), takeover.Output);
            Check("rehearsing, it says that it stops no engine, and names no process", takeover.Output.Contains("No engine on this machine is stopped.", StringComparison.Ordinal) && !takeover.Output.Contains("Stopping the engine", StringComparison.Ordinal), takeover.Output);
            Check("it says where the dashboard is, and the command by which an account trusts its certificate",
                takeover.Output.Contains($"Open the dashboard at: https://switchboard.localhost:{webPort}", StringComparison.Ordinal)
                && takeover.Output.Contains("as itself and without sudo: switchboard platform dashboard trust", StringComparison.Ordinal), Last(takeover.Output));

            var inspection = Capture(installer, ["verify", .. installing]);
            Check("the installer's own check of the installation finds nothing wrong, and takes each program by the key of its certificate",
                inspection.ExitCode == 0 && !inspection.Output.Contains("FAILED", StringComparison.Ordinal)
                && inspection.Output.Contains($"the daemon answers on port {apiPort}, with the key of its certificate", StringComparison.Ordinal)
                && inspection.Output.Contains($"the dashboard is served on port {webPort}, with the key of its certificate", StringComparison.Ordinal), inspection.Output);

            Section("The engine, as its job definition started it");

            using var engine = ToEngine(socket);

            // Asked of the engine directly, not through SwitchBoard.
            async Task<string?> SelectedInTheEngine() =>
                Parse(await engine.GetStringAsync("proxies")).GetProperty("proxies").GetProperty("Exit").GetProperty("now").GetString();

            Check("it answers on its Unix socket", await Eventually(async () => (await engine.GetAsync("version")).IsSuccessStatusCode));
            Check("nothing answers where its control port used to be", !await Accepts(oldControllerPort));
            Check("its proxy port accepts connections", await Eventually(() => Accepts(proxyPort)));

            Section("The daemon, as its job definition started it");
            var api = $"https://127.0.0.1:{apiPort}";
            Check("it answers its health check over TLS, with the key of the certificate that was made for it", await Eventually(async () => (await Get($"{api}/health")).IsSuccessStatusCode), Tail("daemon"));
            Check("asked without TLS it answers nothing", await GetsNoAnswer(http, $"http://127.0.0.1:{apiPort}/health"));
            Check("and what is bound to another key takes no answer from it", await GetsNoAnswer(dashboard, $"{api}/health"));
            Check("the Mac keeps the key it serves with in one store, in the directory made for that", KeyStoresIn(daemonScratch) == 1, string.Join(", ", Directory.GetFiles(daemonScratch).Select(Path.GetFileName)));
            Check("it writes a log of its own, in a directory of its own",
                await Eventually(() => Task.FromResult(new FileInfo(Sandboxed($"{InstalledLogs}/daemon/daemon.log")) is { Exists: true, Length: > 0 })), Tail("daemon"));

            // ---- 4. Tokens and the API --------------------------------------------------------------------------------
            Section("Tokens, with the installed command");
            var cli = Sandboxed($"{InstalledPrefix}/current/cli/switchboard");
            var data = Sandboxed($"{InstalledPrefix}/data");
            var all = Token(Capture(cli, "--data-dir", data, "platform", "access", "token", "issue", "--name", "verification", "--permission", "Observe", "--permission", "Control", "--permission", "Administer", "--expires-in-days", "1"));
            var observer = Token(Capture(cli, "--data-dir", data, "platform", "access", "token", "issue", "--name", "observer", "--permission", "Observe", "--expires-in-days", "1"));
            Check("it issues tokens", all is not null && observer is not null);
            Check("into a store of this release's own, and none under the name an earlier release used",
                File.Exists(Sandboxed($"{InstalledPrefix}/data/{Store}")) && !File.Exists(Sandboxed($"{InstalledPrefix}/data/{FormerStore}")),
                string.Join(", ", Directory.GetFiles(data).Select(Path.GetFileName)));
            var listing = Capture(cli, "--data-dir", data, "platform", "access", "token", "list");
            Check("it lists them without their secrets", listing.ExitCode == 0 && listing.Output.Contains("verification", StringComparison.Ordinal) && !listing.Output.Contains(all?[^20..] ?? "?", StringComparison.Ordinal));

            // The command as the installed script starts it for whoever types a word that needs no administrator:
            // in an environment the script makes, and with no store. It is tried here on the shipped program, which
            // is one file with its runtime inside it. How the script decides which words go this way is tried by
            // the installer's tests, on the script itself.
            Section("The command, started for whoever types a word that needs no administrator");
            var callersHome = Directory.CreateDirectory(Path.Combine(root, "a-callers-home")).FullName;
            var bare = AsACaller(cli, callersHome, []);
            var itsVersion = AsACaller(cli, callersHome, [], "--version");
            Check("the bare command shows its words and ends with 0, and so does its version, and neither speaks of a directory for the store",
                bare.ExitCode == 0 && bare.Output.Contains("platform", StringComparison.Ordinal) && bare.Output.Contains("machine", StringComparison.Ordinal)
                && !bare.Output.Contains("--data-dir", StringComparison.Ordinal) && itsVersion.ExitCode == 0 && itsVersion.Output.Trim().Length > 0,
                Last(bare.Output + itsVersion.Output));

            var storeWord = AsACaller(cli, callersHome, [], "platform", "access", "token", "list");
            Check("a word that needs the store is refused there in one line, and shows no token",
                storeWord.ExitCode == 2 && storeWord.Output.Trim().Split('\n').Length == 1 && !storeWord.Output.Contains("verification", StringComparison.Ordinal), storeWord.Output);

            // SECURITY INVARIANT: help never acts. An option that takes a value would take the help word as that
            // value, and a token of that name would be issued: asked on the store itself, nothing is.
            string[] helpAnOptionWouldTake = ["platform", "access", "token", "issue", "--name", "--help", "--permission", "Administer", "--"];
            var helpAsACaller = AsACaller(cli, callersHome, [], helpAnOptionWouldTake);
            var helpOnTheStore = Capture(cli, ["--data-dir", data, .. helpAnOptionWouldTake]);
            var listedAfterwards = Capture(cli, "--data-dir", data, "platform", "access", "token", "list");
            Check("help asked for where an option would take it as its value shows help, there and on the store, and no token is issued",
                helpAsACaller.ExitCode == 0 && helpAsACaller.Output.Contains("Usage:", StringComparison.Ordinal)
                && helpOnTheStore.ExitCode == 0 && helpOnTheStore.Output.Contains("Usage:", StringComparison.Ordinal)
                && listedAfterwards.ExitCode == 0 && listedAfterwards.Output == listing.Output,
                Last(helpOnTheStore.Output) + " | " + Last(listedAfterwards.Output));

            var postureAsACaller = AsACaller(cli, callersHome, [], "machine", "posture", "show");
            Check("it reads this Mac's posture as that account, with no store",
                postureAsACaller.ExitCode == 0 && postureAsACaller.Output.Contains("Gatekeeper", StringComparison.Ordinal), Last(postureAsACaller.Output));

            // SECURITY INVARIANT: no start-up hook named in the environment is loaded. A program that loads them
            // stops when the one named is not there, which this one is not; the command answers as it does without.
            var hooked = AsACaller(cli, callersHome, [("DOTNET_STARTUP_HOOKS", "/var/empty/no-such-hook.dll")], "--version");
            Check("a start-up hook named in its environment is not loaded: it answers as it does without one",
                hooked.ExitCode == 0 && hooked.Output == itsVersion.Output, Last(hooked.Output));

            var madeInTheHome = Directory.EnumerateFileSystemEntries(callersHome, "*", SearchOption.AllDirectories).Select(made => Path.GetRelativePath(callersHome, made)).ToList();
            Check("and none of that made a store, or anything else, in that account's home", madeInTheHome.Count == 0, string.Join(", ", madeInTheHome.Take(8)));

            Section("The API");
            Check("without a token it refuses", (await Send(HttpMethod.Get, $"{api}/v1/network/engine", null)).StatusCode == HttpStatusCode.Unauthorized);

            var status = await Json(HttpMethod.Get, $"{api}/v1/network/engine", all);
            Check("it reports the engine", status?.GetProperty("version").GetString() is { Length: > 0 } && status?.GetProperty("inbound").GetProperty("proxyPort").GetInt32() == proxyPort, status?.GetRawText());
            Check("it reports that only SwitchBoard can reach the engine's controller",
                status?.GetProperty("controller") is { } controller
                && controller.GetProperty("transport").GetString() == "UnixSocket"
                && controller.GetProperty("exposure").GetString() == "Closed"
                && controller.GetProperty("isExclusive").GetBoolean(),
                status?.GetProperty("controller").GetRawText());

            var groups = (await Json(HttpMethod.Get, $"{api}/v1/network/routing/proxy-groups", all))?.GetProperty("groups");
            Check("it lists the proxy groups", Group(groups, "Exit") is { } exit && exit.GetProperty("kind").GetString() == "Selector" && exit.GetProperty("acceptsManualSelection").GetBoolean() && exit.GetProperty("selected").GetString() == "DIRECT"
                && Group(groups, "Auto") is { } auto && auto.GetProperty("kind").GetString() == "Fallback" && !auto.GetProperty("acceptsManualSelection").GetBoolean(), groups?.GetRawText());

            var selection = $"{api}/v1/network/routing/proxy-groups/Exit/selection";
            var changed = await Json(HttpMethod.Put, selection, all, """{"proxy":"REJECT"}""");
            Check("it changes which proxy a group uses", changed?.GetProperty("selected").GetString() == "REJECT", changed?.GetRawText());
            Check("and the engine itself says so", await SelectedInTheEngine() == "REJECT");

            Check("it refuses a proxy that is not in the group", (await Send(HttpMethod.Put, selection, all, """{"proxy":"nowhere"}""")).StatusCode == HttpStatusCode.Conflict);
            Check("it refuses a group in which the engine chooses", (await Send(HttpMethod.Put, $"{api}/v1/network/routing/proxy-groups/Auto/selection", all, """{"proxy":"DIRECT"}""")).StatusCode == HttpStatusCode.Conflict);
            Check("it refuses a token that may only observe", (await Send(HttpMethod.Put, selection, observer, """{"proxy":"DIRECT"}""")).StatusCode == HttpStatusCode.Forbidden);
            Check("and that refusal changed nothing", await SelectedInTheEngine() == "REJECT");
            Check("it changes the selection back", (await Json(HttpMethod.Put, selection, all, """{"proxy":"DIRECT"}"""))?.GetProperty("selected").GetString() == "DIRECT");

            var audit = (await Json(HttpMethod.Get, $"{api}/v1/platform/audit?limit=50", all))?.GetProperty("entries").EnumerateArray().ToList() ?? [];
            Check("the audit trail has the change, with who made it and what it replaced", audit.Any(entry =>
                entry.GetProperty("action").GetString() == "SelectProxy" && entry.GetProperty("outcome").GetString() == "Succeeded"
                && entry.GetProperty("previousValue").GetString() == "DIRECT" && entry.GetProperty("requestedValue").GetString() == "REJECT"
                && entry.GetProperty("actor").GetProperty("name").GetString() == "verification"));
            Check("and the refusals", audit.Count(entry => entry.GetProperty("action").GetString() == "SelectProxy" && entry.GetProperty("outcome").GetString() == "Rejected") == 2);
            Check("and the tokens issued at the command line", audit.Count(entry => entry.GetProperty("action").GetString() == "IssueAccessToken" && entry.GetProperty("actor").GetProperty("kind").GetString() == "LocalOperator") == 2);
            Check("a token that may only observe cannot read the audit trail", (await Send(HttpMethod.Get, $"{api}/v1/platform/audit", observer)).StatusCode == HttpStatusCode.Forbidden);

            // The network monitor is in the release and does nothing by being installed. What it finds when it is
            // switched on is not tried here: that takes stand-in pages and exits, and is tools/watch-check.cs.
            var watch = await Json(HttpMethod.Get, $"{api}/v1/network", observer);
            Check("the network monitor is off as installed, and says so", watch?.GetProperty("recoveryMode").GetString() == "Off" && watch?.GetProperty("diagnosis").ValueKind == JsonValueKind.Null && watch?.GetProperty("recent").GetArrayLength() == 0, watch?.GetRawText());
            Check("off, it asks about nothing", watch?.GetProperty("signals").EnumerateArray().All(signal => signal.GetProperty("reading").GetString() == "NotAsked") == true);
            Check("and it tells nobody without a token", (await Send(HttpMethod.Get, $"{api}/v1/network", null)).StatusCode == HttpStatusCode.Unauthorized);

            // SECURITY INVARIANT: this never switches a shipped daemon to Watch. Its pages are the real ones, and nothing
            // in a trial may ask a real site. So the switch is checked by what it refuses, and the one mode that is set
            // through it is Off, which asks nothing: even a refusal that failed to refuse would switch nothing on.
            const string modeRoute = "/v1/network/recovery/mode";
            var storedMode = await Json(HttpMethod.Get, $"{api}{modeRoute}", observer);
            Check("the recovery mode is Off as installed, and was never set", storedMode?.GetProperty("mode").GetString() == "Off" && storedMode?.GetProperty("changedAt").ValueKind == JsonValueKind.Null, storedMode?.GetRawText());
            var shownMode = Capture(cli, "--data-dir", data, "network", "recovery", "mode", "show");
            Check("and the command says so",
                shownMode.ExitCode == 0 && shownMode.Output.Contains("Recovery mode", StringComparison.Ordinal) && shownMode.Output.Contains("Off", StringComparison.Ordinal) && shownMode.Output.Contains("never", StringComparison.Ordinal),
                shownMode.Output);
            Check("nobody without a token may switch it", (await Send(HttpMethod.Put, $"{api}{modeRoute}", null, """{"mode":"Off"}""")).StatusCode == HttpStatusCode.Unauthorized);
            Check("nor a token that may only observe", (await Send(HttpMethod.Put, $"{api}{modeRoute}", observer, """{"mode":"Off"}""")).StatusCode == HttpStatusCode.Forbidden);
            Check("with the highest permission, what is not the name of a mode is refused",
                (await Send(HttpMethod.Put, $"{api}{modeRoute}", all, """{"mode":"Automatic"}""")).StatusCode == HttpStatusCode.BadRequest
                && (await Send(HttpMethod.Put, $"{api}{modeRoute}", all, """{"mode":0}""")).StatusCode == HttpStatusCode.BadRequest
                && (await Send(HttpMethod.Put, $"{api}{modeRoute}", all, """{"mode":"off"}""")).StatusCode == HttpStatusCode.BadRequest);
            var setOff = await Json(HttpMethod.Put, $"{api}{modeRoute}", all, """{"mode":"Off"}""");
            Check("and Off is set, stored, and in the audit trail with what it was before", setOff?.GetProperty("mode").GetString() == "Off"
                && ((await Json(HttpMethod.Get, $"{api}/v1/platform/audit?limit=1", all))?.GetProperty("entries").EnumerateArray().Any(entry =>
                    entry.GetProperty("action").GetString() == "SetRecoveryMode" && entry.GetProperty("outcome").GetString() == "Succeeded"
                    && entry.GetProperty("previousValue").GetString() == "Off" && entry.GetProperty("requestedValue").GetString() == "Off") ?? false), setOff?.GetRawText());
            Check("after all of which the monitor is still off", (await Json(HttpMethod.Get, $"{api}/v1/network", observer))?.GetProperty("recoveryMode").GetString() == "Off");

            // What the daemon reads of the Mac it runs on is that Mac's business: only the shape of the answer is looked
            // at here, and nothing of it is printed. Reading it changes nothing and asks nothing outside this machine.
            Section("This Mac's posture, and the leak audit");
            var posture = (await Json(HttpMethod.Get, $"{api}/v1/machine/posture", observer))?.GetProperty("protections").EnumerateArray().ToList() ?? [];
            Check("the daemon answers with every protection once, each with a state, how it stands, and where it was read from",
                posture.Count > 0 && posture.Select(reading => reading.GetProperty("protection").GetString()).Distinct().Count() == posture.Count
                && posture.All(reading => new[] { "name", "state", "standing", "source", "detail" }.All(part => reading.GetProperty(part).GetString() is { Length: > 0 })),
                $"{posture.Count} reading(s)");
            Check("who administers this Mac is not named to a token that may only observe",
                posture.All(reading => !reading.TryGetProperty("memberNames", out var names) || names.ValueKind == JsonValueKind.Null));
            Check("and it tells nobody without a token", (await Send(HttpMethod.Get, $"{api}/v1/machine/posture", null)).StatusCode == HttpStatusCode.Unauthorized);

            var leaks = await Json(HttpMethod.Get, $"{api}/v1/network/leaks", observer);
            List<string?> ChecksIn(string part) => leaks?.GetProperty(part).EnumerateArray().Select(entry => entry.GetProperty("check").GetString()).ToList() ?? [];
            var (found, inOrder, notTold) = (ChecksIn("findings"), ChecksIn("inOrder"), ChecksIn("cannotBeTold"));
            string[] everyCheck = ["RoutingMode", "Tunnel", "InboundPorts", "InboundServers", "Ipv6", "Udp", "IcmpEcho", "EmptyProxyGroups", "FinalMatch", "RulesInForce", "LogLevel", "Listeners", "Dns"];
            Check("the leak audit puts every check in exactly one of three: found, in order, or cannot be told",
                found.Concat(inOrder).Concat(notTold).Order(StringComparer.Ordinal).SequenceEqual(everyCheck.Order(StringComparer.Ordinal)),
                $"found {string.Join(' ', found)}; in order {string.Join(' ', inOrder)}; cannot be told {string.Join(' ', notTold)}");
            Check("of this engine, which has no tunnel, it finds that traffic does not enter it", found.Contains("Tunnel"), string.Join(' ', found));
            Check("what only the engine's configuration shows is said to be what it cannot tell, never in order", notTold.Contains("Listeners") && notTold.Contains("Dns"));
            Check("it tells nobody without a token, and it changed nothing in the engine",
                (await Send(HttpMethod.Get, $"{api}/v1/network/leaks", null)).StatusCode == HttpStatusCode.Unauthorized && await SelectedInTheEngine() == "DIRECT");

            // A token that also holds Administer is given the engine's own detail beside a check, and one that may only
            // observe is told plainly. The made-up engine here holds nothing that is told differently: it is not open
            // to other machines, and its rules that the audit names match nothing. So who is given what is held by
            // the daemon's own tests, and what is tried here is that the release answers both, with every check in the
            // same place.
            var leaksInDetail = await Json(HttpMethod.Get, $"{api}/v1/network/leaks", all);
            List<string?> InDetail(string part) => leaksInDetail?.GetProperty(part).EnumerateArray().Select(entry => entry.GetProperty("check").GetString()).ToList() ?? [];
            Check("a token that also holds Administer is answered as well, with every check in the same one of the three",
                found.Count + inOrder.Count + notTold.Count == everyCheck.Length
                && InDetail("findings").SequenceEqual(found) && InDetail("inOrder").SequenceEqual(inOrder) && InDetail("cannotBeTold").SequenceEqual(notTold));

            // The routes are those of the Mac this runs on, so only the shape of the answer is looked at, and nothing
            // of it is printed but names of checks and counts. Reading them changes nothing.
            Section("This Mac's routes");
            JsonElement? routes = null;
            for (var asked = 0; asked < 150; asked++)
            {
                routes = await Json(HttpMethod.Get, $"{api}/v1/network/routes", observer);
                if (routes?.GetProperty("asOf").ValueKind == JsonValueKind.String)
                {
                    break;
                }

                await Task.Delay(TimeSpan.FromMilliseconds(100));
            }

            List<JsonElement> RoutesIn(string part) => routes?.GetProperty(part).EnumerateArray().ToList() ?? [];
            static string? CheckOf(JsonElement entry) => entry.GetProperty("check").GetString();
            var (routesFound, routesInOrder, routesNotTold) = (RoutesIn("findings"), RoutesIn("inOrder"), RoutesIn("cannotBeTold"));
            string[] everyRouteCheck = ["TunnelHoldsDefault", "AroundTunnel", "PushedByNetwork", "OwnRange", "Gateway"];
            Check("the daemon has read this Mac's routes, and puts every check in exactly one of three: found, in order, or cannot be told",
                routes?.GetProperty("asOf").ValueKind == JsonValueKind.String
                && routesFound.Concat(routesInOrder).Concat(routesNotTold).Select(CheckOf).Order(StringComparer.Ordinal).SequenceEqual(everyRouteCheck.Order(StringComparer.Ordinal)),
                $"found {string.Join(' ', routesFound.Select(CheckOf))}; in order {string.Join(' ', routesInOrder.Select(CheckOf))}; cannot be told {string.Join(' ', routesNotTold.Select(CheckOf))}");
            var verifiedHere = routes?.GetProperty("verified").ValueKind;
            Check("it says whether this version of macOS is one its reader was verified on, and where it is not, nothing is in order",
                verifiedHere is JsonValueKind.True or JsonValueKind.False && routes?.GetProperty("verifiedOn").GetString() is { Length: > 0 }
                && (verifiedHere == JsonValueKind.True || routesInOrder.Count == 0),
                $"verified: {verifiedHere}");
            var levels = routesFound.Select(finding => finding.GetProperty("severity").GetString()).ToList();
            Check("every finding says how much it matters, and what matters now comes first",
                levels.All(level => level is "Now" or "WorthKnowing") && levels.SkipWhile(level => level == "Now").All(level => level == "WorthKnowing"),
                $"{levels.Count} finding(s)");
            Check("of this engine, which has no tunnel, the two checks that need one say that they do not apply, and neither is in order",
                new[] { "TunnelHoldsDefault", "AroundTunnel" }.All(check => routesNotTold.Any(entry => CheckOf(entry) == check && entry.GetProperty("reason").GetString() == "DoesNotApply")));
            var routesGateway = routes?.GetProperty("gateway");
            static bool IsText(JsonElement? part, string name) => part?.GetProperty(name).ValueKind == JsonValueKind.String;
            Check("a gateway's hardware address comes with where it was read from, and never without",
                routesGateway is null or { ValueKind: JsonValueKind.Null }
                || (IsText(routesGateway, "hardwareAddress") == IsText(routesGateway, "hardwareAddressSource")
                    && (!IsText(routesGateway, "hardwareAddressSource") || routesGateway?.GetProperty("hardwareAddressSource").GetString() is "KernelNeighbourEntry" or "SystemConfiguration")));
            Check("it tells nobody without a token, and it changed nothing in the engine",
                (await Send(HttpMethod.Get, $"{api}/v1/network/routes", null)).StatusCode == HttpStatusCode.Unauthorized && await SelectedInTheEngine() == "DIRECT");

            // ---- 5. The engine's own web interface -------------------------------------------------------------------
            Section("The engine's own web interface");
            var ui = $"http://127.0.0.1:{engineUiPort}";
            Check("it is closed, and nothing listens", (await Json(HttpMethod.Get, $"{api}/v1/network/engine/ui", all))?.GetProperty("state").GetString() == "Closed" && !await Accepts(engineUiPort));
            var grant = await Json(HttpMethod.Post, $"{api}/v1/network/engine/ui/open", all, """{"lifetimeMinutes":1}""");
            var secret = grant?.GetProperty("secret").GetString();
            Check("an administrator opens it and is given a secret", secret is { Length: > 20 } && grant?.GetProperty("engineUi").GetProperty("state").GetString() == "Open");
            Check("without the secret it refuses", (await Send(HttpMethod.Get, $"{ui}/version", null)).StatusCode == HttpStatusCode.Unauthorized);
            Check("with the secret it reaches the engine", (await Send(HttpMethod.Get, $"{ui}/version", secret)).StatusCode == HttpStatusCode.OK);
            Check("even with the secret it will not restart or upgrade the engine",
                (await Send(HttpMethod.Post, $"{ui}/restart", secret)).StatusCode == HttpStatusCode.Forbidden
                && (await Send(HttpMethod.Post, $"{ui}/upgrade", secret)).StatusCode == HttpStatusCode.Forbidden);
            Check("the engine is still the same process", !running["local.switchboard.engine"].HasExited);

            // SECURITY INVARIANT: of the engine's running settings only the routing mode passes through. The same call
            // of a real engine opens it to the network, so what was refused is read back from the engine itself.
            async Task<string> SettingsInTheEngine()
            {
                var settings = Parse(await engine.GetStringAsync("configs"));
                return $"mode {settings.GetProperty("mode").GetString()}, allow-lan {settings.GetProperty("allow-lan").GetBoolean()}";
            }

            Check("with the secret it changes the routing mode, and the engine itself says so",
                (await Send(HttpMethod.Patch, $"{ui}/configs", secret, """{"mode":"direct"}""")).IsSuccessStatusCode && await SettingsInTheEngine() == "mode direct, allow-lan False",
                await SettingsInTheEngine());
            Check("even with the secret it will not open the engine to the network, alone or beside the mode",
                (await Send(HttpMethod.Patch, $"{ui}/configs", secret, """{"allow-lan":true}""")).StatusCode == HttpStatusCode.Forbidden
                && (await Send(HttpMethod.Patch, $"{ui}/configs", secret, """{"mode":"rule","allow-lan":true}""")).StatusCode == HttpStatusCode.Forbidden
                && (await Send(HttpMethod.Patch, $"{ui}/configs", secret, """{"mode":"rule","mode":"global"}""")).StatusCode == HttpStatusCode.Forbidden);
            Check("and the engine itself says that those changed nothing", await SettingsInTheEngine() == "mode direct, allow-lan False", await SettingsInTheEngine());
            Check("it changes the mode back",
                (await Send(HttpMethod.Patch, $"{ui}/configs", secret, """{"mode":"rule"}""")).IsSuccessStatusCode && await SettingsInTheEngine() == "mode rule, allow-lan False",
                await SettingsInTheEngine());
            Check("it reads what the engine UI shows",
                (await Send(HttpMethod.Get, $"{ui}/proxies", secret)).StatusCode == HttpStatusCode.OK
                && (await Send(HttpMethod.Get, $"{ui}/group", secret)).StatusCode == HttpStatusCode.OK);
            Check("it will not test a whole group, ask a provider for a health check, or have the engine resolve a name",
                (await Send(HttpMethod.Get, $"{ui}/group/Auto/delay?url=http%3A%2F%2F127.0.0.1%3A1%2F&timeout=1000", secret)).StatusCode == HttpStatusCode.Forbidden
                && (await Send(HttpMethod.Get, $"{ui}/providers/proxies/default/healthcheck", secret)).StatusCode == HttpStatusCode.Forbidden
                && (await Send(HttpMethod.Get, $"{ui}/dns/query?name=localhost", secret)).StatusCode == HttpStatusCode.Forbidden);
            using var answered = await Send(HttpMethod.Get, $"{ui}/version", secret);
            Check("no other page may frame what it answers",
                answered.Headers.TryGetValues("X-Frame-Options", out var framing) && framing.SequenceEqual(["DENY"])
                && answered.Headers.TryGetValues("Content-Security-Policy", out var framePolicy) && framePolicy.Contains("frame-ancestors 'none'"));

            Check("it closes on request, and nothing listens again", (await Json(HttpMethod.Post, $"{api}/v1/network/engine/ui/close", all))?.GetProperty("state").GetString() == "Closed" && !await Accepts(engineUiPort));

            // ---- 6. The dashboard, through the web gateway ------------------------------------------------------------
            Section("The web gateway, as its job definition started it");
            var web = $"https://switchboard.localhost:{webPort}";
            Check("it serves the dashboard over TLS as switchboard.localhost, with the key of the certificate that was made for it", await Eventually(async () => (await Get(web)).IsSuccessStatusCode), Tail("web"));
            using var underAnAddress = await dashboard.GetAsync($"https://127.0.0.1:{webPort}/");
            using var underAnotherName = await dashboard.GetAsync($"https://localhost:{webPort}/");
            Check("asked under any other name it serves nothing, and without TLS it answers nothing",
                !underAnAddress.IsSuccessStatusCode && !underAnotherName.IsSuccessStatusCode && await GetsNoAnswer(http, $"http://127.0.0.1:{webPort}/"),
                $"{(int)underAnAddress.StatusCode}, {(int)underAnotherName.StatusCode}");
            Check("and what is bound to the daemon's key takes no answer from it", await GetsNoAnswer(daemon, $"https://127.0.0.1:{webPort}/"));
            Check("the Mac keeps the key it serves with in one store, in the directory made for that", KeyStoresIn(webScratch) == 1, string.Join(", ", Directory.GetFiles(webScratch).Select(Path.GetFileName)));
            Check("it writes a log of its own, in a directory of its own",
                await Eventually(() => Task.FromResult(new FileInfo(Sandboxed($"{InstalledLogs}/web/web.log")) is { Exists: true, Length: > 0 })), Tail("web"));

            // The command by which an account looks at the certificate before it trusts it. It only reads: nothing is
            // added to this account's trust settings here, and trusting a certificate is tried by a person, at a Mac.
            var shown = Capture(cli, "platform", "dashboard", "show", "--certificate", dashboardCertificate);
            Check("the command shows the certificate by the key the web gateway serves with, and that this account does not trust it",
                shown.ExitCode == 0 && PinAt(dashboardCertificate) is { } served && shown.Output.Contains(served.ToString(), StringComparison.Ordinal)
                && shown.Output.Contains("does not trust it", StringComparison.Ordinal), shown.Output);

            using var page = await Get(web);
            var html = await page.Content.ReadAsStringAsync();
            Check("under a policy that confines it to its own origin", page.Headers.TryGetValues("Content-Security-Policy", out var policy) && policy.Single().Contains("default-src 'none'", StringComparison.Ordinal));
            var script = html.Split('"').FirstOrDefault(part => part.StartsWith("/assets/", StringComparison.Ordinal) && part.EndsWith(".js", StringComparison.Ordinal));
            using var asset = await Get(web + (script ?? "/missing"));
            Check("with the script its page names", script is not null && asset.IsSuccessStatusCode && asset.Content.Headers.ContentType?.MediaType == "text/javascript", script);
            Check("the API answers through it, with the caller's token", (await Json(HttpMethod.Get, $"{web}/v1/network/engine", all))?.GetProperty("version").GetString() is { Length: > 0 });
            Check("and refuses through it without one", (await Send(HttpMethod.Get, $"{web}/v1/network/engine", null)).StatusCode == HttpStatusCode.Unauthorized);
            Check("the daemon's health check answers through it", (await Get($"{web}/health")).IsSuccessStatusCode);
            Check("so do this Mac's posture and the leak audit",
                (await Json(HttpMethod.Get, $"{web}/v1/machine/posture", observer))?.GetProperty("protections").GetArrayLength() == posture.Count
                && (await Json(HttpMethod.Get, $"{web}/v1/network/leaks", observer))?.GetProperty("findings").GetArrayLength() == found.Count);
            Check("nothing but the API passes through it", (await Get($"{web}/scalar")).StatusCode == HttpStatusCode.NotFound && (await Get($"{web}/openapi/v1.json")).StatusCode == HttpStatusCode.NotFound);
            using var foreign = new HttpRequestMessage(HttpMethod.Get, $"{web}/v1/network/engine");
            foreign.Headers.Authorization = new AuthenticationHeaderValue("Bearer", all);
            foreign.Headers.TryAddWithoutValidation("Origin", "http://evil.example");
            Check("a call from another page stops at it", (await dashboard.SendAsync(foreign)).StatusCode == HttpStatusCode.Forbidden);

            // ---- 7. The native programs, without a .NET runtime --------------------------------------------------------
            // The web gateway is compiled to native code. Its tests run it the ordinary way, and a native program can
            // behave differently without a warning at build time: its "daemon did not answer" reply once came out as
            // 500 in place of 502. So what matters is tried again here, on the file a release ships, told that the
            // .NET runtime is in an empty place. A program that needed the runtime would stop there and say so.
            Section("The web gateway as native code, with no .NET runtime to be found");
            // Each of these is the job's own environment with one thing changed, a port and directories of its own, and
            // no .NET runtime to be found: a second program must not empty the directory the first one's key is in.
            var gateway = webJob.Arguments[0];
            var noDashboard = CaptureApart(gateway, Apart(webJob.Environment, "web-no-dashboard", ("Web__DashboardDirectory", "/var/empty")), withoutTheRuntime: true);
            Check("it runs without the runtime, and refuses to start without the dashboard's files",
                noDashboard.ExitCode == 1 && noDashboard.Output.Contains("The dashboard was not found.", StringComparison.Ordinal), noDashboard.Output);
            var badPort = CaptureApart(gateway, Apart(webJob.Environment, "web-bad-port", ("Web__Port", "80")), withoutTheRuntime: true);
            Check("it refuses a port an unprivileged program may not use, naming the setting",
                badPort.ExitCode == 1 && badPort.Output.Contains("WebGatewayOptions.Port ", StringComparison.Ordinal) && badPort.Output.Contains("1024", StringComparison.Ordinal), badPort.Output);
            var noIdentity = CaptureApart(gateway, Apart(webJob.Environment, "web-no-identity", ("Transport__Certificate", null), ("Transport__Key", null)), withoutTheRuntime: true);
            Check("it does not start without a key and a certificate, and says that no setting turns TLS off",
                noIdentity.ExitCode == 1 && noIdentity.Output.Contains("serves over TLS, and no setting turns that off", StringComparison.Ordinal), noIdentity.Output);
            var asTheDaemon = CaptureApart(gateway, Apart(webJob.Environment, "web-as-daemon", ("Transport__Certificate", daemonCertificate), ("Transport__Key", daemonKey)), withoutTheRuntime: true);
            Check("it does not start on the daemon's certificate, which is not for the dashboard's name",
                asTheDaemon.ExitCode == 1 && asTheDaemon.Output.Contains(daemonCertificate, StringComparison.Ordinal), asTheDaemon.Output);
            var noDaemonCertificate = CaptureApart(gateway, Apart(webJob.Environment, "web-no-daemon-certificate", ("Web__DaemonCertificate", null)), withoutTheRuntime: true);
            Check("nor without the daemon's certificate, by which it tells the daemon from anything else on its port",
                noDaemonCertificate.ExitCode == 1 && noDaemonCertificate.Output.Contains("The daemon's certificate was not found", StringComparison.Ordinal), noDaemonCertificate.Output);

            // The daemon is not native: it has the whole runtime inside its own file. It is held to the same, and is
            // given nowhere to find a runtime either.
            var daemonWithout = Apart(daemonJob.Environment, "daemon-no-identity", ("Transport__Certificate", null), ("Transport__Key", null));
            daemonWithout["App__Port"] = FreePort().ToString(System.Globalization.CultureInfo.InvariantCulture);
            daemonWithout["Storage__DataDirectory"] = Directory.CreateDirectory(Path.Combine(work, "daemon-no-identity", "data")).FullName;
            var daemonNoIdentity = CaptureApart(daemonJob.Arguments[0], daemonWithout, withoutTheRuntime: true, daemonJob.WorkingDirectory);
            Check("the daemon does not start without a key and a certificate either, says so in plain words, and makes no database",
                daemonNoIdentity.ExitCode == 1 && daemonNoIdentity.Output.Contains("serves over TLS, and no setting turns that off", StringComparison.Ordinal)
                && !daemonNoIdentity.Output.Contains("   at ", StringComparison.Ordinal)
                && Directory.GetFileSystemEntries(daemonWithout["Storage__DataDirectory"]).Length == 0, daemonNoIdentity.Output);

            var (lonePort, deadPort) = (FreePort(), FreePort());
            var lone = (webJob.Arguments, Environment: Apart(webJob.Environment, "web-alone"), webJob.WorkingDirectory);
            lone.Environment["Web__Port"] = lonePort.ToString(System.Globalization.CultureInfo.InvariantCulture);
            lone.Environment["Web__DaemonPort"] = deadPort.ToString(System.Globalization.CultureInfo.InvariantCulture);
            foreach (var variable in RuntimeLocations)
            {
                lone.Environment[variable] = "/var/empty";
            }

            Start(lone, "web-alone");
            var alone = $"https://switchboard.localhost:{lonePort}";
            Check("a second one, whose daemon is not there, still serves the dashboard", await Eventually(async () => (await Get(alone)).IsSuccessStatusCode), Tail("web-alone"));
            using var unanswered = await Send(HttpMethod.Get, $"{alone}/v1/network/engine", all);
            Check("and says that the daemon did not answer, as a 502 the dashboard can read",
                unanswered.StatusCode == HttpStatusCode.BadGateway
                && unanswered.Content.Headers.ContentType?.MediaType == "application/problem+json"
                && (await unanswered.Content.ReadAsStringAsync()).Contains("\"title\":\"The daemon did not answer.\"", StringComparison.Ordinal),
                $"{(int)unanswered.StatusCode} {await unanswered.Content.ReadAsStringAsync()}");

            // Its bounds are set in code, and tried here on the native file: one more header than it takes is refused.
            using var crowded = new HttpRequestMessage(HttpMethod.Get, alone);
            for (var header = 0; header < 60; header++)
            {
                crowded.Headers.TryAddWithoutValidation($"X-Filler-{header}", "v");
            }

            using var refusedForItsHeaders = await dashboard.SendAsync(crowded);
            Check("and refuses a request with more headers than it takes", refusedForItsHeaders.StatusCode == HttpStatusCode.RequestHeaderFieldsTooLarge, $"{(int)refusedForItsHeaders.StatusCode}");

            Section("Where everything listens");
            Check("the daemon and the web gateway listen on this machine only", await OnlyLoopback(apiPort) && await OnlyLoopback(webPort) && await OnlyLoopback(lonePort));

            // ---- 8. Something else on the daemon's port ---------------------------------------------------------------
            // SECURITY INVARIANT: whatever takes the daemon's port is not the daemon to anything of SwitchBoard's, and is
            // sent no token. Under launchd nothing can take the port while the job is loaded; here the daemon is stopped
            // as if it had died, and something else is put on its port: first with no key, then with a key of its own
            // and a certificate that says everything the daemon's does.
            Section("Something else on the daemon's port");
            Stop(running["local.switchboard.daemon"]);
            Check("the daemon is stopped, and left no key behind", await Eventually(async () => !await Accepts(apiPort)) && KeyStoresIn(daemonScratch) == 0);
            using (var withNoKey = new StandIn(apiPort, null))
            {
                var seen = Capture(installer, ["verify", .. installing]);
                Check("the installer's check does not take a program with no key for the daemon", seen.ExitCode == 1 && seen.Output.Contains("did not finish a TLS handshake", StringComparison.Ordinal), seen.Output);
                using var through = await Send(HttpMethod.Get, $"{web}/v1/network/engine", all);
                Check("the web gateway tells the dashboard that the daemon did not answer, and the token went nowhere",
                    through.StatusCode == HttpStatusCode.BadGateway && !withNoKey.Heard.Contains("Bearer", StringComparison.Ordinal) && !withNoKey.Heard.Contains(all ?? "?", StringComparison.Ordinal),
                    $"{(int)through.StatusCode}");
            }

            var anothers = TransportIdentity.Make(CertificateScope.Daemon, DateTimeOffset.UtcNow);
            using (var withAnotherKey = new StandIn(apiPort, anothers))
            {
                using var presented = anothers.Certificate();
                var seen = Capture(installer, ["verify", .. installing]);
                Check("nor one that serves with another key, however alike its certificate, and it names the key it saw",
                    seen.ExitCode == 1 && seen.Output.Contains($"presented another key, {ServerPin.Of(presented)}", StringComparison.Ordinal), seen.Output);
                using var through = await Send(HttpMethod.Get, $"{web}/v1/network/engine", all);
                Check("the web gateway sends it nothing at all", through.StatusCode == HttpStatusCode.BadGateway && withAnotherKey.Heard.Length == 0, $"{(int)through.StatusCode}, heard {withAnotherKey.Heard.Length} characters");
                Check("and this verification takes no answer from it", await GetsNoAnswer(daemon, $"{api}/health") && withAnotherKey.Heard.Length == 0);
            }

            running["local.switchboard.daemon"] = Start(Job("local.switchboard.daemon"), "daemon");
            Check("the daemon, started again, is taken for itself again, through the web gateway too",
                await Eventually(async () => (await Get($"{api}/health")).IsSuccessStatusCode)
                && await Eventually(async () => (await Json(HttpMethod.Get, $"{web}/v1/network/engine", all))?.GetProperty("version").GetString() is { Length: > 0 })
                && Capture(installer, ["verify", .. installing]).ExitCode == 0, Tail("daemon"));

            // ---- 9. Another release: upgrade, and back ------------------------------------------------------------------
            // The other release is this one under the next name: the same files, with only the version in its manifest
            // changed, which is all the installer goes by. So what is tried is the installer's part, on the file a
            // release ships: installing beside the running release, switching to it, asking for the restarts, waiting,
            // and going back. launchd restarts a job before it answers; what stands in for it here restarts the job a
            // moment after it was asked for, so the installer's own wait may see the program from before the restart,
            // and the restarted program is checked here.
            Section("Upgrading to another release and going back");
            // The name is one the installer's order of releases places above this one, whatever stage or build
            // this one is: the next patch of its number. A name the order cannot place gets one it cannot either.
            var next = ReleaseOrder.Numbered(version) is { } number ? $"{number.Major}.{number.Minor}.{number.Build + 1}" : version + "-next";
            var nextFolder = Path.Combine(work, "next", $"switchboard-{next}");
            CopyDirectory(folder, nextFolder);
            var manifest = File.ReadAllText(Path.Combine(nextFolder, "manifest.json"));
            var renamed = System.Text.RegularExpressions.Regex.Replace(manifest, "(\"[Vv]ersion\"\\s*:\\s*\")" + System.Text.RegularExpressions.Regex.Escape(version) + "\"", "${1}" + next + "\"");
            File.WriteAllText(Path.Combine(nextFolder, "manifest.json"), renamed);
            var nextInstaller = Path.Combine(nextFolder, "installer", "switchboard-install");
            Check("another release is at hand: this one under the next name", renamed != manifest && File.Exists(nextInstaller));

            var enginePid = running["local.switchboard.engine"].Id;
            var (daemonPid, webPid) = (running["local.switchboard.daemon"].Id, running["local.switchboard.web"].Id);
            var (daemonsBefore, dashboardsBefore) = (PinAt(daemonCertificate), PinAt(dashboardCertificate));
            var upgraded = await AsLaunchdWould(nextInstaller, ["upgrade", .. installing]);
            Check("the upgrade completes and says that the engine was not touched",
                upgraded.ExitCode == 0 && upgraded.Output.Contains($"The daemon and the web gateway run release {next}. The engine was not touched.", StringComparison.Ordinal), upgraded.Output);
            Check("the new release is installed beside the old one and is the current one",
                Directory.Exists(Sandboxed($"{InstalledPrefix}/releases/{version}")) && Directory.Exists(Sandboxed($"{InstalledPrefix}/releases/{next}"))
                && new FileInfo(Sandboxed($"{InstalledPrefix}/current")).LinkTarget == $"releases/{next}");
            Check("the daemon and the web gateway were restarted, and the engine was not",
                running["local.switchboard.daemon"].Id != daemonPid && running["local.switchboard.web"].Id != webPid
                && running["local.switchboard.engine"].Id == enginePid && !running["local.switchboard.engine"].HasExited);
            Check("on the new release the API answers with a token issued before, through the web gateway too",
                await Eventually(async () => (await Json(HttpMethod.Get, $"{api}/v1/network/engine", all))?.GetProperty("version").GetString() is { Length: > 0 })
                && await Eventually(async () => (await Json(HttpMethod.Get, $"{web}/v1/network/engine", all))?.GetProperty("version").GetString() is { Length: > 0 }), Tail("daemon"));
            var daemonsAfter = PinAt(daemonCertificate);
            Check("the upgrade made the daemon's key and certificate again, and the daemon serves with the new one",
                upgraded.Output.Contains("Making the daemon's key and certificate again, as with every release.", StringComparison.Ordinal)
                && daemonsAfter is not null && !daemonsAfter.Equals(daemonsBefore) && Beyond(daemonCertificate, CertificateScope.Daemon) is { Count: 0 },
                $"{daemonsBefore} then {daemonsAfter}");
            Check("it kept the dashboard's, so an account that trusts it has nothing to do", dashboardsBefore is not null && dashboardsBefore.Equals(PinAt(dashboardCertificate)));
            Check("each program still has one store for its key, and no more", await Eventually(() => Task.FromResult(KeyStoresIn(daemonScratch) == 1 && KeyStoresIn(webScratch) == 1)),
                $"{KeyStoresIn(daemonScratch)} and {KeyStoresIn(webScratch)}");

            (daemonPid, webPid) = (running["local.switchboard.daemon"].Id, running["local.switchboard.web"].Id);
            var back = await AsLaunchdWould(nextInstaller, ["rollback", .. installing]);
            Check("going back completes", back.ExitCode == 0 && back.Output.Contains($"The daemon and the web gateway now run release {version}. The engine was not touched.", StringComparison.Ordinal), back.Output);
            Check("the release from before is the current one again, and the other is still there to return to",
                new FileInfo(Sandboxed($"{InstalledPrefix}/current")).LinkTarget == $"releases/{version}" && Directory.Exists(Sandboxed($"{InstalledPrefix}/releases/{next}")));
            Check("the daemon and the web gateway were restarted again, and the engine was not",
                running["local.switchboard.daemon"].Id != daemonPid && running["local.switchboard.web"].Id != webPid
                && running["local.switchboard.engine"].Id == enginePid && !running["local.switchboard.engine"].HasExited);
            Check("and the API answers again, through the web gateway too",
                await Eventually(async () => (await Json(HttpMethod.Get, $"{api}/v1/network/engine", all))?.GetProperty("version").GetString() is { Length: > 0 })
                && await Eventually(async () => (await Json(HttpMethod.Get, $"{web}/v1/network/engine", all))?.GetProperty("version").GetString() is { Length: > 0 }), Tail("daemon"));
            Check("going back left the keys and certificates as they were", daemonsAfter is not null && daemonsAfter.Equals(PinAt(daemonCertificate)) && dashboardsBefore.Equals(PinAt(dashboardCertificate)));

            (daemonPid, webPid) = (running["local.switchboard.daemon"].Id, running["local.switchboard.web"].Id);
            var same = await AsLaunchdWould(installer, ["upgrade", .. installing]);
            Check("upgrading to the release that is already installed restarts nothing",
                same.ExitCode == 0 && same.Output.Contains($"Release {version} is the one already installed. Nothing was restarted.", StringComparison.Ordinal)
                && running["local.switchboard.daemon"].Id == daemonPid && running["local.switchboard.web"].Id == webPid, Last(same.Output));

            // ---- 10. Stop and remove ----------------------------------------------------------------------------------
            Section("Stopping and removing");
            Check("the selection made earlier was remembered by the engine", File.Exists(Sandboxed($"{InstalledPrefix}/engine-home/cache.db")));
            var stopped = await AsLaunchdWould(installer, ["uninstall", "--sandbox-root", root]);
            Check("the release stops its three jobs and keeps the database and the adopted configuration",
                stopped.ExitCode == 0 && running.Count == 0
                && File.Exists(Sandboxed($"{InstalledPrefix}/data/{Store}")) && File.Exists(Sandboxed($"{InstalledPrefix}/config/engine/config.yaml"))
                && stopped.Output.Contains("No engine is running now. Start yours as before", StringComparison.Ordinal), Last(stopped.Output));
            Check("and nothing listens any more", !await Accepts(apiPort) && !await Accepts(webPort) && !await Accepts(proxyPort));
            Check("stopped as launchd stops a job, neither program left a store for its key behind", KeyStoresIn(daemonScratch) == 0 && KeyStoresIn(webScratch) == 0);
            Check("it keeps the keys and certificates with the rest, and says that an account's trust in the dashboard's is the account's to take away",
                File.Exists(dashboardCertificate) && File.Exists(dashboardKey) && File.Exists(daemonKey)
                && stopped.Output.Contains("The dashboard's key and certificate are kept with the rest", StringComparison.Ordinal)
                && stopped.Output.Contains("switchboard platform dashboard untrust", StringComparison.Ordinal), stopped.Output);
            StopAll();
            var removed = Capture(installer, "uninstall", "--purge", "--sandbox-root", root);
            var left = Directory.Exists(root) ? Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories).Where(file => Path.GetFileName(file) is not (".switchboard-rehearsal" or ".DS_Store")).ToList() : [];
            Check("the release removes what it installed, the keys with it", removed.ExitCode == 0 && left.Count == 0, string.Join(", ", left.Take(5)));
            Check("and says, before it removes the certificate, that an account which trusted it trusts it still",
                removed.Output.Contains("trusts it still when this is done", StringComparison.Ordinal) && removed.Output.Contains("switchboard platform dashboard untrust", StringComparison.Ordinal), removed.Output);

            // ---- 11. From an earlier release ----------------------------------------------------------------------------
            // What a Mac that runs an earlier release goes through. That release is installed here by its own installer,
            // from its own zip, as it was handed over: its programs bind their own ports and answer without TLS. Then
            // this release's installer upgrades it, goes back to it, and upgrades it again. It has a sandbox, ports,
            // and an engine of its own; nothing is left of the installation above.
            var turn = 1;
            foreach (var earlierInput in earlierZips)
            {
                Section("Upgrading from an earlier release, installed by its own installer");
                turn++;
                var earlierZip = ReleaseFiles.CopyForVerification(earlierInput, Path.Combine(work, $"baseline{turn}"));
                var earlierFolder = Path.Combine(work, $"earlier{turn}", Path.GetFileNameWithoutExtension(earlierZip));
                var earlierUnzip = Capture("/usr/bin/unzip", "-q", Path.GetFullPath(earlierZip), "-d", Path.Combine(work, $"earlier{turn}"));
                var earlierInstaller = Path.Combine(earlierFolder, "installer", "switchboard-install");
                // SECURITY INVARIANT: an earlier installer is input too. Nothing of it is run until every file
                // matches its own manifest and the manifest names the release the whole zip name says it is.
                var expectedEarlier = System.Text.RegularExpressions.Regex.Match(Path.GetFileName(earlierZip), @"\Aswitchboard-(?<version>.+)-osx-(?:arm64|x64)\.zip\z");
                var earlierSource = new DirectoryReleaseSource(new SwitchBoard.Installer.Hosting.MacSystem(), earlierFolder);
                if (earlierUnzip.ExitCode != 0 || !expectedEarlier.Success || earlierSource.Verify().Count > 0
                    || earlierSource.Manifest?.Version != expectedEarlier.Groups["version"].Value)
                {
                    Console.Error.WriteLine("The earlier release does not match its own manifest and the version its zip names. Nothing of it was run.");
                    return 1;
                }

                FromEarlier.Add(earlierInstaller);
                var named = Capture(earlierInstaller, "--version");
                var earlier = named.ExitCode == 0 ? named.Output.Trim() : string.Empty;
                if (earlier != earlierSource.Manifest!.Version || earlier == version)
                {
                    Console.Error.WriteLine("The earlier installer does not name its manifest's version, or names this release. No upgrade was tried.");
                    return 1;
                }
                FromEarlier.Add(earlier);
                Check("the earlier release unpacks, and its installer names another version than this one", earlierUnzip.ExitCode == 0 && earlier.Length > 0 && earlier != version, $"'{earlier}'");

                root = Path.Combine(work, $"root{turn}");
                home = Path.Combine(work, $"home{turn}");
                Directory.CreateDirectory(home);
                (apiPort, webPort, engineUiPort, proxyPort, oldControllerPort) = (FreePort(), FreePort(), FreePort(), FreePort(), FreePort());
                lastRead = null;
                restarts.Clear();
                askedFor.Clear();
                WriteAConfiguration();
                var upgrading = Installing();
                var (plainApi, apiNow, webNow) = ($"http://127.0.0.1:{apiPort}", $"https://127.0.0.1:{apiPort}", $"https://switchboard.localhost:{webPort}");
                var (daemonsFile, dashboardsFile) = (Sandboxed($"{InstalledPrefix}/identity/daemon.crt"), Sandboxed($"{InstalledPrefix}/identity/dashboard.crt"));

                // The earlier release's installer stages it, as that release's own verification had it do. Its installer
                // takes nothing over in a sandbox, so what its takeover leaves on a Mac is put here by hand, and that is
                // two things: the three jobs loaded, and the takeover noted in the installation's record, whose form has
                // not changed since. From there on everything is the programs' and the installers' own doing: what
                // stands in for launchd starts the three programs from the job definitions that release wrote.
                var earlierStage = Capture(earlierInstaller, ["stage", .. upgrading]);
                var recordOfIt = Sandboxed($"{InstalledPrefix}/state/install.json");
                var asStaged = File.Exists(recordOfIt) ? File.ReadAllText(recordOfIt) : string.Empty;
                var asTakenOver = System.Text.RegularExpressions.Regex.Replace(
                    asStaged, "\"(engineTakenOverAt|cutOverAt)\"\\s*:\\s*null", noted => $"\"{noted.Groups[1].Value}\": \"{DateTimeOffset.UtcNow:O}\"");
                var ledgerOfIt = Path.Combine(root, ".switchboard-rehearsal");
                if (earlierStage.ExitCode == 0 && asTakenOver != asStaged && File.Exists(ledgerOfIt))
                {
                    File.WriteAllText(recordOfIt, asTakenOver);
                    File.WriteAllLines(ledgerOfIt, [.. File.ReadAllLines(ledgerOfIt), .. jobs.Select(job => "fact\tjob:" + job.Label)]);
                }

                for (var reading = 0; reading < 50 && running.Count < jobs.Length; reading++)
                {
                    Attend();
                    await Task.Delay(100);
                }

                // What is asked of the earlier release goes by what it is, and not by its name. One whose installer
                // made keys and certificates serves over TLS, keeps the store this release keeps, and is asked as
                // this release is. One that made none is of the shape release 0.2.1 has, and is asked as below.
                if (Directory.Exists(Sandboxed($"{InstalledPrefix}/identity")))
                {
                    await FromOneThatServesOverTls(version, installer, earlier, earlierInstaller, earlierStage.ExitCode == 0 && asTakenOver != asStaged, Last(earlierStage.Output), upgrading);
                    continue;
                }

                Check($"release {earlier} is staged by its own installer and runs as it does on a Mac that has it: its daemon answers without TLS",
                    earlierStage.ExitCode == 0 && asTakenOver != asStaged && running.Count == jobs.Length
                    && await Eventually(async () => (await http.GetAsync($"{plainApi}/health")).IsSuccessStatusCode)
                    && await Eventually(async () => (await http.GetAsync($"http://127.0.0.1:{webPort}/")).IsSuccessStatusCode)
                    && Held("local.switchboard.daemon").Count == 0 && !Directory.Exists(Sandboxed($"{InstalledPrefix}/identity")),
                    $"{Last(earlierStage.Output)} | {Tail("daemon")}");

                // The same path before and after: it goes through the link to whichever release is the current one.
                var installedCli = Sandboxed($"{InstalledPrefix}/current/cli/switchboard");
                var store = Sandboxed($"{InstalledPrefix}/data");
                var fromBefore = Issue(installedCli, store, "from-before", "Observe", "Control", "Administer");

                // A route says whose it is since the release after 0.2.1, which has `/v1/engine` where this one has
                // `/v1/network/engine`. The earlier release is asked by the routes it has.
                using var byThisReleasesRoute = await Send(HttpMethod.Get, $"{plainApi}/v1/network/engine", fromBefore);
                var (itsEngine, itsSelection) = byThisReleasesRoute.StatusCode == HttpStatusCode.NotFound
                    ? ($"{plainApi}/v1/engine", $"{plainApi}/v1/routing/proxy-groups/Exit/selection")
                    : ($"{plainApi}/v1/network/engine", $"{plainApi}/v1/network/routing/proxy-groups/Exit/selection");
                var chosen = await Json(HttpMethod.Put, itsSelection, fromBefore, """{"proxy":"REJECT"}""");
                Check("a token is issued with its command and a change is made with it, so that its audit trail has entries", fromBefore is not null && chosen?.GetProperty("selected").GetString() == "REJECT");

                using var engineNow = ToEngine(Job("local.switchboard.engine").Arguments[^1]);
                var engineBefore = running["local.switchboard.engine"].Id;
                var (daemonBefore, webBefore) = (running["local.switchboard.daemon"].Id, running["local.switchboard.web"].Id);
                var namedARuntime = NamesARuntime(Job("local.switchboard.daemon").Environment);

                bool FormerStoreIsThere() => File.Exists(Sandboxed($"{InstalledPrefix}/data/{FormerStore}"));
                bool StoreIsThere() => File.Exists(Sandboxed($"{InstalledPrefix}/data/{Store}"));
                async Task<HttpStatusCode> Answered(string url, string? bearer)
                {
                    using var answer = await Send(HttpMethod.Get, url, bearer);
                    return answer.StatusCode;
                }

                var planned = Capture(installer, ["plan", .. upgrading]);
                Check("this release's plan shows the keys and certificates it would make and what an upgrade does beyond its steps, and changes nothing",
                    planned.ExitCode == 0 && planned.Output.Contains("/identity/daemon.crt", StringComparison.Ordinal)
                    && planned.Output.Contains($"'upgrade' to release {version} also makes the daemon's key and certificate again", StringComparison.Ordinal)
                    && !Directory.Exists(Sandboxed($"{InstalledPrefix}/identity")) && (await http.GetAsync($"{plainApi}/health")).IsSuccessStatusCode, planned.Output);
                Check("it says first that the earlier release's store is not read and goes, with its tokens and its audit trail",
                    planned.Output.Contains("This release keeps a store of its own and does not read the one an earlier release kept:", StringComparison.Ordinal)
                    && planned.Output.Contains($"/data/{FormerStore}", StringComparison.Ordinal)
                    && planned.Output.Contains("Nothing is carried over: tokens are issued again.", StringComparison.Ordinal) && FormerStoreIsThere() && !StoreIsThere(), planned.Output);

                var up = await AsLaunchdWould(installer, ["upgrade", .. upgrading]);
                Check("the upgrade completes and says that the engine was not touched", up.ExitCode == 0 && up.Output.Contains($"The daemon and the web gateway run release {version}. The engine was not touched.", StringComparison.Ordinal), up.Output);
                Check("the daemon and the web gateway were loaded again from job definitions that have launchd hold their ports, and the engine is the same process",
                    running["local.switchboard.daemon"].Id != daemonBefore && running["local.switchboard.web"].Id != webBefore
                    && running["local.switchboard.engine"].Id == engineBefore && !running["local.switchboard.engine"].HasExited
                    && Held("local.switchboard.daemon").Count == 2 && Held("local.switchboard.web").Count == 2);
                Check("what the earlier release was started with is kept, to go back to", Directory.Exists(Sandboxed($"{InstalledPrefix}/state/definitions/{earlier}")));
                Check("the job definitions this release wrote name no .NET runtime, whatever the earlier release's named",
                    !NamesARuntime(Job("local.switchboard.daemon").Environment) && !NamesARuntime(Job("local.switchboard.web").Environment),
                    string.Join(", ", Job("local.switchboard.daemon").Environment.Keys.Concat(Job("local.switchboard.web").Environment.Keys).Where(key => key.StartsWith("DOTNET", StringComparison.Ordinal))));
                Check("the daemon answers over TLS by its key, and no longer without TLS",
                    await Eventually(async () => (await Get($"{apiNow}/health")).IsSuccessStatusCode) && await GetsNoAnswer(http, $"{plainApi}/health"), Tail("daemon"));

                // The owner's ruling: the earlier release's store is not brought up to date. This release starts one of
                // its own, and the earlier one is deleted once this release is up, with what it holds.
                Check("with this release up, the earlier release's store is deleted, and the installer says so and how tokens are issued again",
                    !FormerStoreIsThere() && !File.Exists(Sandboxed($"{InstalledPrefix}/data/{FormerStore}-wal")) && !File.Exists(Sandboxed($"{InstalledPrefix}/data/{FormerStore}-shm")) && StoreIsThere()
                    && up.Output.Contains("Deleted the store an earlier release kept, which this release does not read:", StringComparison.Ordinal)
                    && up.Output.Contains("Issue tokens again with:", StringComparison.Ordinal)
                    && up.Output.IndexOf("The daemon and the web gateway run release", StringComparison.Ordinal) < up.Output.IndexOf("Deleted the store", StringComparison.Ordinal),
                    string.Join(", ", Directory.GetFiles(store).Select(Path.GetFileName)));
                Check("so the token of the earlier release is no longer accepted", await Answered($"{apiNow}/v1/network/engine", fromBefore) == HttpStatusCode.Unauthorized);
                var anew = Issue(installedCli, store, "anew", "Observe", "Control", "Administer");
                Check("a token issued again is accepted, through the web gateway too, which is served over TLS under its name and not without",
                    anew is not null
                    && (await Json(HttpMethod.Get, $"{apiNow}/v1/network/engine", anew))?.GetProperty("version").GetString() is { Length: > 0 }
                    && await Eventually(async () => (await Get(webNow)).IsSuccessStatusCode)
                    && (await Json(HttpMethod.Get, $"{webNow}/v1/network/engine", anew))?.GetProperty("version").GetString() is { Length: > 0 }
                    && await GetsNoAnswer(http, $"http://127.0.0.1:{webPort}/"), Tail("web"));
                Check("the engine still uses what was chosen before the upgrade",
                    Parse(await engineNow.GetStringAsync("proxies")).GetProperty("proxies").GetProperty("Exit").GetProperty("now").GetString() == "REJECT");
                var sound = Capture(installer, ["verify", .. upgrading]);
                Check("this release's check finds the installation sound, and warns of no store left behind",
                    sound.ExitCode == 0 && !sound.Output.Contains("FAILED", StringComparison.Ordinal) && !sound.Output.Contains("the store of an earlier release", StringComparison.Ordinal), sound.Output);

                var (daemonsThen, dashboardsThen) = (PinAt(daemonsFile), PinAt(dashboardsFile));
                (daemonBefore, webBefore) = (running["local.switchboard.daemon"].Id, running["local.switchboard.web"].Id);
                var goneBack = await AsLaunchdWould(installer, ["rollback", .. upgrading]);
                Check($"going back completes, and puts back the job definitions release {earlier} was started with",
                    goneBack.ExitCode == 0 && goneBack.Output.Contains($"The daemon and the web gateway now run release {earlier}. The engine was not touched.", StringComparison.Ordinal)
                    && goneBack.Output.Contains($"Put back, as release {earlier} was started with them:", StringComparison.Ordinal)
                    && Held("local.switchboard.daemon").Count == 0 && Held("local.switchboard.web").Count == 0, goneBack.Output);
                Check("it says that the earlier release starts an empty store, and that this release's is left for coming back",
                    goneBack.Output.Contains($"Release {earlier} keeps a store of its own, and none is there", StringComparison.Ordinal)
                    && goneBack.Output.Contains($"Release {earlier} starts an empty one. Issue its tokens again.", StringComparison.Ordinal)
                    && goneBack.Output.Contains("The store of the release gone back from is left as it is", StringComparison.Ordinal), goneBack.Output);
                Check("the job definitions put back name a .NET runtime again if they did before, so the runtime that release runs on has to stay on the Mac for as long as it is kept",
                    NamesARuntime(Job("local.switchboard.daemon").Environment) == namedARuntime, $"before the upgrade {namedARuntime}, after going back {NamesARuntime(Job("local.switchboard.daemon").Environment)}");
                Check("its programs run again as they did, without TLS, and the engine is the same process",
                    await Eventually(async () => (await http.GetAsync($"{plainApi}/health")).IsSuccessStatusCode)
                    && await Eventually(async () => (await http.GetAsync($"http://127.0.0.1:{webPort}/")).IsSuccessStatusCode)
                    && running["local.switchboard.daemon"].Id != daemonBefore && running["local.switchboard.web"].Id != webBefore
                    && running["local.switchboard.engine"].Id == engineBefore && !running["local.switchboard.engine"].HasExited, Tail("daemon"));
                Check("the keys and certificates are left where they are, and it says so",
                    daemonsThen is not null && daemonsThen.Equals(PinAt(daemonsFile)) && dashboardsThen is not null && dashboardsThen.Equals(PinAt(dashboardsFile))
                    && goneBack.Output.Contains($"Release {earlier} serves without the keys and certificates", StringComparison.Ordinal), goneBack.Output);
                Check("the earlier release keeps a new store of its own, knows no token from either store, and never opened this release's",
                    await Eventually(() => Task.FromResult(FormerStoreIsThere())) && StoreIsThere()
                    && await Answered(itsEngine, fromBefore) == HttpStatusCode.Unauthorized
                    && await Answered(itsEngine, anew) == HttpStatusCode.Unauthorized);
                var itsOwnCheck = Capture(earlierInstaller, ["verify", .. upgrading]);
                Check("the earlier release's own installer finds the installation sound", itsOwnCheck.ExitCode == 0 && !itsOwnCheck.Output.Contains("FAILED", StringComparison.Ordinal), itsOwnCheck.Output);
                var whileBack = Issue(installedCli, store, "gone-back", "Observe", "Control");
                var chosenBack = await Json(HttpMethod.Put, itsSelection, whileBack, """{"proxy":"DIRECT"}""");
                Check("with a token issued by its own command, the earlier release answers and a change made through it is carried out",
                    whileBack is not null && await Answered(itsEngine, whileBack) == HttpStatusCode.OK && chosenBack?.GetProperty("selected").GetString() == "DIRECT");

                var upAgain = await AsLaunchdWould(installer, ["upgrade", .. upgrading]);
                Check("upgrading again completes, the daemon answers by a key made anew, and the store the earlier release made is deleted again",
                    upAgain.ExitCode == 0 && await Eventually(async () => (await Get($"{apiNow}/health")).IsSuccessStatusCode)
                    && PinAt(daemonsFile) is { } madeAnew && !madeAnew.Equals(daemonsThen)
                    && !FormerStoreIsThere() && upAgain.Output.Contains("Deleted the store an earlier release kept", StringComparison.Ordinal), upAgain.Output);
                Check("the dashboard is served with the certificate from before going back, so an account that trusted it has nothing to do",
                    await Eventually(async () => (await Get(webNow)).IsSuccessStatusCode) && dashboardsThen is not null && dashboardsThen.Equals(PinAt(dashboardsFile)), Tail("web"));
                Check("this release's store is the one it left: the token issued before going back is accepted, and the earlier release's is not",
                    (await Json(HttpMethod.Get, $"{apiNow}/v1/network/engine", anew))?.GetProperty("version").GetString() is { Length: > 0 }
                    && await Answered($"{apiNow}/v1/network/engine", whileBack) == HttpStatusCode.Unauthorized);

                // The earlier release wrote to a store of its own, so nothing of it is in this release's audit trail:
                // the trail holds what this release recorded, in a chain that begins with the store, and verifies.
                var verdict = Capture(installedCli, "--data-dir", store, "platform", "audit", "verify");
                var trail = await Json(HttpMethod.Get, $"{apiNow}/v1/platform/audit?limit=50", anew);
                var recorded = trail?.GetProperty("entries").EnumerateArray().ToList() ?? [];
                Check("its audit trail holds what this release recorded and nothing of the earlier one's, and verifies",
                    verdict.ExitCode == 0 && trail?.GetProperty("integrity") is { ValueKind: JsonValueKind.Object } upkeepFound && upkeepFound.GetProperty("intact").GetBoolean()
                    && recorded.Count(entry => entry.GetProperty("action").GetString() == "IssueAccessToken" && entry.GetProperty("actor").GetProperty("kind").GetString() == "LocalOperator") == 1
                    && recorded.All(entry => entry.GetProperty("action").GetString() != "SelectProxy"),
                    $"{verdict.Output} {trail?.GetProperty("integrity").GetRawText()} {string.Join(' ', recorded.Select(entry => entry.GetProperty("action").GetString()))}");

                var stoppedAgain = await AsLaunchdWould(installer, ["uninstall", "--sandbox-root", root]);
                StopAll();
                var removedAgain = Capture(installer, "uninstall", "--purge", "--sandbox-root", root);
                var leftAgain = Directory.Exists(root) ? Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories).Where(file => Path.GetFileName(file) is not (".switchboard-rehearsal" or ".DS_Store")).ToList() : [];
                Check("and this release stops and removes all of it, what was kept of the earlier release with it",
                    stoppedAgain.ExitCode == 0 && running.Count == 0 && removedAgain.ExitCode == 0 && leftAgain.Count == 0, string.Join(", ", leftAgain.Take(5)));
            }
        }
        catch (Exception failure)
        {
            failures++;
            Console.WriteLine($"  FAILED  the verification itself stopped: {failure.GetType().Name}: {failure.Message}");
            foreach (var program in new[] { "engine-by-hand", "engine", "daemon", "web", "web-alone" })
            {
                if (Tail(program) is { Length: > 0 } tail)
                {
                    Console.WriteLine($"          last lines of {program}: {tail}");
                }
            }
        }
        finally
        {
            StopAll();
            if (Directory.Exists(work))
            {
                Directory.Delete(work, recursive: true);
            }
        }

        Console.WriteLine();
        Console.WriteLine(failures == 0 ? "VERIFIED: every check passed." : $"NOT VERIFIED: {failures} check(s) failed.");
        return failures == 0 ? 0 : 1;

        // ---- helpers --------------------------------------------------------------------------------------------------

        void Section(string title) => Console.WriteLine($"{title}:");

        void Check(string claim, bool holds, string? detail = null)
        {
            Console.WriteLine($"  {(holds ? "ok     " : "FAILED ")} {claim}");
            if (!holds)
            {
                failures++;
                if (!string.IsNullOrWhiteSpace(detail))
                {
                    Console.WriteLine($"          {detail}");
                }
            }
        }

        // An installed path, moved beneath the sandbox the way the installer's rehearsal mode moves it.
        string Sandboxed(string text) => text
            .Replace(InstalledPrefix, root + InstalledPrefix, StringComparison.Ordinal)
            .Replace(InstalledLogs, root + InstalledLogs, StringComparison.Ordinal);

        // A job definition the installer wrote, read the way launchd would read it.
        (List<string> Arguments, Dictionary<string, string> Environment, string? WorkingDirectory) Job(string label)
        {
            var dict = XDocument.Load(Path.Combine(root, "Library", "LaunchDaemons", label + ".plist")).Root!.Element("dict")!;
            XElement? Value(string key) => dict.Elements("key").FirstOrDefault(element => element.Value == key)?.ElementsAfterSelf().First();

            var arguments = Value("ProgramArguments")!.Elements("string").Select(element => Sandboxed(element.Value)).ToList();
            var environment = Value("EnvironmentVariables") is { } variables
                ? variables.Elements("key").ToDictionary(key => key.Value, key => Sandboxed(key.ElementsAfterSelf().First().Value))
                : [];
            return (arguments, environment, Value("WorkingDirectory") is { } directory ? Sandboxed(directory.Value) : null);
        }

        // The sockets a job definition has launchd hold for the job: under which name, at which address, on which port.
        List<(string Name, string Node, string Service)> Held(string label)
        {
            var dict = XDocument.Load(Path.Combine(root, "Library", "LaunchDaemons", label + ".plist")).Root!.Element("dict")!;
            var sockets = dict.Elements("key").FirstOrDefault(element => element.Value == "Sockets")?.ElementsAfterSelf().First();
            return sockets is null
                ? []
                : [.. from name in sockets.Elements("key")
                      from held in name.ElementsAfterSelf().First().Elements("dict")
                      where Of(held, "SockType") == "stream"
                      select (name.Value, Of(held, "SockNodeName"), Of(held, "SockServiceName"))];

            static string Of(XElement held, string key) => held.Elements("key").FirstOrDefault(element => element.Value == key)?.ElementsAfterSelf().First().Value ?? string.Empty;
        }

        // Stands in for launchd while an installer command runs, and for a moment after it.
        async Task<(int ExitCode, string Output)> AsLaunchdWould(string program, string[] arguments)
        {
            var command = Task.Run(() => Capture(program, arguments));
            while (!command.IsCompleted)
            {
                Attend();
                await Task.Delay(100);
            }

            // What the command wrote last is read twice more, because only what was read the same twice is acted on.
            for (var reading = 0; reading < 3; reading++)
            {
                Attend();
                await Task.Delay(100);
            }

            return await command;
        }

        // Does what launchd would do with what the rehearsing installer wrote down: starts a job that is loaded and not
        // running, stops one that is running and no longer loaded, and starts one again for which a new restart was
        // asked, or which was loaded once more: a job that is unloaded and loaded again at once, which is how a changed
        // definition is taken up, is loaded before and after, and is started from its definition as it then is.
        void Attend()
        {
            HashSet<string> facts;
            try
            {
                var ledger = Path.Combine(root, ".switchboard-rehearsal");
                facts = File.Exists(ledger)
                    ? [.. File.ReadAllLines(ledger).Where(line => line.StartsWith("fact\t", StringComparison.Ordinal)).Select(line => line[5..])]
                    : [];
            }
            catch (IOException)
            {
                return;
            }

            // The installer may be in the middle of writing. Only what was read the same twice in a row is acted on.
            if (lastRead is null || !lastRead.SetEquals(facts))
            {
                lastRead = facts;
                return;
            }

            foreach (var (label, name) in jobs)
            {
                var loaded = facts.Contains("job:" + label);
                var asked = facts.Count(fact => fact.StartsWith($"restart:{label}#", StringComparison.Ordinal) || fact.StartsWith($"load:{label}#", StringComparison.Ordinal));
                if (loaded && !running.ContainsKey(label))
                {
                    running[label] = Start(Job(label), name);
                    restarts[label] = asked;
                    askedFor.Add(name);
                }
                else if (!loaded && running.Remove(label, out var unloaded))
                {
                    Stop(unloaded);
                }
                else if (loaded && asked > restarts.GetValueOrDefault(label))
                {
                    Stop(running[label]);
                    running[label] = Start(Job(label), name);
                    restarts[label] = asked;
                }
            }
        }

        // As launchd stops a job: it asks the program to stop, and kills it only when it does not. A program that is
        // asked lets go of the key it serves with; one that is killed leaves the Mac's store for it behind.
        static void Stop(Process process)
        {
            if (process.HasExited)
            {
                return;
            }

            Capture("/bin/kill", "-TERM", process.Id.ToString(System.Globalization.CultureInfo.InvariantCulture));
            if (!process.WaitForExit(10_000))
            {
                ReleaseChildren.Stop(process);
            }
        }

        // A program's environment as its job gives it, with a port, a directory for its key, and a directory for its
        // log of its own, so that it runs beside the one the job started, and then with what is named changed.
        Dictionary<string, string> Apart(Dictionary<string, string> ofTheJob, string name, params (string Setting, string? Value)[] changed)
        {
            var own = new Dictionary<string, string>(ofTheJob, StringComparer.Ordinal);
            var scratch = Directory.CreateDirectory(Path.Combine(work, name, ServingKeyScratch.DirectoryName)).FullName;
            File.SetUnixFileMode(scratch, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            own["Transport__KeyScratch"] = scratch;
            foreach (var log in new[] { "Web__LogDirectory", "App__LogDirectory" }.Where(own.ContainsKey))
            {
                own[log] = Directory.CreateDirectory(Path.Combine(work, name, "log")).FullName;
            }

            if (own.ContainsKey("Web__Port"))
            {
                own["Web__Port"] = FreePort().ToString(System.Globalization.CultureInfo.InvariantCulture);
            }

            foreach (var (setting, value) in changed)
            {
                if (value is null)
                {
                    own.Remove(setting);
                }
                else
                {
                    own[setting] = value;
                }
            }

            return own;
        }

        // A client that takes an answer only from the key of the certificate in a file, read when it asks.
        static HttpClient Bound(Func<string> certificate) => new(new SocketsHttpHandler
        {
            UseProxy = false,
            AllowAutoRedirect = false,
            UseCookies = false,
            ConnectCallback = async (context, cancellationToken) =>
            {
                var connection = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                try
                {
                    await connection.ConnectAsync(new IPEndPoint(IPAddress.Loopback, context.DnsEndPoint.Port), cancellationToken);
                    return new NetworkStream(connection, ownsSocket: true);
                }
                catch
                {
                    connection.Dispose();
                    throw;
                }
            },
            SslOptions = { RemoteCertificateValidationCallback = (sender, presented, chain, errors) => PinAt(certificate()) is { } pin && pin.Accepts()(sender, presented, chain, errors) },
        })
        { Timeout = TimeSpan.FromSeconds(10) };

        static HttpClient ToEngine(string socket) => new(new SocketsHttpHandler
        {
            UseProxy = false,
            ConnectCallback = async (_, cancellationToken) =>
            {
                var connection = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
                await connection.ConnectAsync(new UnixDomainSocketEndPoint(socket), cancellationToken);
                return new NetworkStream(connection, ownsSocket: true);
            },
        })
        { BaseAddress = new Uri("http://engine.invalid/"), Timeout = TimeSpan.FromSeconds(5) };

        // The pin of the key a certificate in a file carries, or nothing when there is no certificate to read there.
        static ServerPin? PinAt(string path)
        {
            try
            {
                using var certificate = X509Certificate2.CreateFromPem(File.ReadAllText(path));
                return ServerPin.Of(certificate);
            }
            catch (Exception unreadable) when (unreadable is IOException or CryptographicException or UnauthorizedAccessException)
            {
                return null;
            }
        }

        // In what a certificate in a file goes beyond a scope, today; nothing when it cannot be read.
        static IReadOnlyList<string>? Beyond(string path, CertificateScope scope)
        {
            try
            {
                using var certificate = X509Certificate2.CreateFromPem(File.ReadAllText(path));
                return scope.Violations(certificate, DateTimeOffset.UtcNow);
            }
            catch (Exception unreadable) when (unreadable is IOException or CryptographicException or UnauthorizedAccessException)
            {
                return null;
            }
        }

        // How many stores for a key the Mac keeps in a directory: a store is one file and its lock beside it. Anything
        // else in there is not what belongs there, and counts as too many.
        static int KeyStoresIn(string directory)
        {
            if (!Directory.Exists(directory))
            {
                return 0;
            }

            var kept = Directory.GetFileSystemEntries(directory).Select(entry => Path.GetFileName(entry)).ToList();
            var stores = kept.Count(entry => entry.EndsWith(".keychain", StringComparison.Ordinal));
            return kept.Count == stores * 2 ? stores : int.MaxValue;
        }

        HttpClient For(string url) =>
            url.StartsWith("https://switchboard.localhost:", StringComparison.Ordinal) ? dashboard
            : url.StartsWith("https://", StringComparison.Ordinal) ? daemon
            : http;

        Task<HttpResponseMessage> Get(string url) => For(url).GetAsync(url);

        static async Task<bool> GetsNoAnswer(HttpClient client, string url)
        {
            try
            {
                using var answer = await client.GetAsync(url);
                return false;
            }
            catch (Exception none) when (none is HttpRequestException or TaskCanceledException)
            {
                return true;
            }
        }

        Process Start((List<string> Arguments, Dictionary<string, string> Environment, string? WorkingDirectory) job, string name)
        {
            var start = new ProcessStartInfo(job.Arguments[0]) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
            foreach (var argument in job.Arguments.Skip(1))
            {
                start.ArgumentList.Add(argument);
            }

            // As under launchd: nothing but what the job definition gives it.
            start.Environment.Clear();
            start.Environment["PATH"] = "/usr/bin:/bin:/usr/sbin:/sbin";
            foreach (var (key, value) in job.Environment)
            {
                start.Environment[key] = value;
            }

            // A job of this release names no .NET runtime, because its program needs none on the Mac. So that
            // it is seen to need none, and not to find the one this Mac happens to have, it is told that the
            // runtime is in an empty place: a program that looked for one would stop there and say so. A job
            // that names a runtime is an earlier release's, and is started as it says.
            if (!NamesARuntime(job.Environment))
            {
                foreach (var variable in RuntimeLocations)
                {
                    start.Environment[variable] = "/var/empty";
                }
            }

            if (job.WorkingDirectory is not null)
            {
                start.WorkingDirectory = job.WorkingDirectory;
            }

            // A job that is started again adds to what it logged before.
            var log = new StreamWriter(Path.Combine(work, name + ".log"), append: true) { AutoFlush = true };
            var process = Process.Start(ReleaseChildren.Prepare(start)) ?? throw new InvalidOperationException($"{job.Arguments[0]} could not be started.");
            process.OutputDataReceived += (_, line) => { lock (log) { log.WriteLine(line.Data); } };
            process.ErrorDataReceived += (_, line) => { lock (log) { log.WriteLine(line.Data); } };
            process.BeginOutputReadLine();
            process.BeginErrorReadLine();
            started.Add(process);
            return process;
        }

        static void CopyDirectory(string from, string to)
        {
            foreach (var file in Directory.EnumerateFiles(from, "*", SearchOption.AllDirectories))
            {
                var target = Path.Combine(to, Path.GetRelativePath(from, file));
                Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                File.Copy(file, target);
            }
        }

        void StopAll()
        {
            foreach (var process in Enumerable.Reverse(started))
            {
                Stop(process);
                process.Dispose();
            }

            started.Clear();
        }

        // What a Mac that runs an earlier release of today's shape goes through: one that serves over TLS with keys
        // its installer made, keeps the store this release keeps, and has today's routes. It was staged by its
        // own installer, and its three jobs run. This release's installer upgrades it, goes back to it, and
        // upgrades it again; the store is one and the same throughout, so what was issued and recorded before
        // has to be there after each step.
        async Task FromOneThatServesOverTls(string version, string installer, string earlier, string earlierInstaller, bool stagedAndTakenOver, string staging, string[] upgrading)
        {
            const string ofDaemon = "local.switchboard.daemon", ofWeb = "local.switchboard.web", ofEngine = "local.switchboard.engine";
            var (plain, api, web) = ($"http://127.0.0.1:{apiPort}", $"https://127.0.0.1:{apiPort}", $"https://switchboard.localhost:{webPort}");
            var (daemons, dashboards) = (Sandboxed($"{InstalledPrefix}/identity/daemon.crt"), Sandboxed($"{InstalledPrefix}/identity/dashboard.crt"));
            var (cli, data) = (Sandboxed($"{InstalledPrefix}/current/cli/switchboard"), Sandboxed($"{InstalledPrefix}/data"));

            bool OneStore() => File.Exists(Path.Combine(data, Store)) && !File.Exists(Path.Combine(data, FormerStore));
            async Task<bool> Up() => await Eventually(async () => (await Get($"{api}/health")).IsSuccessStatusCode) && await Eventually(async () => (await Get(web)).IsSuccessStatusCode);
            async Task<bool> Accepted(string url, string? bearer) => await Eventually(async () =>
            {
                using var answer = await Send(HttpMethod.Get, url, bearer);
                return answer.StatusCode == HttpStatusCode.OK;
            });

            Check($"release {earlier} is staged by its own installer and runs as it does on a Mac that has it: its daemon answers over TLS, by the key made for it, and not without",
                stagedAndTakenOver && running.Count == jobs.Length && await Up() && await GetsNoAnswer(http, $"{plain}/health")
                && Held(ofDaemon).Count == 2 && Held(ofWeb).Count == 2,
                $"{staging} | {Tail("daemon")}");

            var before = Issue(cli, data, "from-before", "Observe", "Control", "Administer");
            var chosen = await Json(HttpMethod.Put, $"{api}/v1/network/routing/proxy-groups/Exit/selection", before, """{"proxy":"REJECT"}""");
            Check("a token is issued with its command and a change is made with it, in the store this release keeps too",
                before is not null && chosen?.GetProperty("selected").GetString() == "REJECT" && OneStore(), string.Join(", ", Directory.GetFiles(data).Select(Path.GetFileName)));

            var auditHelp = Capture(cli, "platform", "audit", "verify", "--help");
            var oldTrail = await ReadAudit();
            var oldEntries = Entries(oldTrail);
            var auditV1 = auditHelp.ExitCode == 0 && auditHelp.Output.Contains("Check the audit trail's chain.", StringComparison.Ordinal)
                && oldEntries.Count > 0 && oldEntries.All(entry => !entry.TryGetProperty("encodingVersion", out _));
            Check("the published beta.4 enters the audited v1 rollback rehearsal", earlier != "0.3.0-beta.4" || auditV1);
            var oldIds = oldEntries.Select(entry => entry.GetProperty("id").GetGuid()).ToHashSet();
            if (auditV1)
            {
                var originalVerdict = Capture(cli, "--data-dir", data, "platform", "audit", "verify");
                Check("the earlier binary created v1 history and its own audit verifier accepts it before upgrade",
                    originalVerdict.ExitCode == 0 && originalVerdict.Output.Contains("The audit trail is intact.", StringComparison.Ordinal)
                    && oldEntries.Any(entry => Action(entry, "SelectProxy") && entry.GetProperty("requestedValue").GetString() == "REJECT")
                    && oldEntries.Any(entry => Action(entry, "IssueAccessToken")));
            }

            string? revoked = null;
            Guid? ordinaryV2 = null, submittedV2 = null, reservedV2 = null, appendedV1 = null;
            var requestId = Guid.CreateVersion7();
            var operationId = Guid.CreateVersion7();

            using var engine = ToEngine(Job(ofEngine).Arguments[^1]);
            var enginePid = running[ofEngine].Id;
            var (daemonPid, webPid) = (running[ofDaemon].Id, running[ofWeb].Id);
            var namedARuntime = NamesARuntime(Job(ofDaemon).Environment);
            var (daemonsBefore, dashboardsBefore) = (PinAt(daemons), PinAt(dashboards));

            var planned = Capture(installer, ["plan", .. upgrading]);
            Check("this release's plan says what an upgrade does beyond its steps, speaks of no store to delete, and changes nothing",
                planned.ExitCode == 0
                && planned.Output.Contains($"'upgrade' to release {version} also makes the daemon's key and certificate again", StringComparison.Ordinal)
                && !planned.Output.Contains("does not read the one an earlier release kept", StringComparison.Ordinal)
                && daemonsBefore is not null && daemonsBefore.Equals(PinAt(daemons)) && (await Get($"{api}/health")).IsSuccessStatusCode, planned.Output);

            var up = await AsLaunchdWould(installer, ["upgrade", .. upgrading]);
            Check("the upgrade completes and says that the engine was not touched", up.ExitCode == 0 && up.Output.Contains($"The daemon and the web gateway run release {version}. The engine was not touched.", StringComparison.Ordinal), up.Output);
            Check("the daemon and the web gateway were restarted, and the engine is the same process",
                running[ofDaemon].Id != daemonPid && running[ofWeb].Id != webPid && running[ofEngine].Id == enginePid && !running[ofEngine].HasExited);
            Check("what the earlier release was started with is kept, to go back to", Directory.Exists(Sandboxed($"{InstalledPrefix}/state/definitions/{earlier}")));
            Check("the job definitions this release wrote name no .NET runtime, whatever the earlier release's named",
                !NamesARuntime(Job(ofDaemon).Environment) && !NamesARuntime(Job(ofWeb).Environment));

            var daemonsThen = PinAt(daemons);
            Check("the daemon answers over TLS by a key made anew, and the dashboard's certificate is the one from before, so an account that trusts it has nothing to do",
                await Up() && daemonsThen is not null && !daemonsThen.Equals(daemonsBefore) && dashboardsBefore is not null && dashboardsBefore.Equals(PinAt(dashboards)), Tail("daemon"));
            Check("the store is the one the earlier release kept, brought up to date and not replaced: the token issued before is still accepted, through the web gateway too",
                OneStore() && !up.Output.Contains("Deleted the store", StringComparison.Ordinal)
                && await Accepted($"{api}/v1/network/engine", before) && await Accepted($"{web}/v1/network/engine", before), Tail("daemon"));
            Check("the engine still uses what was chosen before the upgrade",
                Parse(await engine.GetStringAsync("proxies")).GetProperty("proxies").GetProperty("Exit").GetProperty("now").GetString() == "REJECT");
            var sound = Capture(installer, ["verify", .. upgrading]);
            Check("this release's check finds the installation sound", sound.ExitCode == 0 && !sound.Output.Contains("FAILED", StringComparison.Ordinal), sound.Output);

            if (auditV1)
            {
                using var ordinary = await Send(HttpMethod.Put, $"{api}/v1/network/routing/proxy-groups/Exit/selection", before, """{"proxy":"DIRECT"}""");
                // Both calls reach the production Unavailable authority. The supplied v7 identifiers and
                // exact shared intent exercise the audit boundary, and authorize no native operation.
                const string intent = """{"expectedState":"Running","expectedGeneration":8,"expectedFencingEpoch":3}""";
                using var reservation = await Send(HttpMethod.Post, $"{api}/v1/network/engine/restart-reservations", before, $$"""{"intent":{{intent}}}""");
                using var submission = await Send(HttpMethod.Put, $"{api}/v1/network/engine/restart-operations/{requestId}", before, $$"""{"operationId":"{{operationId:D}}","intent":{{intent}}}""");
                var upgradedEntries = Entries(await ReadAudit());
                ordinaryV2 = IdOf(upgradedEntries, entry => Action(entry, "SelectProxy") && entry.GetProperty("requestedValue").GetString() == "DIRECT" && EncodingOf(entry) == 2);
                submittedV2 = IdOf(upgradedEntries, entry => Action(entry, "RestartEngine") && FailedAsAdministrator(entry)
                    && entry.GetProperty("requestId").GetGuid() == requestId && entry.GetProperty("operationId").GetGuid() == operationId && EncodingOf(entry) == 2);
                reservedV2 = IdOf(upgradedEntries, entry => Action(entry, "ReserveEngineRestart") && FailedAsAdministrator(entry)
                    && entry.GetProperty("requestId").ValueKind == JsonValueKind.Null && entry.GetProperty("operationId").ValueKind == JsonValueKind.Null && EncodingOf(entry) == 2);
                Check("the new binary appends ordinary v2 and both real Unavailable audit attempts as the administrator, with no engine effect",
                    ordinary.IsSuccessStatusCode && reservation.StatusCode == HttpStatusCode.ServiceUnavailable && submission.StatusCode == HttpStatusCode.ServiceUnavailable
                    && ordinaryV2 is not null && submittedV2 is not null && reservedV2 is not null
                    && running[ofEngine].Id == enginePid && !running[ofEngine].HasExited
                    && Parse(await engine.GetStringAsync("proxies")).GetProperty("proxies").GetProperty("Exit").GetProperty("now").GetString() == "DIRECT");

                revoked = Issue(cli, data, "revoked-under-new-binary", "Observe");
                using var validBeforeRevocation = await Send(HttpMethod.Get, $"{api}/v1/network/engine", revoked);
                var revokedId = revoked?.Split('_').ElementAtOrDefault(1);
                var revocation = Guid.TryParseExact(revokedId, "N", out var tokenId)
                    ? Capture(cli, "--data-dir", data, "platform", "access", "token", "revoke", tokenId.ToString()) : (-1, string.Empty);
                using var refused = await Send(HttpMethod.Get, $"{api}/v1/network/engine", revoked);
                Check("a test token works before revocation under the new binary and is refused afterwards",
                    revoked is not null && validBeforeRevocation.StatusCode == HttpStatusCode.OK && revocation.Item1 == 0 && refused.StatusCode == HttpStatusCode.Unauthorized);
                var newVerdict = Capture(cli, "--data-dir", data, "platform", "audit", "verify");
                Check("the new CLI verifies the v1 to v2 history before rollback", newVerdict.ExitCode == 0 && newVerdict.Output.Contains("The audit trail is intact.", StringComparison.Ordinal));
            }

            (daemonPid, webPid) = (running[ofDaemon].Id, running[ofWeb].Id);
            var back = await AsLaunchdWould(installer, ["rollback", .. upgrading]);
            Check($"going back completes, and release {earlier} runs again from the job definitions it was started with",
                back.ExitCode == 0 && back.Output.Contains($"The daemon and the web gateway now run release {earlier}. The engine was not touched.", StringComparison.Ordinal)
                && NamesARuntime(Job(ofDaemon).Environment) == namedARuntime, back.Output);
            Check("its programs answer again over TLS, the engine is the same process, and it reads the store it was upgraded with: the token issued before is accepted",
                await Up() && running[ofDaemon].Id != daemonPid && running[ofWeb].Id != webPid && running[ofEngine].Id == enginePid && !running[ofEngine].HasExited
                && OneStore() && await Accepted($"{api}/v1/network/engine", before), Tail("daemon"));
            var itsOwnCheck = Capture(earlierInstaller, ["verify", .. upgrading]);
            Check("the earlier release's own installer finds the installation sound", itsOwnCheck.ExitCode == 0 && !itsOwnCheck.Output.Contains("FAILED", StringComparison.Ordinal), itsOwnCheck.Output);

            if (auditV1)
            {
                var rolledBackTrail = await ReadAudit();
                var rolledBackEntries = Entries(rolledBackTrail);
                Check("rollback selected the actual preceding release", new DirectoryInfo(Sandboxed($"{InstalledPrefix}/current")).ResolveLinkTarget(returnFinalTarget: true)?.Name == earlier);
                Check("the old audit API still answers, omits correlation and encoding fields, and presents new actions only as unknown numbers",
                    rolledBackEntries.Count > 0 && rolledBackEntries.All(entry => !entry.TryGetProperty("requestId", out _)
                        && !entry.TryGetProperty("operationId", out _) && !entry.TryGetProperty("encodingVersion", out _))
                    && rolledBackEntries.Any(entry => IsId(entry, submittedV2) && entry.GetProperty("action").ValueKind == JsonValueKind.Number && entry.GetProperty("action").GetInt32() == 8)
                    && rolledBackEntries.Any(entry => IsId(entry, reservedV2) && entry.GetProperty("action").ValueKind == JsonValueKind.Number && entry.GetProperty("action").GetInt32() == 9));
                using var ordinary = await Send(HttpMethod.Put, $"{api}/v1/network/routing/proxy-groups/Exit/selection", before, """{"proxy":"REJECT"}""");
                appendedV1 = IdOf(Entries(await ReadAudit()), entry => Action(entry, "SelectProxy") && entry.GetProperty("requestedValue").GetString() == "REJECT"
                    && !oldIds.Contains(entry.GetProperty("id").GetGuid()));
                using var refused = await Send(HttpMethod.Get, $"{api}/v1/network/engine", revoked);
                Check("the old binary appends an ordinary action to the same history, accepts the retained token and still refuses the revoked token",
                    ordinary.IsSuccessStatusCode && appendedV1 is not null && await Accepted($"{api}/v1/network/engine", before)
                    && revoked is not null && refused.StatusCode == HttpStatusCode.Unauthorized && OneStore());

                var oldVerdict = Capture(cli, "--data-dir", data, "platform", "audit", "verify");
                Check("the old verifier reports the expected format failure; this is not successful audit verification",
                    oldVerdict.ExitCode == 3 && oldVerdict.Output.Contains("The audit trail does not verify.", StringComparison.Ordinal));
                var warned = await Eventually(async () => (await ReadAudit()) is { } trail
                    && trail.GetProperty("integrity") is { ValueKind: JsonValueKind.Object } integrity && !integrity.GetProperty("intact").GetBoolean());
                var warningBefore = (await ReadAudit())?.GetProperty("integrity").GetRawText();
                var schemaBefore = SchemaAndMigrations();
                // The documented `cd / || exit 1` and absolute /usr/bin/sudo select a trusted CWD and
                // service account on an installed Mac. Here the existing sandbox substitutes this account
                // and prefix; run the retained installed binary explicitly, never the current link.
                var retained = CaptureApart(Sandboxed($"{InstalledPrefix}/releases/{version}/cli/switchboard"), new()
                {
                    ["HOME"] = home,
                    ["DOTNET_EnableDiagnostics"] = "0",
                    ["Storage__DataDirectory"] = data,
                    ["Mihomo__Controller"] = $"unix:{Sandboxed($"{InstalledPrefix}/run/engine/mihomo.sock")}",
                    ["SWITCHBOARD_CLI_STARTUP"] = "InstalledStore",
                }, withoutTheRuntime: true, workingDirectory: "/", "platform", "audit", "verify");
                var schemaAfter = SchemaAndMigrations();
                var warningAfter = (await ReadAudit())?.GetProperty("integrity").GetRawText();
                Check("the retained new CLI verifies mixed v1 to v2 to v1 history from the trusted CWD against the installed store",
                    retained.ExitCode == 0 && retained.Output.Contains("The audit trail is intact.", StringComparison.Ordinal));
                Check("its startup applies no pending schema or migration change and its handler leaves the old daemon's warning in place",
                    schemaBefore is not null && schemaBefore == schemaAfter && warned && warningBefore is not null && warningBefore == warningAfter);
            }

            var again = await AsLaunchdWould(installer, ["upgrade", .. upgrading]);
            Check("upgrading again completes, the daemon answers by a key made anew, and the token issued before is still accepted",
                again.ExitCode == 0 && await Up() && PinAt(daemons) is { } madeAnew && !madeAnew.Equals(daemonsThen) && await Accepted($"{api}/v1/network/engine", before), again.Output);

            var soundAgain = Capture(installer, ["verify", .. upgrading]);
            Check("this release's installer finds the installation sound after re-upgrade",
                soundAgain.ExitCode == 0 && !soundAgain.Output.Contains("FAILED", StringComparison.Ordinal), soundAgain.Output);

            var verdict = Capture(cli, "--data-dir", data, "platform", "audit", "verify");
            var trail = await Json(HttpMethod.Get, $"{api}/v1/platform/audit?limit=50", before);
            var recorded = trail?.GetProperty("entries").EnumerateArray().ToList() ?? [];
            Check("its audit trail holds what the earlier release recorded, the token and the change, and verifies",
                verdict.ExitCode == 0 && trail?.GetProperty("integrity") is { ValueKind: JsonValueKind.Object } found && found.GetProperty("intact").GetBoolean()
                && recorded.Any(entry => entry.GetProperty("action").GetString() == "SelectProxy" && entry.GetProperty("requestedValue").GetString() == "REJECT")
                && recorded.Any(entry => entry.GetProperty("action").GetString() == "IssueAccessToken"),
                $"{verdict.Output} {string.Join(' ', recorded.Select(entry => entry.GetProperty("action").GetString()))}");

            if (auditV1)
            {
                using var refused = await Send(HttpMethod.Get, $"{api}/v1/network/engine", revoked);
                Check("after re-upgrade the new verifier accepts every retained generation of history and revocation still holds",
                    verdict.ExitCode == 0 && oldIds.All(id => recorded.Any(entry => IsId(entry, id) && EncodingOf(entry) == 1))
                    && recorded.Any(entry => IsId(entry, ordinaryV2) && EncodingOf(entry) == 2)
                    && recorded.Any(entry => IsId(entry, submittedV2) && EncodingOf(entry) == 2)
                    && recorded.Any(entry => IsId(entry, reservedV2) && EncodingOf(entry) == 2)
                    && recorded.Any(entry => IsId(entry, appendedV1) && EncodingOf(entry) == 1)
                    && revoked is not null && refused.StatusCode == HttpStatusCode.Unauthorized && OneStore());
            }

            var stopped = await AsLaunchdWould(installer, ["uninstall", "--sandbox-root", root]);
            StopAll();
            var removed = Capture(installer, "uninstall", "--purge", "--sandbox-root", root);
            var left = Directory.Exists(root) ? Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories).Where(file => Path.GetFileName(file) is not (".switchboard-rehearsal" or ".DS_Store")).ToList() : [];
            Check("and this release stops and removes all of it, what was kept of the earlier release with it",
                stopped.ExitCode == 0 && running.Count == 0 && removed.ExitCode == 0 && left.Count == 0, string.Join(", ", left.Take(5)));

            async Task<JsonElement?> ReadAudit()
            {
                using var response = await Send(HttpMethod.Get, $"{api}/v1/platform/audit?limit=50", before);
                return response.StatusCode == HttpStatusCode.OK ? Parse(await response.Content.ReadAsStringAsync()) : null;
            }

            string? SchemaAndMigrations()
            {
                var result = Capture("/usr/bin/sqlite3", "-batch", "-init", "/dev/null", "-readonly", Path.Combine(data, Store),
                    "SELECT name, sql FROM sqlite_schema WHERE sql IS NOT NULL ORDER BY name; "
                    + "SELECT MigrationId FROM __EFMigrationsHistory ORDER BY MigrationId; "
                    + "SELECT MigrationId FROM __EFMigrationsHistory_Network ORDER BY MigrationId; "
                    + "SELECT MigrationId FROM __EFMigrationsHistory_Machine ORDER BY MigrationId;");
                return result.ExitCode == 0 ? result.Output : null;
            }

            static List<JsonElement> Entries(JsonElement? trail) => trail?.GetProperty("entries").EnumerateArray().ToList() ?? [];
            static bool Action(JsonElement entry, string action) => entry.GetProperty("action") is { ValueKind: JsonValueKind.String } value && value.GetString() == action;
            static bool IsId(JsonElement entry, Guid? id) => id is not null && entry.GetProperty("id").GetGuid() == id;
            static int EncodingOf(JsonElement entry) => entry.GetProperty("encodingVersion").GetInt32();
            static Guid? IdOf(List<JsonElement> entries, Func<JsonElement, bool> matches) => entries.Where(matches).Select(entry => (Guid?)entry.GetProperty("id").GetGuid()).FirstOrDefault();
            static bool FailedAsAdministrator(JsonElement entry) => entry.GetProperty("outcome").GetString() == "Failed"
                && entry.GetProperty("actor").GetProperty("kind").GetString() == "AccessToken" && entry.GetProperty("actor").GetProperty("name").GetString() == "from-before";
        }

        // What a program said before it could log, which launchd would keep, and then the last of its own log.
        string Tail(string name)
        {
            var said = LastLines(Path.Combine(work, name + ".log"));
            var logged = name is "daemon" or "web" ? LastLines(Sandboxed($"{InstalledLogs}/{name}/{name}.log")) : string.Empty;
            return logged.Length == 0 ? said : $"{said} || its own log: {logged}";

            static string LastLines(string log)
            {
                if (!File.Exists(log))
                {
                    return string.Empty;
                }

                using var stream = new FileStream(log, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                using var reader = new StreamReader(stream);
                return string.Join(" | ", reader.ReadToEnd().Split('\n', StringSplitOptions.RemoveEmptyEntries).TakeLast(4));
            }
        }

        static string Last(string text) => string.Join(" | ", text.Split('\n', StringSplitOptions.RemoveEmptyEntries).TakeLast(3));

        static (int ExitCode, string Output) Capture(string program, params string[] arguments)
        {
            var start = new ProcessStartInfo(program) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
            foreach (var argument in arguments)
            {
                start.ArgumentList.Add(argument);
            }

            // The installer and the command are given nowhere to find a .NET runtime. See where the installer is
            // first run. An earlier release's are not held to that: they ran on the runtime of the Mac, and they
            // are not what is being verified.
            if (Path.GetFileName(program) is "switchboard-install" or "switchboard" && !IsOfAnEarlierRelease(program))
            {
                foreach (var variable in RuntimeLocations)
                {
                    start.Environment[variable] = "/var/empty";
                }
            }

            using var process = Process.Start(ReleaseChildren.Prepare(start)) ?? throw new InvalidOperationException($"{program} could not be started.");
            var answer = ReleaseChildren.Capture(process);
            return (answer.ExitCode, answer.Output + answer.Error);
        }

        // Whether a job's environment names a place to find a .NET runtime in.
        static bool NamesARuntime(Dictionary<string, string> environment) =>
            environment.Keys.Any(key => key.StartsWith("DOTNET_ROOT", StringComparison.Ordinal));

        // Whether a program is an earlier release's: its installer, noted when it was unpacked, or the command
        // of the release that is current, which is reached through the link to it, when that release is the
        // earlier one.
        static bool IsOfAnEarlierRelease(string program) =>
            FromEarlier.Contains(program)
            || (Path.GetDirectoryName(Path.GetDirectoryName(program)) is { } release
                && new DirectoryInfo(release).LinkTarget is { } target
                && FromEarlier.Contains(Path.GetFileName(target)));

        // Runs a program with nothing in its environment but what is given, and, where asked, with every place a .NET
        // runtime is looked for pointing at an empty directory.
        static (int ExitCode, string Output) CaptureApart(string program, Dictionary<string, string> environment, bool withoutTheRuntime, string? workingDirectory = null, params string[] arguments)
        {
            var start = new ProcessStartInfo(program) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
            foreach (var argument in arguments)
            {
                start.ArgumentList.Add(argument);
            }
            start.Environment.Clear();
            start.Environment["PATH"] = "/usr/bin:/bin:/usr/sbin:/sbin";
            foreach (var (name, value) in environment)
            {
                start.Environment[name] = value;
            }

            if (withoutTheRuntime)
            {
                foreach (var variable in RuntimeLocations)
                {
                    start.Environment[variable] = "/var/empty";
                }
            }

            if (workingDirectory is not null)
            {
                start.WorkingDirectory = workingDirectory;
            }

            using var process = Process.Start(ReleaseChildren.Prepare(start)) ?? throw new InvalidOperationException($"{program} could not be started.");
            try
            {
                var answer = ReleaseChildren.Capture(process, milliseconds: 20_000);
                return (answer.ExitCode, answer.Output + answer.Error);
            }
            catch (TimeoutException)
            {
                return (-1, "It was still running after twenty seconds.");
            }
        }

        // Runs the command as the installed script starts it for whoever types a word that needs no administrator:
        // with nothing in its environment but a home, the script's own fixed settings, and what is given here,
        // and with nowhere to find a .NET runtime.
        static (int ExitCode, string Output) AsACaller(string cli, string home, (string Name, string Value)[] alsoInItsEnvironment, params string[] words)
        {
            var start = new ProcessStartInfo(cli) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = "/" };
            foreach (var word in words)
            {
                start.ArgumentList.Add(word);
            }

            start.Environment.Clear();
            start.Environment["HOME"] = home;
            start.Environment["SWITCHBOARD_CLI_STARTUP"] = "NoStore";
            start.Environment["DOTNET_EnableDiagnostics"] = "0";
            foreach (var variable in RuntimeLocations)
            {
                start.Environment[variable] = "/var/empty";
            }

            foreach (var (name, value) in alsoInItsEnvironment)
            {
                start.Environment[name] = value;
            }

            using var process = Process.Start(ReleaseChildren.Prepare(start)) ?? throw new InvalidOperationException($"{cli} could not be started.");
            try
            {
                var answer = ReleaseChildren.Capture(process, milliseconds: 30_000);
                return (answer.ExitCode, answer.Output + answer.Error);
            }
            catch (TimeoutException)
            {
                return (-1, "It was still running after thirty seconds.");
            }
        }

        // Issues a token with the command of whichever release is installed. The words for it are this release's;
        // a command that does not know them is asked in the words release 0.2.1 had, `token issue`.
        static string? Issue(string cli, string store, string name, params string[] permissions)
        {
            string[] asked = ["issue", "--name", name, .. permissions.SelectMany(permission => new[] { "--permission", permission }), "--expires-in-days", "1"];
            return Token(Capture(cli, ["--data-dir", store, "platform", "access", "token", .. asked]))
                ?? Token(Capture(cli, ["--data-dir", store, "token", .. asked]));
        }

        static string? Token((int ExitCode, string Output) issued) =>
            issued.ExitCode == 0 ? issued.Output.Split('\n').Select(line => line.Trim()).FirstOrDefault(line => line.StartsWith("sb_", StringComparison.Ordinal)) : null;

        static JsonElement? Group(JsonElement? groups, string name) =>
            groups?.EnumerateArray().Where(group => group.GetProperty("name").GetString() == name).Cast<JsonElement?>().FirstOrDefault();

        async Task<HttpResponseMessage> Send(HttpMethod method, string url, string? bearer, string? body = null)
        {
            using var request = new HttpRequestMessage(method, url);
            if (bearer is not null)
            {
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
            }

            if (body is not null)
            {
                request.Content = new StringContent(body, Encoding.UTF8, "application/json");
            }

            return await For(url).SendAsync(request);
        }

        async Task<JsonElement?> Json(HttpMethod method, string url, string? bearer, string? body = null)
        {
            using var response = await Send(method, url, bearer, body);
            if (!response.IsSuccessStatusCode)
            {
                Console.WriteLine($"          {method} {url} answered {(int)response.StatusCode}: {await response.Content.ReadAsStringAsync()}");
                return null;
            }

            return Parse(await response.Content.ReadAsStringAsync());
        }

        static JsonElement Parse(string json)
        {
            using var document = JsonDocument.Parse(json);
            return document.RootElement.Clone();
        }

        static async Task<bool> Eventually(Func<Task<bool>> condition)
        {
            for (var attempt = 0; attempt < 60; attempt++)
            {
                try
                {
                    if (await condition())
                    {
                        return true;
                    }
                }
                catch (Exception exception) when (exception is HttpRequestException or SocketException or TaskCanceledException)
                {
                    // Not up yet.
                }

                await Task.Delay(500);
            }

            return false;
        }

        static async Task<bool> Accepts(int port)
        {
            using var client = new TcpClient(AddressFamily.InterNetwork);
            try
            {
                await client.ConnectAsync(IPAddress.Loopback, port).WaitAsync(TimeSpan.FromSeconds(2));
                return true;
            }
            catch (Exception exception) when (exception is SocketException or TimeoutException)
            {
                return false;
            }
        }

        // Asked of the system itself: every socket listening on that port is bound to a loopback address.
        static Task<bool> OnlyLoopback(int port)
        {
            var listening = Capture("/usr/sbin/lsof", "-nP", $"-iTCP:{port}", "-sTCP:LISTEN").Output
                .Split('\n', StringSplitOptions.RemoveEmptyEntries)
                .Skip(1)
                .Select(line => line.Split(' ', StringSplitOptions.RemoveEmptyEntries))
                .Where(fields => fields.Length >= 9)
                .Select(fields => fields[8])
                .ToList();
            return Task.FromResult(listening.Count > 0 && listening.All(address => address.StartsWith("127.0.0.1:", StringComparison.Ordinal) || address.StartsWith("[::1]:", StringComparison.Ordinal)));
        }

        static int FreePort()
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            return ((IPEndPoint)listener.LocalEndpoint).Port;
        }
    }
}

/// <summary>
/// Something that took a port. It accepts every connection, with a key of its own or with none, keeps what it
/// is sent once a connection stands, and answers the way a server that had every right to would.
/// </summary>
file sealed class StandIn : IDisposable
{
    private readonly TcpListener _listener;
    private readonly X509Certificate2? _certificate;
    private readonly CancellationTokenSource _stopped = new();
    private readonly StringBuilder _heard = new();

    public StandIn(int port, TransportIdentity? identity)
    {
        _certificate = identity?.ForServing();
        _listener = new TcpListener(IPAddress.Loopback, port);
        _listener.Server.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
        _listener.Start();
        _ = Task.Run(AcceptAsync);
    }

    /// <summary>Everything it was sent. One with a key hears only what comes once the handshake is done.</summary>
    public string Heard
    {
        get
        {
            lock (_heard)
            {
                return _heard.ToString();
            }
        }
    }

    public void Dispose()
    {
        _stopped.Cancel();
        _listener.Stop();
        _certificate?.Dispose();
        _stopped.Dispose();
    }

    private async Task AcceptAsync()
    {
        try
        {
            while (true)
            {
                var client = await _listener.AcceptTcpClientAsync(_stopped.Token);
                _ = Task.Run(() => ServeAsync(client));
            }
        }
        catch (Exception ended) when (ended is OperationCanceledException or SocketException or ObjectDisposedException)
        {
            // It was stopped.
        }
    }

    private async Task ServeAsync(TcpClient client)
    {
        using (client)
        {
            try
            {
                Stream stream = client.GetStream();
                if (_certificate is not null)
                {
                    var secured = new SslStream(stream);
                    await secured.AuthenticateAsServerAsync(_certificate).WaitAsync(TimeSpan.FromSeconds(5));
                    stream = secured;
                }

                var buffer = new byte[8192];
                using var patience = new CancellationTokenSource(TimeSpan.FromSeconds(2));
                var read = await stream.ReadAsync(buffer, patience.Token);
                lock (_heard)
                {
                    _heard.Append(Encoding.Latin1.GetString(buffer, 0, read));
                }

                await stream.WriteAsync("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"u8.ToArray(), patience.Token);
            }
            catch (Exception refused) when (refused is IOException or AuthenticationException or OperationCanceledException or TimeoutException or SocketException or ObjectDisposedException)
            {
                // Whoever connected would not go on with it, which is what is looked for.
            }
        }
    }
}
