#:property RestorePackagesWithLockFile=false

// Proves that a release works, by using it.
//
//   dotnet run --file tools/verify-release.cs -- <release zip> [--engine-binary <mihomo>]
//
// It takes the zip a release is and does with it what an administrator would, except that everything is installed
// beneath a sandbox directory and nothing needs root:
//
//   1. unzips it the way a person would, and looks at what came out: the five parts, the documents, the installer;
//   2. has it plan and stage an installation, adopting a made-up engine configuration;
//   3. starts the engine, the daemon, and the web gateway exactly as the job definitions it wrote would start
//      them, with only the paths moved into the sandbox;
//   4. issues tokens with the installed command and uses every endpoint of the API, including a real change to
//      which proxy a group uses, checked against the engine itself;
//   5. opens and closes the engine's own web interface and uses it;
//   6. loads the dashboard and calls the API through the web gateway;
//   7. stops everything and has the release remove what it installed.
//
// The engine is a real mihomo, started without root on test ports, with no tunnel, from a configuration made here.
// It has nothing to do with any engine that is running on this machine, and no real configuration is read.

using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Text;
using System.Text.Json;
using System.Xml.Linq;

[assembly: SupportedOSPlatform("macos")]

const string InstalledPrefix = "/Library/Application Support/SwitchBoard";
const string InstalledLogs = "/Library/Logs/SwitchBoard";
const string SecretInTheOldConfiguration = "verification-only-secret";

if (args.Length == 0 || !File.Exists(args[0]) || !args[0].EndsWith(".zip", StringComparison.Ordinal))
{
    Console.Error.WriteLine("Name the release zip to verify.");
    return 2;
}

var zip = Path.GetFullPath(args[0]);
var name = Path.GetFileNameWithoutExtension(zip);
var engineBinary = Option("--engine-binary") ?? FindOnPath("mihomo");
if (engineBinary is null || !File.Exists(engineBinary))
{
    Console.Error.WriteLine("A release is verified against a real engine. Name one with --engine-binary <mihomo>.");
    return 2;
}

// Short on purpose: the engine's socket lives beneath it, and a socket's path has to fit in about a hundred bytes.
var work = Path.Combine("/tmp", "sbv." + Path.GetRandomFileName()[..6]);
var root = Path.Combine(work, "root");
var home = Path.Combine(work, "home");
Directory.CreateDirectory(home);

var (apiPort, webPort, engineUiPort, proxyPort, oldControllerPort) = (FreePort(), FreePort(), FreePort(), FreePort(), FreePort());
var failures = 0;
var started = new List<Process>();
using var http = new HttpClient(new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false, UseCookies = false }) { Timeout = TimeSpan.FromSeconds(10) };

try
{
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

    string[] programs = ["installer/switchboard-install", "daemon/SwitchBoard.Daemon", "cli/switchboard", "web/SwitchBoard.WebGateway"];
    Check("each of the four programs is one file that can be run, and came out runnable",
        programs.All(program => File.Exists(Path.Combine(folder, program)) && (File.GetUnixFileMode(Path.Combine(folder, program)) & UnixFileMode.UserExecute) != 0));
    Check("the dashboard is there as the web page's files", File.Exists(Path.Combine(folder, "dashboard", "index.html")));

    string[] expected = ["HOW-IT-WORKS.md", "INSTALL.md", "OPERATING.md", "README.md", "WHAT-THE-INSTALLER-DOES.md"];
    var written = Directory.Exists(folder) ? Directory.GetFiles(folder, "*.md").Select(Path.GetFileName).Order(StringComparer.Ordinal).ToArray() : [];
    Check("its five documents are in it", written.SequenceEqual(expected), string.Join(", ", written));
    Check("the documents name this release and have nothing left to fill in",
        written.Length > 0
        && Directory.GetFiles(folder, "*.md").All(file => !System.Text.RegularExpressions.Regex.IsMatch(File.ReadAllText(file), "@[A-Z_]+@"))
        && File.ReadAllText(Path.Combine(folder, "INSTALL.md")).Contains($"unzip {name}.zip", StringComparison.Ordinal));
    Check("nothing else is in it but the manifest", Directory.Exists(folder) && Directory.GetFiles(folder).Select(Path.GetFileName).Except(expected).SequenceEqual(["manifest.json"]));

    var version = Capture(installer, "--version").Output.Trim();
    Check("the installer starts and names its version", version.Length > 0 && name.Contains(version, StringComparison.Ordinal), version);

    // ---- 2. Plan and stage ------------------------------------------------------------------------------------
    Section("Installing into a sandbox");
    File.WriteAllText(Path.Combine(home, "config.yaml"), $"""
        # Made by tools/verify-release.cs. Not anybody's configuration.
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

    string[] installing =
    [
        "--sandbox-root", root, "--engine-binary", engineBinary, "--engine-home", home,
        "--api-port", $"{apiPort}", "--web-port", $"{webPort}", "--engine-ui-port", $"{engineUiPort}",
    ];

    var plan = Capture(installer, ["plan", .. installing]);
    Check("the plan finds nothing in the way", plan.ExitCode == 0 && !plan.Output.Contains("BLOCKED", StringComparison.Ordinal), Last(plan.Output));

    var stage = Capture(installer, ["stage", .. installing]);
    Check("staging succeeds", stage.ExitCode == 0 && stage.Output.Contains("Staged.", StringComparison.Ordinal), Last(stage.Output));
    Check("it shows the controller lines it switched off, and not the secret",
        stage.Output.Contains($"external-controller: 127.0.0.1:{oldControllerPort}", StringComparison.Ordinal)
        && stage.Output.Contains("secret: [not shown]", StringComparison.Ordinal)
        && !stage.Output.Contains(SecretInTheOldConfiguration, StringComparison.Ordinal));

    var again = Capture(installer, ["plan", .. installing]);
    var pending = again.Output.Split('\n').Where(line => line.StartsWith("  change ", StringComparison.Ordinal)).ToList();
    Check("a second plan finds nothing left to do but the baseline", again.ExitCode == 0 && pending.Count == 1 && pending[0].Contains("baseline", StringComparison.Ordinal), string.Join(" / ", pending));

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

    // ---- 3. Start the three programs as their job definitions say --------------------------------------------
    Section("The engine, started as its job definition says");
    var engineJob = Job("local.switchboard.engine");
    var socket = engineJob.Arguments[^1];
    Check("the job runs the installed copy with exactly: home, configuration, socket",
        engineJob.Arguments.Count == 7 && engineJob.Arguments[1] == "-d" && engineJob.Arguments[3] == "-f" && engineJob.Arguments[5] == "-ext-ctl-unix" && engineJob.Environment.Count == 0,
        string.Join(' ', engineJob.Arguments));
    Start(engineJob, "engine");

    using var engine = new HttpClient(new SocketsHttpHandler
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

    // Asked of the engine directly, not through SwitchBoard.
    async Task<string?> SelectedInTheEngine() =>
        Parse(await engine.GetStringAsync("proxies")).GetProperty("proxies").GetProperty("Exit").GetProperty("now").GetString();

    Check("it answers on its Unix socket", await Eventually(async () => (await engine.GetAsync("version")).IsSuccessStatusCode));
    Check("nothing answers where its control port used to be", !await Accepts(oldControllerPort));
    Check("its proxy port accepts connections", await Eventually(() => Accepts(proxyPort)));

    Section("The daemon, started as its job definition says");
    var daemonJob = Job("local.switchboard.daemon");
    Check("the job runs one program and finds the runtime through its environment", daemonJob.Arguments.Count == 1 && daemonJob.Environment.ContainsKey("DOTNET_ROOT"), string.Join(' ', daemonJob.Arguments));
    Start(daemonJob, "daemon");
    var api = $"http://127.0.0.1:{apiPort}";
    Check("it answers its health check", await Eventually(async () => (await http.GetAsync($"{api}/health")).IsSuccessStatusCode), Tail("daemon"));

    // ---- 4. Tokens and the API --------------------------------------------------------------------------------
    Section("Tokens, with the installed command");
    var cli = Sandboxed($"{InstalledPrefix}/current/cli/switchboard");
    var data = Sandboxed($"{InstalledPrefix}/data");
    var all = Token(Capture(cli, "--data-dir", data, "token", "issue", "--name", "verification", "--permission", "Observe", "--permission", "Control", "--permission", "Administer", "--expires-in-days", "1"));
    var observer = Token(Capture(cli, "--data-dir", data, "token", "issue", "--name", "observer", "--permission", "Observe", "--expires-in-days", "1"));
    Check("it issues tokens", all is not null && observer is not null);
    var listing = Capture(cli, "--data-dir", data, "token", "list");
    Check("it lists them without their secrets", listing.ExitCode == 0 && listing.Output.Contains("verification", StringComparison.Ordinal) && !listing.Output.Contains(all?[^20..] ?? "?", StringComparison.Ordinal));

    Section("The API");
    Check("without a token it refuses", (await Send(HttpMethod.Get, $"{api}/v1/engine", null)).StatusCode == HttpStatusCode.Unauthorized);

    var status = await Json(HttpMethod.Get, $"{api}/v1/engine", all);
    Check("it reports the engine", status?.GetProperty("version").GetString() is { Length: > 0 } && status?.GetProperty("inbound").GetProperty("mixedPort").GetInt32() == proxyPort, status?.GetRawText());
    Check("it reports that only SwitchBoard can reach the engine's controller",
        status?.GetProperty("controller") is { } controller
        && controller.GetProperty("transport").GetString() == "UnixSocket"
        && controller.GetProperty("exposure").GetString() == "Closed"
        && controller.GetProperty("isExclusive").GetBoolean(),
        status?.GetProperty("controller").GetRawText());

    var groups = (await Json(HttpMethod.Get, $"{api}/v1/routing/proxy-groups", all))?.GetProperty("groups");
    Check("it lists the proxy groups", Group(groups, "Exit") is { } exit && exit.GetProperty("kind").GetString() == "Selector" && exit.GetProperty("acceptsManualSelection").GetBoolean() && exit.GetProperty("selected").GetString() == "DIRECT"
        && Group(groups, "Auto") is { } auto && auto.GetProperty("kind").GetString() == "Fallback" && !auto.GetProperty("acceptsManualSelection").GetBoolean(), groups?.GetRawText());

    var selection = $"{api}/v1/routing/proxy-groups/Exit/selection";
    var changed = await Json(HttpMethod.Put, selection, all, """{"proxy":"REJECT"}""");
    Check("it changes which proxy a group uses", changed?.GetProperty("selected").GetString() == "REJECT", changed?.GetRawText());
    Check("and the engine itself says so", await SelectedInTheEngine() == "REJECT");

    Check("it refuses a proxy that is not in the group", (await Send(HttpMethod.Put, selection, all, """{"proxy":"nowhere"}""")).StatusCode == HttpStatusCode.Conflict);
    Check("it refuses a group in which the engine chooses", (await Send(HttpMethod.Put, $"{api}/v1/routing/proxy-groups/Auto/selection", all, """{"proxy":"DIRECT"}""")).StatusCode == HttpStatusCode.Conflict);
    Check("it refuses a token that may only observe", (await Send(HttpMethod.Put, selection, observer, """{"proxy":"DIRECT"}""")).StatusCode == HttpStatusCode.Forbidden);
    Check("and that refusal changed nothing", await SelectedInTheEngine() == "REJECT");
    Check("it changes the selection back", (await Json(HttpMethod.Put, selection, all, """{"proxy":"DIRECT"}"""))?.GetProperty("selected").GetString() == "DIRECT");

    var audit = (await Json(HttpMethod.Get, $"{api}/v1/admin/control-audit?limit=50", all))?.GetProperty("entries").EnumerateArray().ToList() ?? [];
    Check("the audit trail has the change, with who made it and what it replaced", audit.Any(entry =>
        entry.GetProperty("action").GetString() == "SelectProxy" && entry.GetProperty("outcome").GetString() == "Succeeded"
        && entry.GetProperty("previousValue").GetString() == "DIRECT" && entry.GetProperty("requestedValue").GetString() == "REJECT"
        && entry.GetProperty("actor").GetProperty("name").GetString() == "verification"));
    Check("and the refusals", audit.Count(entry => entry.GetProperty("action").GetString() == "SelectProxy" && entry.GetProperty("outcome").GetString() == "Rejected") == 2);
    Check("and the tokens issued at the command line", audit.Count(entry => entry.GetProperty("action").GetString() == "IssueAccessToken" && entry.GetProperty("actor").GetProperty("kind").GetString() == "LocalOperator") == 2);
    Check("a token that may only observe cannot read the audit trail", (await Send(HttpMethod.Get, $"{api}/v1/admin/control-audit", observer)).StatusCode == HttpStatusCode.Forbidden);

    // ---- 5. The engine's own web interface -------------------------------------------------------------------
    Section("The engine's own web interface");
    var ui = $"http://127.0.0.1:{engineUiPort}";
    Check("it is closed, and nothing listens", (await Json(HttpMethod.Get, $"{api}/v1/engine/ui", all))?.GetProperty("state").GetString() == "Closed" && !await Accepts(engineUiPort));
    var grant = await Json(HttpMethod.Post, $"{api}/v1/engine/ui/open", all, """{"lifetimeMinutes":1}""");
    var secret = grant?.GetProperty("secret").GetString();
    Check("an administrator opens it and is given a secret", secret is { Length: > 20 } && grant?.GetProperty("engineUi").GetProperty("state").GetString() == "Open");
    Check("without the secret it refuses", (await Send(HttpMethod.Get, $"{ui}/version", null)).StatusCode == HttpStatusCode.Unauthorized);
    Check("with the secret it reaches the engine", (await Send(HttpMethod.Get, $"{ui}/version", secret)).StatusCode == HttpStatusCode.OK);
    Check("even with the secret it will not restart or upgrade the engine",
        (await Send(HttpMethod.Post, $"{ui}/restart", secret)).StatusCode == HttpStatusCode.Forbidden
        && (await Send(HttpMethod.Post, $"{ui}/upgrade", secret)).StatusCode == HttpStatusCode.Forbidden);
    Check("the engine is still the same process", !started[0].HasExited);
    Check("it closes on request, and nothing listens again", (await Json(HttpMethod.Post, $"{api}/v1/engine/ui/close", all))?.GetProperty("state").GetString() == "Closed" && !await Accepts(engineUiPort));

    // ---- 6. The dashboard, through the web gateway ------------------------------------------------------------
    Section("The web gateway, started as its job definition says");
    var webJob = Job("local.switchboard.web");
    Check("the job is told only its port, the daemon's port, and where the dashboard is",
        webJob.Environment.Keys.Where(key => key.Contains("__", StringComparison.Ordinal)).Order(StringComparer.Ordinal).SequenceEqual(["Web__DaemonPort", "Web__DashboardDirectory", "Web__Port"]));
    Start(webJob, "web");
    var web = $"http://127.0.0.1:{webPort}";
    Check("it serves the dashboard", await Eventually(async () => (await http.GetAsync(web)).IsSuccessStatusCode), Tail("web"));

    using var page = await http.GetAsync(web);
    var html = await page.Content.ReadAsStringAsync();
    Check("under a policy that confines it to its own origin", page.Headers.TryGetValues("Content-Security-Policy", out var policy) && policy.Single().Contains("default-src 'none'", StringComparison.Ordinal));
    var script = html.Split('"').FirstOrDefault(part => part.StartsWith("/assets/", StringComparison.Ordinal) && part.EndsWith(".js", StringComparison.Ordinal));
    using var asset = await http.GetAsync(web + (script ?? "/missing"));
    Check("with the script its page names", script is not null && asset.IsSuccessStatusCode && asset.Content.Headers.ContentType?.MediaType == "text/javascript", script);
    Check("the API answers through it, with the caller's token", (await Json(HttpMethod.Get, $"{web}/v1/engine", all))?.GetProperty("version").GetString() is { Length: > 0 });
    Check("and refuses through it without one", (await Send(HttpMethod.Get, $"{web}/v1/engine", null)).StatusCode == HttpStatusCode.Unauthorized);
    Check("the daemon's health check answers through it", (await http.GetAsync($"{web}/health")).IsSuccessStatusCode);
    Check("nothing but the API passes through it", (await http.GetAsync($"{web}/scalar")).StatusCode == HttpStatusCode.NotFound && (await http.GetAsync($"{web}/openapi/v1.json")).StatusCode == HttpStatusCode.NotFound);
    using var foreign = new HttpRequestMessage(HttpMethod.Get, $"{web}/v1/engine");
    foreign.Headers.Authorization = new AuthenticationHeaderValue("Bearer", all);
    foreign.Headers.TryAddWithoutValidation("Origin", "http://evil.example");
    Check("a call from another page stops at it", (await http.SendAsync(foreign)).StatusCode == HttpStatusCode.Forbidden);

    Section("Where everything listens");
    Check("the daemon and the web gateway listen on this machine only", await OnlyLoopback(apiPort) && await OnlyLoopback(webPort));

    // ---- 7. Stop and remove -----------------------------------------------------------------------------------
    Section("Stopping and removing");
    StopAll();
    Check("the selection made earlier was remembered by the engine", File.Exists(Sandboxed($"{InstalledPrefix}/engine-home/cache.db")));
    var removed = Capture(installer, "uninstall", "--purge", "--sandbox-root", root);
    var left = Directory.Exists(root) ? Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories).Where(file => Path.GetFileName(file) is not (".switchboard-rehearsal" or ".DS_Store")).ToList() : [];
    Check("the release removes what it installed", removed.ExitCode == 0 && left.Count == 0, string.Join(", ", left.Take(5)));
}
catch (Exception failure)
{
    failures++;
    Console.WriteLine($"  FAILED  the verification itself stopped: {failure.GetType().Name}: {failure.Message}");
    foreach (var program in new[] { "engine", "daemon", "web" })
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

string? Option(string option) =>
    Array.IndexOf(args, option) is var index and >= 0 && index + 1 < args.Length ? args[index + 1] : null;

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

void Start((List<string> Arguments, Dictionary<string, string> Environment, string? WorkingDirectory) job, string name)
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

    if (job.WorkingDirectory is not null)
    {
        start.WorkingDirectory = job.WorkingDirectory;
    }

    var log = new StreamWriter(Path.Combine(work, name + ".log")) { AutoFlush = true };
    var process = Process.Start(start) ?? throw new InvalidOperationException($"{job.Arguments[0]} could not be started.");
    process.OutputDataReceived += (_, line) => { lock (log) { log.WriteLine(line.Data); } };
    process.ErrorDataReceived += (_, line) => { lock (log) { log.WriteLine(line.Data); } };
    process.BeginOutputReadLine();
    process.BeginErrorReadLine();
    started.Add(process);
}

void StopAll()
{
    foreach (var process in Enumerable.Reverse(started))
    {
        if (!process.HasExited)
        {
            process.Kill(entireProcessTree: true);
            process.WaitForExit(5000);
        }

        process.Dispose();
    }

    started.Clear();
}

string Tail(string name)
{
    var log = Path.Combine(work, name + ".log");
    if (!File.Exists(log))
    {
        return string.Empty;
    }

    using var stream = new FileStream(log, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
    using var reader = new StreamReader(stream);
    return string.Join(" | ", reader.ReadToEnd().Split('\n', StringSplitOptions.RemoveEmptyEntries).TakeLast(4));
}

static string Last(string text) => string.Join(" | ", text.Split('\n', StringSplitOptions.RemoveEmptyEntries).TakeLast(3));

static (int ExitCode, string Output) Capture(string program, params string[] arguments)
{
    var start = new ProcessStartInfo(program) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
    foreach (var argument in arguments)
    {
        start.ArgumentList.Add(argument);
    }

    using var process = Process.Start(start) ?? throw new InvalidOperationException($"{program} could not be started.");
    var output = process.StandardOutput.ReadToEndAsync();
    var error = process.StandardError.ReadToEndAsync();
    process.WaitForExit();
    return (process.ExitCode, output.GetAwaiter().GetResult() + error.GetAwaiter().GetResult());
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

    return await http.SendAsync(request);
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

static string? FindOnPath(string program) =>
    (Environment.GetEnvironmentVariable("PATH") ?? string.Empty).Split(':', StringSplitOptions.RemoveEmptyEntries)
        .Select(directory => Path.Combine(directory, program))
        .FirstOrDefault(File.Exists);
