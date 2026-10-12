#:property RestorePackagesWithLockFile=false
#:project ../src/foundation/SwitchBoard.Transport/SwitchBoard.Transport.csproj

// Tries the network monitor against a real engine, with everything the engine reaches standing in on loopback.
//
//   dotnet run --file tools/watch-check.cs [-- --engine-binary <mihomo>] [--keep]
//
// It exists because the monitor's tests put a stand-in where the engine is. Here the engine is real: a mihomo
// started by hand on test ports with a made-up configuration, whose two exits are small proxies this tool runs,
// and whose Internet is one page this tool serves. The daemon is the one built from this repository. It starts
// off, as an installed one does, and has to ask nothing; then the command switches it to watch, and it has to
// find that out by itself. Then the world is broken a piece at a time, and each time it has to say what broke:
//
//   an exit in use stops           ExitDown, and nothing would follow
//   the other exit stops too       ExitsStalled
//   the page stops as well         OfflineNoInternet, and no restart was called for on the way
//   everything comes back          Online
//   the engine is killed           EngineDown
//   the engine is started again    Settling, then Online
//
// Then the call switches it off, and it has to stop asking at once and forget; and on again, and it has to
// begin afresh.
//
// Besides the diagnoses it checks what a probe must never do: change the engine's selection, or put anything of
// ours on a request.
//
// What it does not try: the tunnel. Without root the engine has none, so the three probes that ask about it or
// through it say that their question does not apply. And nothing here is a release: the programs are the ones
// in the build output.
//
// SECURITY INVARIANT: nothing here touches an engine that is in use. The engine is one this tool starts, on
// ports it picked and a socket in its own scratch directory, and the daemon is told to watch a port nothing
// listens on in place of the conventional one. Every address a request can go to is on loopback.

using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using SwitchBoard.Transport;

// Where the repository is: two directories above this file, which .NET names to a file-based program it starts.
// The path the compiler writes into a program for its own source is not asked: where CI is set, as on a build
// runner, the build maps source paths, and that one reads "/_/tools/watch-check.cs".
if (AppContext.GetData("EntryPointFilePath") is not string startedFrom || !File.Exists(startedFrom)
    || Path.GetDirectoryName(Path.GetDirectoryName(Path.GetFullPath(startedFrom))) is not { } repository
    || !File.Exists(Path.Combine(repository, "SwitchBoard.slnx")))
{
    Console.Error.WriteLine("This tool cannot tell where the repository is: .NET did not name the file it was started from, or that file is not in the repository's tools directory. Run it as: dotnet run --file tools/watch-check.cs");
    return 1;
}

var engineBinary = Option("--engine-binary") ?? FindOnPath("mihomo");
if (engineBinary is null || !File.Exists(engineBinary))
{
    Console.Error.WriteLine("The monitor is tried against a real engine. Name one with --engine-binary <mihomo>.");
    return 2;
}

// Short on purpose: the engine's socket lives beneath it, and a socket's path has to fit in about a hundred bytes.
var work = Path.Combine("/tmp", "sbw." + Path.GetRandomFileName()[..6]);
var home = Path.Combine(work, "home");
var data = Path.Combine(work, "data");
var socket = Path.Combine(work, "e.sock");
Directory.CreateDirectory(home);
Directory.CreateDirectory(data);

var (apiPort, proxyPort, nothingListens) = (FreePort(), FreePort(), FreePort());
var failures = 0;
string? token = null;
var started = new List<Process>();
var logs = new ConcurrentDictionary<string, StringBuilder>();

await using var page = new Page();
await using var tokyo = new Exit();
await using var seattle = new Exit();

// The daemon serves over TLS and has no setting that turns that off, so this trial makes it an identity of its
// own, as the installer does on an installed Mac, and binds to its key and to nothing else.
var identity = TransportIdentity.Make(CertificateScope.Daemon, DateTimeOffset.UtcNow);
var daemonCertificate = Path.Combine(work, "daemon.crt");
var daemonKey = Path.Combine(work, "daemon.key");
File.WriteAllText(daemonCertificate, identity.CertificatePem);
File.WriteAllText(daemonKey, string.Empty);
File.SetUnixFileMode(daemonKey, UnixFileMode.UserRead | UnixFileMode.UserWrite);
File.WriteAllText(daemonKey, identity.KeyPem);
var bound = new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false, UseCookies = false };
bound.SslOptions.RemoteCertificateValidationCallback = ServerPin.Of(identity.Certificate()).Accepts();
using var http = new HttpClient(bound) { Timeout = TimeSpan.FromSeconds(10) };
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
{ BaseAddress = new Uri("http://engine/"), Timeout = TimeSpan.FromSeconds(5) };

try
{
    // ---- 1. The programs and the world ------------------------------------------------------------------------
    Section("Building the daemon and the command");
    var built = Capture(repository, null, "dotnet", "build", "src/executables/SwitchBoard.Daemon", "--nologo", "--verbosity", "quiet").ExitCode == 0
        && Capture(repository, null, "dotnet", "build", "src/executables/SwitchBoard.Cli", "--nologo", "--verbosity", "quiet").ExitCode == 0;
    var daemon = Path.Combine(repository, "src/executables/SwitchBoard.Daemon/bin/Debug/net10.0/SwitchBoard.Daemon.dll");
    var command = Path.Combine(repository, "src/executables/SwitchBoard.Cli/bin/Debug/net10.0/switchboard.dll");
    Check("they build", built && File.Exists(daemon) && File.Exists(command));
    if (failures > 0)
    {
        return 1;
    }

    Section("A real engine whose exits and whose Internet are stand-ins on this Mac");
    File.WriteAllText(Path.Combine(home, "config.yaml"), $"""
        # Made by tools/watch-check.cs. Not anybody's configuration.
        mixed-port: {proxyPort}
        allow-lan: false
        bind-address: 127.0.0.1
        mode: rule
        log-level: warning
        ipv6: false
        profile:
          store-selected: false
        proxies:
        - name: tokyo
          type: http
          server: 127.0.0.1
          port: {tokyo.Port}
        - name: seattle
          type: http
          server: 127.0.0.1
          port: {seattle.Port}
        proxy-groups:
        - name: Exit
          type: select
          proxies:
          - tokyo
          - seattle
          - DIRECT
        rules:
        - MATCH,Exit

        """);

    Process StartEngine() => Start("engine", home, [engineBinary, "-d", home, "-ext-ctl-unix", socket], []);
    var running = StartEngine();
    Check("it answers on its socket, and its proxy port accepts connections",
        await Eventually(async () => (await engine.GetAsync("version")).IsSuccessStatusCode) && await Eventually(() => Accepts(proxyPort)), Tail("engine"));
    Check("its group uses the first exit", await SelectedInTheEngine() == "tokyo");

    // ---- 2. The daemon: off, and then switched to watch by the command ----------------------------------------
    Section("The daemon, as it is installed");
    Dictionary<string, string> settings = new()
    {
        ["ASPNETCORE_ENVIRONMENT"] = "Production",
        ["SWITCHBOARD_DATA_DIR"] = data,
        ["App__Port"] = $"{apiPort}",
        ["Transport__Certificate"] = daemonCertificate,
        ["Transport__Key"] = daemonKey,
        ["Mihomo__Controller"] = $"unix:{socket}",

        // In place of the conventional controller address, which on this Mac may be an engine that is in use.
        ["Mihomo__WatchedTcpControllers__0"] = $"http://127.0.0.1:{nothingListens}",

        // Left from when the mode was a setting. It is not one, and this must switch nothing on.
        ["Network__Monitor__RecoveryMode"] = "Watch",
        ["Network__Monitor__Pages__0"] = page.Url,
        ["Network__Monitor__PageDeadlineSeconds"] = "2",
    };

    var listed = Capture(repository, settings, "dotnet", command, "platform", "access", "token", "list");
    var issued = Capture(repository, settings, "dotnet", command, "platform", "access", "token", "issue", "--name", "watch-check", "--permission", "Observe", "--permission", "Administer");
    token = issued.Output.Split('\n').Select(line => line.Trim()).FirstOrDefault(line => line.StartsWith("sb_", StringComparison.Ordinal));
    Check("its store is made and a token is issued", listed.ExitCode == 0 && token is not null, listed.Output + issued.Output);

    // From its own directory, as an installed one runs, so that it finds the settings that ship beside it.
    Start("daemon", Path.GetDirectoryName(daemon)!, ["dotnet", daemon], settings);
    var api = $"https://127.0.0.1:{apiPort}";
    Check("it answers its health check, over TLS, to a client that holds its key", await Eventually(async () => (await http.GetAsync($"{api}/health")).IsSuccessStatusCode), Tail("daemon"));
    using (var plain = new HttpClient(new SocketsHttpHandler { UseProxy = false }) { Timeout = TimeSpan.FromSeconds(5) })
    {
        var answered = true;
        try
        {
            using var unbound = await plain.GetAsync($"http://127.0.0.1:{apiPort}/health");
        }
        catch (HttpRequestException)
        {
            answered = false;
        }

        Check("a plain request to the same port gets no answer", !answered);
    }

    // Longer than it takes the monitor to read the stored mode, and longer than a round of probes.
    await Task.Delay(TimeSpan.FromSeconds(8));
    var installed = await Until(_ => true);
    var stored = await Json($"{api}/v1/network/recovery/mode");
    Check("its recovery mode is Off, and was never set", stored?.GetProperty("mode").GetString() == "Off" && stored?.GetProperty("changedAt").ValueKind == JsonValueKind.Null, stored?.GetRawText());
    Check("its monitor says Off and has no diagnosis, whatever a setting left in its environment says", installed.Mode == "Off" && installed.Diagnosis is null, installed.Describe());
    Check("nothing was asked: no page, no exit", page.Requests.Count == 0 && tokyo.Connections == 0 && seattle.Connections == 0, $"page {page.Requests.Count}, tokyo {tokyo.Connections}, seattle {seattle.Connections}");
    var shown = Capture(repository, settings, "dotnet", command, "network", "recovery", "mode", "show");
    Check("the command says Off as well", shown.ExitCode == 0 && System.Text.RegularExpressions.Regex.IsMatch(shown.Output, @"Recovery mode\s+Off"), shown.Output);

    Section("Switched to watch by the command, which is another program");
    var refusedByTheCommand = Capture(repository, settings, "dotnet", command, "network", "recovery", "mode", "set", "Automatic");
    Check("the command refuses a mode there is not", refusedByTheCommand.ExitCode != 0, refusedByTheCommand.Output);
    var switched = Stopwatch.StartNew();
    var set = Capture(repository, settings, "dotnet", command, "network", "recovery", "mode", "set", "Watch");
    Check("the command sets it", set.ExitCode == 0 && Regex.IsMatch(set.Output, @"Recovery mode\s+Watch")
        && Regex.IsMatch(set.Output, @"Changed\s+\d{4}-\d{2}-\d{2} \d{2}:\d{2}Z")
        && !set.Output.Contains("The recovery mode is", StringComparison.Ordinal), set.Output);
    var watching = await Until(said => said.Mode == "Watch");
    Check("the daemon finds it by reading the store, within the five seconds it reads it by and a turn of this tool's own",
        watching.Mode == "Watch" && switched.Elapsed < TimeSpan.FromSeconds(9), $"{watching.Mode} after {switched.Elapsed.TotalSeconds:0.0} s");

    var online = await Until(Is("Online"));
    Check("it comes to Online, having settled first", online.Diagnosis == "Online" && online.Seen.Contains("Settling"), online.Describe());
    Check("the engine's controller, the link, the exits in use, and a request through the proxy port are up",
        online.Reading("EngineController") == "Up" && online.Reading("LinkPrimary") == "Up" && online.Reading("ExitSelected") == "Up" && online.Reading("ClientProxy") == "Up",
        online.Describe());
    Check("without a tunnel, the three probes that ask about it or through it are not asked",
        new[] { "EngineTunnel", "EngineDns", "ClientTunnel" }.All(probe => online.Reading(probe) == "NotAsked"), online.Describe());
    Check("with nothing failing, nothing is asked about the direct path or the other exits",
        online.Reading("DirectEngine") == "NotAsked" && online.Reading("DirectOwn") == "NotAsked" && online.Reading("ExitAny") == "NotAsked", online.Describe());
    Check("the page was asked for through the exit in use, and not through the other", tokyo.Connections > 0 && seattle.Connections == 0, $"tokyo {tokyo.Connections}, seattle {seattle.Connections}");

    // ---- 3. The world breaks, a piece at a time ---------------------------------------------------------------
    Section("An exit in use stops");
    await tokyo.StopAsync();
    var exitDown = await Until(Is("ExitDown"));
    Check("it says ExitDown, and that nothing would follow", exitDown.Diagnosis == "ExitDown" && exitDown.WouldFollow == "Nothing", exitDown.Describe());
    Check("the exits in use are down, another is up, and the direct path was asked about",
        exitDown.Reading("ExitSelected") == "Down" && exitDown.Reading("ExitAny") == "Up" && exitDown.Reading("DirectEngine") is "Up" or "Unknown", exitDown.Describe());
    Check("the other exit was tried", seattle.Connections > 0);

    Section("The other exit stops too");
    await seattle.StopAsync();
    var stalled = await Until(Is("ExitsStalled"));
    Check("it says ExitsStalled", stalled.Diagnosis == "ExitsStalled", stalled.Describe());
    Check("with the direct path seen up", stalled.Reading("DirectEngine") == "Up" && !stalled.Failing("DirectEngine"), stalled.Describe());
    Check("it would call for a soft reset and then a recovery, and says so", stalled.WouldFollow == "SoftResetThenRecovery", stalled.Describe());
    Check("and did neither: the engine is the same process", !running.HasExited);
    Check("the engine's own selection is what it was: no probe changed where traffic leaves", await SelectedInTheEngine() == "tokyo");

    Section("The page stops as well");
    await page.StopAsync();
    var offline = await Until(Is("OfflineNoInternet"));
    Check("it says OfflineNoInternet", offline.Diagnosis == "OfflineNoInternet" && offline.WouldFollow == "Nothing", offline.Describe());
    Check("on the way there it said nothing that leads to a restart", !offline.SeenSince(stalled).Any(LeadsToARestart), string.Join(", ", offline.SeenSince(stalled)));

    Section("Everything comes back");
    page.Start();
    tokyo.Start();
    seattle.Start();
    var back = await Until(Is("Online"));
    Check("it says Online again by itself", back.Diagnosis == "Online", back.Describe());

    Section("The engine is killed");
    running.Kill();
    await running.WaitForExitAsync();
    var asked = Stopwatch.StartNew();
    var down = await Until(Is("EngineDown"));
    Check("it says EngineDown", down.Diagnosis == "EngineDown" && down.WouldFollow == "Recovery", down.Describe());
    Check("within the fifteen seconds the design asks for, and a turn of this tool's own", asked.Elapsed < TimeSpan.FromSeconds(17), $"{asked.Elapsed.TotalSeconds:0.0} s");
    Check("and nothing started an engine: its socket does not answer", !await AnswersOnItsSocket());

    Section("The engine is started again, as launchd would");
    File.Delete(socket);
    running = StartEngine();
    var again = await Until(Is("Online"));
    Check("it says Online again", again.Diagnosis == "Online", again.Describe());
    Check("having held back first, as for any fresh engine", again.SeenSince(down).Contains("Settling"), string.Join(", ", again.SeenSince(down)));

    // ---- 4. Switched off and on again by the call -------------------------------------------------------------
    Section("Switched off by the call");
    foreach (var notAMode in new[] { """{"mode":"Automatic"}""", """{"mode":"watch"}""", """{"mode":1}""", """{}""" })
    {
        Check($"the call refuses {notAMode}", await Put($"{api}/v1/network/recovery/mode", notAMode) == HttpStatusCode.BadRequest);
    }

    Check("and the monitor watches as before", (await Until(_ => true)).Mode == "Watch");
    switched = Stopwatch.StartNew();
    Check("the call sets Off", await Put($"{api}/v1/network/recovery/mode", """{"mode":"Off"}""") == HttpStatusCode.OK);
    var off = await Until(said => said.Mode == "Off");
    Check("the monitor in the same daemon is off at once, and not when it next reads the store", off.Mode == "Off" && switched.Elapsed < TimeSpan.FromSeconds(3), $"{off.Mode} after {switched.Elapsed.TotalSeconds:0.0} s");
    Check("what it knew is dropped", off.Diagnosis is null && off.Seen.Count == 0, off.Describe());

    // What was already on its way is let go of; then nothing more is asked.
    await Task.Delay(TimeSpan.FromSeconds(3));
    var (askedOfThePage, askedOfTokyo, askedOfSeattle) = (page.Requests.Count, tokyo.Connections, seattle.Connections);
    await Task.Delay(TimeSpan.FromSeconds(8));
    Check("nothing more is asked: no page, no exit",
        page.Requests.Count == askedOfThePage && tokyo.Connections == askedOfTokyo && seattle.Connections == askedOfSeattle,
        $"page {askedOfThePage} then {page.Requests.Count}, tokyo {askedOfTokyo} then {tokyo.Connections}, seattle {askedOfSeattle} then {seattle.Connections}");

    Section("Switched on again by the call");
    Check("the call sets Watch", await Put($"{api}/v1/network/recovery/mode", """{"mode":"Watch"}""") == HttpStatusCode.OK);
    var afresh = await Until(Is("Online"));
    Check("it comes to Online", afresh.Mode == "Watch" && afresh.Diagnosis == "Online", afresh.Describe());
    Check("as one that was just started: nothing of before is in what it remembers", afresh.Seen.Count <= 4 && afresh.Seen.FirstOrDefault() == "Unclear", string.Join(", ", afresh.Seen));

    // ---- 5. What a probe must never do ------------------------------------------------------------------------
    Section("What was sent");
    var heads = page.Requests;
    Check("the page was asked for", heads.Count > 10, $"{heads.Count} requests");
    Check("no request names the program that sent it, carries a cookie, or carries a trace",
        !heads.Any(head => head.Contains("SwitchBoard", StringComparison.OrdinalIgnoreCase) || head.Contains("\nCookie:", StringComparison.OrdinalIgnoreCase) || head.Contains("\ntraceparent:", StringComparison.OrdinalIgnoreCase)),
        heads.FirstOrDefault(head => head.Contains("SwitchBoard", StringComparison.OrdinalIgnoreCase)));
    Check("every request was for the page and for nothing else", heads.All(head => head.StartsWith("GET /generate_204 ", StringComparison.Ordinal) || head.StartsWith("HEAD /generate_204 ", StringComparison.Ordinal)),
        heads.FirstOrDefault(head => !head.Contains("/generate_204 ", StringComparison.Ordinal)));

    var audit = await Json($"{api}/v1/platform/audit?limit=50");
    var entries = audit?.GetProperty("entries").EnumerateArray().ToList() ?? [];
    Check("the audit trail holds what this tool did, its token and its switching, newest first, and nothing the monitor did",
        entries.Select(entry => entry.GetProperty("action").GetString()).SequenceEqual(["SetRecoveryMode", "SetRecoveryMode", "SetRecoveryMode", "IssueAccessToken"]), audit?.GetRawText());
    Check("each switching with who did it, what it was before, and what was asked for",
        entries.Take(3).Select(entry => $"{entry.GetProperty("actor").GetProperty("kind").GetString()} {entry.GetProperty("previousValue").GetString()} {entry.GetProperty("requestedValue").GetString()}")
            .SequenceEqual(["AccessToken Off Watch", "AccessToken Watch Off", "LocalOperator Off Watch"]),
        audit?.GetRawText());

    var log = Tail("daemon", lines: 4000);
    Check("the daemon said every change of mode it saw, the one made around it too",
        log.Contains("The recovery mode is Off.", StringComparison.Ordinal)
        && log.Split("The recovery mode is now Watch; it was Off.").Length == 3
        && log.Split("The recovery mode is now Off; it was Watch.").Length == 2,
        log);
    Check("the daemon logged no error", !log.Contains(" ERR] ", StringComparison.Ordinal), Tail("daemon"));
}
finally
{
    foreach (var process in started.Where(process => !process.HasExited))
    {
        process.Kill(entireProcessTree: true);
        await process.WaitForExitAsync();
    }

    if (failures > 0 || args.Contains("--keep"))
    {
        foreach (var (name, text) in logs)
        {
            File.WriteAllText(Path.Combine(work, name + ".log"), text.ToString());
        }

        Console.WriteLine($"What the programs wrote is kept in {work}.");
    }
    else
    {
        Directory.Delete(work, recursive: true);
    }
}

Console.WriteLine(failures == 0 ? "The monitor was off until it was switched on, diagnosed every fault it was shown, and stopped when it was switched off." : $"{failures} checks FAILED.");
return failures == 0 ? 0 : 1;

// ---- what the daemon says ----------------------------------------------------------------------------------------

Func<Said, bool> Is(string diagnosis) => said => said.Diagnosis == diagnosis;

static bool LeadsToARestart(string diagnosis) => diagnosis is "EngineDown" or "TunnelDown" or "ExitsStalled" or "PathBroken";

// Asks the daemon what its monitor knows, once a second, until it says what is waited for or a minute has gone.
async Task<Said> Until(Func<Said, bool> holds)
{
    var said = Said.Nothing;
    for (var attempt = 0; attempt < 60; attempt++)
    {
        if (await Json($"https://127.0.0.1:{apiPort}/v1/network") is { } answer)
        {
            said = new Said(answer);
            if (holds(said))
            {
                return said;
            }
        }

        await Task.Delay(1000);
    }

    return said;
}

async Task<JsonElement?> Json(string url)
{
    using var request = new HttpRequestMessage(HttpMethod.Get, url);
    request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
    try
    {
        using var response = await http.SendAsync(request);
        return response.IsSuccessStatusCode ? JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement.Clone() : null;
    }
    catch (Exception exception) when (exception is HttpRequestException or TaskCanceledException)
    {
        return null;
    }
}

// Sends a body to the daemon as this tool's token, and answers with how it was received.
async Task<HttpStatusCode?> Put(string url, string body)
{
    using var request = new HttpRequestMessage(HttpMethod.Put, url) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
    request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
    try
    {
        using var response = await http.SendAsync(request);
        return response.StatusCode;
    }
    catch (Exception exception) when (exception is HttpRequestException or TaskCanceledException)
    {
        return null;
    }
}

async Task<string?> SelectedInTheEngine()
{
    using var response = await engine.GetAsync("proxies/Exit");
    return JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement.GetProperty("now").GetString();
}

async Task<bool> AnswersOnItsSocket()
{
    try
    {
        using var response = await engine.GetAsync("version");
        return response.IsSuccessStatusCode;
    }
    catch (Exception exception) when (exception is HttpRequestException or SocketException or TaskCanceledException)
    {
        return false;
    }
}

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

// Starts a program that stays up, in a directory, with these settings added to its environment.
Process Start(string name, string directory, string[] line, Dictionary<string, string> environment)
{
    var start = new ProcessStartInfo(line[0]) { RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = directory };
    foreach (var argument in line[1..])
    {
        start.ArgumentList.Add(argument);
    }

    foreach (var (key, value) in environment)
    {
        start.Environment[key] = value;
    }

    var written = logs.GetOrAdd(name, _ => new StringBuilder());
    var process = new Process { StartInfo = start };
    process.OutputDataReceived += (_, line) => Keep(written, line.Data);
    process.ErrorDataReceived += (_, line) => Keep(written, line.Data);
    process.Start();
    process.BeginOutputReadLine();
    process.BeginErrorReadLine();
    started.Add(process);
    return process;
}

static void Keep(StringBuilder written, string? line)
{
    if (line is not null)
    {
        lock (written)
        {
            written.AppendLine(line);
        }
    }
}

string Tail(string name, int lines = 12)
{
    if (!logs.TryGetValue(name, out var written))
    {
        return string.Empty;
    }

    lock (written)
    {
        return string.Join('\n', written.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries).TakeLast(lines));
    }
}

static (int ExitCode, string Output) Capture(string directory, Dictionary<string, string>? environment, params string[] line)
{
    var start = new ProcessStartInfo(line[0]) { RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = directory };
    foreach (var argument in line[1..])
    {
        start.ArgumentList.Add(argument);
    }

    foreach (var (key, value) in environment ?? [])
    {
        start.Environment[key] = value;
    }

    using var process = Process.Start(start)!;
    var error = process.StandardError.ReadToEndAsync();
    var output = process.StandardOutput.ReadToEnd();
    process.WaitForExit();
    return (process.ExitCode, output + error.Result);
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


/// <summary>What the daemon said its monitor knows, at one asking.</summary>
sealed class Said
{
    private readonly JsonElement? _answer;

    public Said(JsonElement? answer) => _answer = answer;

    public static Said Nothing { get; } = new(null);

    public string? Mode => _answer?.GetProperty("recoveryMode").GetString();

    public string? Diagnosis => _answer?.GetProperty("diagnosis").GetString();

    public string? WouldFollow => _answer?.GetProperty("wouldFollow").GetString();

    /// <summary>Every diagnosis it remembers having come to, oldest first.</summary>
    public IReadOnlyList<string> Seen =>
        _answer?.GetProperty("recent").EnumerateArray().Select(change => change.GetProperty("diagnosis").GetString()!).Reverse().ToList() ?? [];

    private int Changes => _answer?.GetProperty("recent").GetArrayLength() ?? 0;

    public string? Reading(string probe) => Signal(probe)?.GetProperty("reading").GetString();

    public bool Failing(string probe) => Signal(probe)?.GetProperty("failing").GetBoolean() == true;

    /// <summary>The diagnoses it came to after an earlier asking.</summary>
    public IReadOnlyList<string> SeenSince(Said earlier) => [.. Seen.Skip(earlier.Changes)];

    public string Describe() => _answer is { } answer
        ? $"{Diagnosis ?? "no diagnosis"}; " + string.Join(", ", answer.GetProperty("signals").EnumerateArray()
            .Where(signal => signal.GetProperty("reading").GetString() != "NotAsked")
            .Select(signal => $"{signal.GetProperty("probe").GetString()} {signal.GetProperty("reading").GetString()}{(signal.GetProperty("failing").GetBoolean() ? " failing" : string.Empty)}"))
          + $"; came through {string.Join(", ", Seen.TakeLast(8))}"
        : "the daemon did not answer";

    private JsonElement? Signal(string probe) =>
        _answer?.GetProperty("signals").EnumerateArray().Where(signal => signal.GetProperty("probe").GetString() == probe).Select(signal => (JsonElement?)signal).FirstOrDefault();
}

/// <summary>Something on loopback that can be stopped and started again on the same port.</summary>
abstract class StandIn : IAsyncDisposable
{
    private readonly List<Task> _serving = [];
    private TcpListener? _listener;
    private CancellationTokenSource? _stop;
    private Task _accepting = Task.CompletedTask;
    private int _connections;

    protected StandIn()
    {
        using var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        Port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
        Start();
    }

    public int Port { get; }

    public int Connections => Volatile.Read(ref _connections);

    public void Start()
    {
        _stop = new CancellationTokenSource();
        _listener = new TcpListener(IPAddress.Loopback, Port);
        _listener.Server.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
        _listener.Start();
        _accepting = AcceptAsync(_listener, _stop.Token);
    }

    /// <summary>Stops listening and hangs up on everyone, so that the next connection is refused at once.</summary>
    public async Task StopAsync()
    {
        if (_listener is null || _stop is null)
        {
            return;
        }

        await _stop.CancelAsync();
        _listener.Stop();
        await _accepting;
        Task[] serving;
        lock (_serving)
        {
            serving = [.. _serving];
            _serving.Clear();
        }

        await Task.WhenAll(serving);
        _listener.Dispose();
        _stop.Dispose();
        (_listener, _stop) = (null, null);
    }

    public async ValueTask DisposeAsync() => await StopAsync();

    protected abstract Task ServeAsync(TcpClient connection, CancellationToken stop);

    protected static async Task<string?> ReadHeadAsync(NetworkStream stream, CancellationToken stop)
    {
        var head = new StringBuilder();
        var buffer = new byte[1];
        while (!head.ToString().EndsWith("\r\n\r\n", StringComparison.Ordinal))
        {
            if (await stream.ReadAsync(buffer, stop) == 0)
            {
                return null;
            }

            head.Append((char)buffer[0]);
        }

        return head.ToString();
    }

    private async Task AcceptAsync(TcpListener listener, CancellationToken stop)
    {
        try
        {
            while (true)
            {
                var connection = await listener.AcceptTcpClientAsync(stop);
                Interlocked.Increment(ref _connections);
                lock (_serving)
                {
                    _serving.Add(GuardedAsync(connection, stop));
                }
            }
        }
        catch (Exception exception) when (exception is OperationCanceledException or ObjectDisposedException or SocketException)
        {
        }
    }

    private async Task GuardedAsync(TcpClient connection, CancellationToken stop)
    {
        using (connection)
        {
            try
            {
                await ServeAsync(connection, stop);
            }
            catch (Exception exception) when (exception is OperationCanceledException or IOException or SocketException or ObjectDisposedException)
            {
            }
        }
    }
}

/// <summary>
/// The Internet, as far as this trial goes: one page that answers with nothing. It waits a little first, because
/// the engine takes an answer that came back in no time at all for a failed test.
/// </summary>
sealed class Page : StandIn
{
    private readonly ConcurrentQueue<string> _requests = new();

    public string Url => $"http://127.0.0.1:{Port}/generate_204";

    /// <summary>The head of every request it was sent: the request line and the headers.</summary>
    public IReadOnlyList<string> Requests => [.. _requests];

    protected override async Task ServeAsync(TcpClient connection, CancellationToken stop)
    {
        var stream = connection.GetStream();
        while (await ReadHeadAsync(stream, stop) is { } head)
        {
            _requests.Enqueue(head.Replace("\r\n", "\n", StringComparison.Ordinal));
            await Task.Delay(20, stop);
            await stream.WriteAsync("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"u8.ToArray(), stop);
        }
    }
}

/// <summary>
/// An exit: a proxy that opens the connection it is asked for and passes bytes both ways. It connects to loopback
/// only, whatever it is asked for, so nothing sent through it can leave this Mac.
/// </summary>
sealed class Exit : StandIn
{
    protected override async Task ServeAsync(TcpClient connection, CancellationToken stop)
    {
        var stream = connection.GetStream();
        if (await ReadHeadAsync(stream, stop) is not { } head
            || head.Split(' ') is not ["CONNECT", var target, ..]
            || !int.TryParse(target[(target.LastIndexOf(':') + 1)..], out var port))
        {
            await stream.WriteAsync("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"u8.ToArray(), stop);
            return;
        }

        using var onward = new TcpClient(AddressFamily.InterNetwork);
        try
        {
            await onward.ConnectAsync(IPAddress.Loopback, port, stop);
        }
        catch (SocketException)
        {
            await stream.WriteAsync("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"u8.ToArray(), stop);
            return;
        }

        await stream.WriteAsync("HTTP/1.1 200 Connection established\r\n\r\n"u8.ToArray(), stop);
        var there = onward.GetStream();
        await Task.WhenAny(stream.CopyToAsync(there, stop), there.CopyToAsync(stream, stop));
    }
}
