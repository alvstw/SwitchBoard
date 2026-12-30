using System.Globalization;
using System.Text.Json;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Release;
using SwitchBoard.Transport;
using static SwitchBoard.Transport.IpcCommandKind;

namespace SwitchBoard.Cli;

internal enum LocalCommandKind
{
    None = 0,
    TrustCa = 1,
    UntrustCa = 2,
    Doctor = 3,
    UpdateDownload = 4,
    Upgrade = 5,
}

internal sealed class CliArguments
{
    private sealed record Command(string Words, IpcCommandKind? Kind, string Operands = "", string Options = "",
        IpcSocketKind Socket = IpcSocketKind.DaemonControl, string Description = "",
        LocalCommandKind Local = LocalCommandKind.None)
    {
        internal string Usage => string.Join(' ', new[] { Words, Operands, Options }.Where(s => s.Length > 0));
    }

    private const IpcSocketKind Root = IpcSocketKind.RootLocal;
    private const string UpgradeOptions =
        "[--channel Stable|Beta|Alpha] [--output DIR] [--download-only] [--keep-archive] [--trust-system-ca] [--reset-engine-binary] [--non-interactive]";
    private const string UpgradeDescription = "Download, verify, and apply the latest signed SwitchBoard release.";
    private const string DownloadOptions = "[--channel Stable|Beta|Alpha] [--output DIR]";
    private const string DownloadDescription = "Download and verify a signed release archive for upgrade.";
    private static readonly Command[] Commands =
    [
        new("status", EngineGetStatus),
        new("doctor", null, Options: "[--port N]", Local: LocalCommandKind.Doctor,
            Description: "Verify SwitchBoard services, HTTPS, CA trust, tampering, and updates."),
        new("ui", UiIssueLoginNonce, Options: "[--no-open] [--no-trust] [--port N]"),
        new("trust-ca", null, Local: LocalCommandKind.TrustCa,
            Description: "Trust the CA for switchboard.localhost in your login keychain."),
        new("untrust-ca", null, Local: LocalCommandKind.UntrustCa,
            Description: "Remove the SwitchBoard CA and its trust settings for your account."),
        new("upgrade", null, Options: UpgradeOptions, Local: LocalCommandKind.Upgrade, Description: UpgradeDescription),
        new("update apply", null, Options: UpgradeOptions, Local: LocalCommandKind.Upgrade, Description: UpgradeDescription),
        new("update download", null, Options: DownloadOptions, Local: LocalCommandKind.UpdateDownload, Description: DownloadDescription),
        new("unseal", GuardUnseal, Socket: Root),
        new("root status", RootGetStatus, Socket: Root),
        new("root engine restart", EngineRestart, Socket: Root),
        new("root engine stop", EngineStop, Socket: Root),
        new("root config rollback", ConfigRollback, Options: "[--revision N]", Socket: Root),
        new("network engine start", EngineStart),
        new("network engine stop", EngineStop),
        new("network engine reload", EngineReload),
        new("network engine restart", EngineRestart),
        new("network engine status", EngineGetStatus),
        new("network config show", ConfigGet),
        new("network config validate", ConfigValidate, "FILE"),
        new("network config apply", ConfigApply, "FILE", "[--summary TEXT] [--expected-revision N]"),
        new("network config import", ConfigImport, "FILE", "[--apply] [--start] [--summary TEXT] [--expected-revision N]"),
        new("network config export", ConfigExport),
        new("network config revisions", ConfigListRevisions, Options: "[--limit N]"),
        new("network config rollback", ConfigRollback, Options: "[--revision N] [--expected-revision N]"),
        new("network geodata status", GeodataGetStatus),
        new("network geodata fetch", GeodataFetch, "KIND URL", "--sha256 HEX [--version V]"),
        new("network geodata import", GeodataImport, "KIND FILE", "--sha256 HEX"),
        new("network providers status", ProviderGetStatus),
        new("network providers sync", ProviderSync, "KIND NAME URL", "--sha256 HEX"),
        new("network routing groups", RoutingListGroups),
        new("network routing select", RoutingSelectProxy, "GROUP PROXY"),
        new("network routing global show", RoutingGetGlobal),
        new("network routing global select", RoutingSelectGlobal, "TARGET"),
        new("network recovery status", RecoveryGetStatus),
        new("network recovery mode set", RecoverySetMode, "Off|Watch|Auto"),
        new("network recovery reset-circuit", RecoveryResetCircuit),
        new("network guard status", GuardGetStatus),
        new("network guard unseal", GuardUnseal),
        new("network routes", RoutesGet),
        new("network leak-audit", LeakAuditRun),
        new("machine posture show", MachinePostureGet),
        new("machine posture scan", MachinePostureScan),
        new("machine tampering show", MachineTamperingGet),
        new("machine tampering scan", MachineTamperingScan),
        new("machine tampering approve", MachineTamperingApprove, Options: "[--seen-digest HEX]"),
        new("platform token list", AccessTokenList),
        new("platform token issue", AccessTokenIssue, "LABEL", "--permission Observe|Operate|Administer [--expires-in-days N]"),
        new("platform token revoke", AccessTokenRevoke, "ID"),
        new("platform audit show", AuditQuery, Options: "[--after N] [--limit N]"),
        new("platform audit verify", AuditVerify),
        new("platform update status", UpdateGetStatus),
        new("platform update check", UpdateCheck),
        new("platform update apply", null, Options: UpgradeOptions, Local: LocalCommandKind.Upgrade, Description: UpgradeDescription),
        new("platform update download", null, Options: DownloadOptions, Local: LocalCommandKind.UpdateDownload, Description: DownloadDescription),
        new("platform preferences show", PlatformPreferencesGet),
        new("platform preferences set", PlatformPreferencesUpdate, Options: "--timezone TZ"),
    ];

    private readonly Dictionary<string, string> _options = new(StringComparer.Ordinal);
    private Command _command = null!;
    private string[] _operands = [];
    internal IpcCommandKind Kind => _command.Kind == ConfigImport && _options.ContainsKey("--apply")
        ? ConfigImportApply
        : _command.Kind ?? throw new InvalidOperationException("Local commands have no IPC payload.");
    internal LocalCommandKind LocalCommand => _command.Local;
    internal string? TrustAction => _command.Local is LocalCommandKind.TrustCa or LocalCommandKind.UntrustCa ? _command.Words : null;
    internal IpcSocketKind Socket => _command.Socket;
    internal bool Json => _options.ContainsKey("--json");
    internal bool NoOpen => _options.ContainsKey("--no-open");
    internal bool NoTrust => _options.ContainsKey("--no-trust");
    internal bool StartAfterApply => _options.ContainsKey("--start");
    internal bool HasSeenDigest => _options.ContainsKey("--seen-digest");
    internal bool DownloadOnly => _options.ContainsKey("--download-only");
    internal bool KeepArchive => _options.ContainsKey("--keep-archive");
    internal bool TrustSystemCa => _options.ContainsKey("--trust-system-ca");
    internal bool ResetEngineBinary => _options.ContainsKey("--reset-engine-binary");
    internal bool NonInteractive => _options.ContainsKey("--non-interactive");
    internal int Port { get; private set; } = 7780;
    internal string? Help { get; private set; }
    internal string? SandboxRoot { get; private set; }
    internal string? SeenDigest { get; private set; }
    internal ReleaseChannel? RequestedChannel { get; private set; }
    internal string? OutputDirectory { get; private set; }

    internal static Result<CliArguments> Parse(string[] args)
    {
        var input = new CliArguments();
        var options = input._options;
        var words = new List<string>();
        for (var i = 0; i < args.Length; ++i)
        {
            var arg = args[i];
            if (string.IsNullOrWhiteSpace(arg) || arg.Any(char.IsControl))
                return new InvalidValueError("Expected a non-empty, single-line argument.");
            if (!arg.StartsWith('-'))
            {
                words.Add(arg);
                continue;
            }

            var name = arg == "-h" ? "--help" : arg;
            var value = "";
            // Only geodata fetch takes a pinned asset version. Elsewhere --version is global.
            var pin = name == "--version" && words is ["network", "geodata", "fetch", ..] &&
                i + 1 < args.Length && !args[i + 1].StartsWith('-');
            if (pin || name is not ("--json" or "--help" or "--no-open" or "--no-trust" or "--version" or "--apply" or "--start" or
                "--download-only" or "--keep-archive" or "--trust-system-ca" or "--reset-engine-binary" or "--non-interactive"))
            {
                if (name is not ("--sandbox-root" or "--port" or "--revision" or "--expected-revision" or
                    "--summary" or "--limit" or "--sha256" or "--version" or "--permission" or
                    "--expires-in-days" or "--after" or "--seen-digest" or "--channel" or "--output" or "--timezone"))
                    return new InvalidValueError("Unknown option. Run switchboard --help.");
                if (++i >= args.Length || string.IsNullOrWhiteSpace(args[i]) || args[i].StartsWith('-') || args[i].Any(char.IsControl))
                    return new InvalidValueError($"Provide a value for {name}.");
                value = args[i];
            }
            if (!options.TryAdd(name, value)) return new InvalidValueError($"Specify {name} once.");
        }

        if (options.GetValueOrDefault("--version") == "")
        {
            input.Help = CliVersion.Value;
            return input;
        }

        if (options.ContainsKey("--help"))
        {
            var prefix = string.Join(' ', words);
            var matched = Commands.Where(c => prefix.Length == 0 || c.Words == prefix ||
                c.Words.StartsWith(prefix + " ", StringComparison.Ordinal) ||
                prefix.StartsWith(c.Words + " ", StringComparison.Ordinal)).ToArray();
            if (matched.Length == 0) return new InvalidValueError("Unknown command. Run switchboard --help.");
            input.Help = "switchboard [--sandbox-root DIR] [--json] COMMAND\n" +
                string.Join('\n', matched.Select(c => ("  " + c.Usage + "  " + c.Description).TrimEnd())) +
                "\n  --help, -h    --version";
            return input;
        }

        if (options.TryGetValue("--sandbox-root", out var root))
        {
            input.SandboxRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root));
            if (input.SandboxRoot == "/") return new InvalidValueError("Choose a sandbox directory other than /.");
        }

        foreach (var command in Commands)
        {
            var path = command.Words.Split(' ');
            if (!words.Take(path.Length).SequenceEqual(path)) continue;
            input._command = command;
            input._operands = words.Skip(path.Length).ToArray();
            if (input._operands.Length != command.Operands.Split(' ', StringSplitOptions.RemoveEmptyEntries).Length)
                return new InvalidValueError($"Usage: switchboard {command.Usage}");
            var allowed = command.Options.Split([' ', '[', ']'], StringSplitOptions.RemoveEmptyEntries);
            foreach (var key in options.Keys)
                if (key is not ("--json" or "--sandbox-root") && !allowed.Contains(key))
                    return new InvalidValueError($"Usage: switchboard {command.Usage}");
            if (command.Kind == ConfigImport && !options.ContainsKey("--apply") &&
                (options.ContainsKey("--summary") || options.ContainsKey("--expected-revision") || options.ContainsKey("--start")))
                return new InvalidValueError($"Usage: switchboard {command.Usage}");
            return input;
        }

        return new InvalidValueError("Expected a command. Run switchboard --help.");
    }

    internal UnitResult ValidateLocalOptions()
    {
        if (LocalCommand == LocalCommandKind.Doctor)
        {
            if (!Number("--port", 1, 65535, out var port))
                return new InvalidValueError("Use --port 1..65535.");
            Port = (int)(port ?? Port);
        }
        else if (LocalCommand is LocalCommandKind.UpdateDownload or LocalCommandKind.Upgrade)
        {
            if (LocalCommand == LocalCommandKind.Upgrade)
            {
                if (Json && !DownloadOnly)
                {
                    return new InvalidValueError("Use --json with --download-only (interactive sudo upgrades cannot emit JSON).");
                }

                if (DownloadOnly && (TrustSystemCa || ResetEngineBinary || NonInteractive))
                {
                    return new InvalidValueError("Do not combine --download-only with installer flags (--trust-system-ca, --reset-engine-binary, --non-interactive).");
                }
            }

            if (_options.TryGetValue("--channel", out var channelText))
            {
                if (!Named<ReleaseChannel>(channelText, out var channel))
                    return new InvalidValueError("Use --channel Stable, Beta or Alpha.");
                RequestedChannel = channel;
            }

            if (_options.TryGetValue("--output", out var output))
            {
                OutputDirectory = output;
            }
        }

        return UnitResult.Success();
    }

    internal static bool IsDigest(string? text) => text is { Length: 64 } && text.All(char.IsAsciiHexDigit);

    internal static bool Named<T>(string value, out T parsed) where T : struct, Enum =>
        Enum.TryParse(value, true, out parsed) && string.Equals(Enum.GetName(parsed), value, StringComparison.OrdinalIgnoreCase);

    private bool Number(string key, long min, long max, out long? value)
    {
        value = null;
        if (!_options.TryGetValue(key, out var text)) return true;
        if (!long.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var number)
            || number < min || number > max) return false;
        value = number;
        return true;
    }

    internal Result<string> Payload(TimeProvider clock)
    {
        var json = CliJsonContext.Default;
        var args = _operands;
        if (!Number("--revision", 1, long.MaxValue, out var revision) ||
            !Number("--expected-revision", 0, long.MaxValue, out var expected))
            return new InvalidValueError("Use a positive revision and a non-negative expected revision.");

        switch (Kind)
        {
            case UiIssueLoginNonce:
                if (!Number("--port", 1, 65535, out var port)) return new InvalidValueError("Use --port 1..65535.");
                Port = (int)(port ?? Port);
                break;
            case ConfigValidate or ConfigApply or ConfigImport or ConfigImportApply:
                var file = ConfigInput.Read(args[0]);
                if (file.TryGetError(out var error)) return error;
                if (Kind == ConfigImport)
                    return JsonSerializer.Serialize(new ImportRequest(file.Value), json.ImportRequest);
                if (Kind == ConfigImportApply)
                    return JsonSerializer.Serialize(
                        new ImportAndApplyRequest(file.Value, _options.GetValueOrDefault("--summary", "CLI import apply"), expected),
                        json.ImportAndApplyRequest);
                var summary = Kind == ConfigApply ? _options.GetValueOrDefault("--summary", "CLI apply") : null;
                return JsonSerializer.Serialize(new ConfigRequest(file.Value, summary, expected), json.ConfigRequest);
            case ConfigRollback:
                return JsonSerializer.Serialize(new RollbackRequest(revision, expected), json.RollbackRequest);
            case ConfigListRevisions:
                if (!Number("--limit", 1, 50, out var limit)) return new InvalidValueError("Use --limit 1..50.");
                return JsonSerializer.Serialize(new RevisionsRequest((int)(limit ?? 50)), json.RevisionsRequest);
            case GeodataFetch or GeodataImport or ProviderSync:
                if (!_options.TryGetValue("--sha256", out var hash) || !IsDigest(hash))
                    return new InvalidValueError("Provide --sha256 with 64 hexadecimal characters.");
                hash = hash.ToLowerInvariant();
                if (!Named<GeodataKind>(args[0], out var geodata) && Kind != ProviderSync)
                    return new InvalidValueError("Use GeoIp, GeoSite, CountryMmdb or AsnMmdb.");
                if (Kind == GeodataImport)
                    return JsonSerializer.Serialize(new ImportGeodataRequest(geodata,
                        Path.GetFullPath(args[1]), hash), json.ImportGeodataRequest);
                if (!Uri.TryCreate(args[^1], UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps ||
                    uri.UserInfo.Length > 0 || uri.Fragment.Length > 0)
                    return new InvalidValueError("Use an HTTPS URL without user information or a fragment.");
                if (Kind == GeodataFetch)
                    return JsonSerializer.Serialize(new FetchRequest(geodata, uri,
                        hash, _options.GetValueOrDefault("--version")), json.FetchRequest);
                if (!Named<MaterializedAssetKind>(args[0], out var provider) || provider == MaterializedAssetKind.Geodata)
                    return new InvalidValueError("Use ProxyProvider or RuleProvider.");
                return JsonSerializer.Serialize(new SyncRequest(provider, args[1], uri, hash), json.SyncRequest);
            case RoutingSelectProxy:
                return JsonSerializer.Serialize(new SelectRequest(args[0], args[1]), json.SelectRequest);
            case RoutingSelectGlobal:
                return JsonSerializer.Serialize(new SelectGlobalRequest(args[0]), json.SelectGlobalRequest);
            case RecoverySetMode:
                if (!Named<RecoveryMode>(args[0], out var mode)) return new InvalidValueError("Use Off, Watch or Auto.");
                return JsonSerializer.Serialize(new ModeRequest(mode), json.ModeRequest);
            case MachineTamperingApprove:
                if (!_options.TryGetValue("--seen-digest", out var seen) || !IsDigest(seen))
                    return new InvalidValueError("Provide --seen-digest with 64 hexadecimal characters.");
                SeenDigest = seen.ToLowerInvariant();
                return JsonSerializer.Serialize(new ApprovalRequest(SeenDigest), json.ApprovalRequest);
            case AccessTokenIssue:
                if (!_options.TryGetValue("--permission", out var permission) || !Named<AccessPermission>(permission, out var grant))
                    return new InvalidValueError("Use --permission Observe, Operate or Administer.");
                if (args[0].Length > AccessLimits.MaxLabelLength)
                    return new InvalidValueError($"Token labels may contain up to {AccessLimits.MaxLabelLength} characters.");
                var now = clock.GetUtcNow();
                if (!Number("--expires-in-days", 1, (DateTimeOffset.MaxValue - now).Days, out var days))
                    return new InvalidValueError("Use --expires-in-days with a positive whole number in range.");
                return JsonSerializer.Serialize(new IssueRequest(args[0], grant,
                    days.HasValue ? now.AddDays(days.Value) : null), json.IssueRequest);
            case AccessTokenRevoke:
                if (!Guid.TryParseExact(args[0], "D", out var id) || id == Guid.Empty)
                    return new InvalidValueError("Provide a token UUID.");
                return JsonSerializer.Serialize(new RevokeRequest(id), json.RevokeRequest);
            case AuditQuery:
                if (!Number("--limit", 1, 500, out var count) || !Number("--after", 0, long.MaxValue, out var after))
                    return new InvalidValueError("Use --limit 1..500 and a non-negative --after sequence.");
                return JsonSerializer.Serialize(new AuditRequest(after ?? 0, (int)(count ?? 100)), json.AuditRequest);
            case PlatformPreferencesUpdate:
                if (!_options.TryGetValue("--timezone", out var timeZone))
                    return new InvalidValueError("Provide --timezone with Local, UTC, or an IANA timezone.");
                return JsonSerializer.Serialize(new UpdatePreferencesRequest(timeZone), json.UpdatePreferencesRequest);
        }
        return "{}";
    }
}
