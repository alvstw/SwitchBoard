using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using SwitchBoard.Kernel;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Transport;

namespace SwitchBoard.Cli;

internal delegate Task<DoctorCheckDto> HttpsHealthProbe(string? sandboxRoot, int port, TimeProvider clock, CancellationToken ct);

internal sealed class DoctorRunner(
    Func<string?, IpcSocketKind, IpcCommandKind, string, CancellationToken, Task<Result<string>>> sendIpc,
    UserKeychainTrustOperations caTrust,
    TimeProvider clock,
    HttpsHealthProbe? httpsProbe = null)
{
    internal async Task<DoctorReportDto> RunAsync(string? sandboxRoot, int port, CancellationToken ct)
    {
        var checks = new List<DoctorCheckDto>(6);

        var rootResult = await sendIpc(sandboxRoot, IpcSocketKind.RootLocal, IpcCommandKind.RootGetStatus, "{}", ct);
        checks.Add(EvaluateRoot(rootResult));

        var daemonResult = await sendIpc(sandboxRoot, IpcSocketKind.DaemonControl, IpcCommandKind.EngineGetStatus, "{}", ct);
        checks.Add(EvaluateDaemon(daemonResult));
        var daemonReachable = daemonResult.IsSuccess;

        var probe = httpsProbe ?? CheckHttpsHealthAsync;
        checks.Add(await probe(sandboxRoot, port, clock, ct));

        var trustStatus = await caTrust.CheckTrustAsync(sandboxRoot, clock, ct);
        checks.Add(EvaluateCaTrust(trustStatus));

        if (daemonReachable)
        {
            var tamperingResult = await sendIpc(sandboxRoot, IpcSocketKind.DaemonControl, IpcCommandKind.MachineTamperingGet, "{}", ct);
            checks.Add(EvaluateTampering(tamperingResult));

            var updateResult = await sendIpc(sandboxRoot, IpcSocketKind.DaemonControl, IpcCommandKind.UpdateGetStatus, "{}", ct);
            checks.Add(EvaluateUpdates(updateResult));
        }
        else
        {
            checks.Add(new DoctorCheckDto("tampering", "Warn", "Skipped because daemon is unreachable."));
            checks.Add(new DoctorCheckDto("updates", "Warn", "Skipped because daemon is unreachable."));
        }

        var healthy = checks.All(static check => !string.Equals(check.Status, "Fail", StringComparison.Ordinal));
        return new DoctorReportDto(healthy, checks);
    }

    private static DoctorCheckDto EvaluateRoot(Result<string> result)
    {
        if (result.TryGetError(out var error))
        {
            return new DoctorCheckDto("root", "Fail", error.Message);
        }

        try
        {
            var doc = JsonSerializer.Deserialize(result.Value, CliJsonContext.Default.JsonElement);
            if (doc.ValueKind != JsonValueKind.Object)
            {
                return new DoctorCheckDto("root", "Fail", "Root returned an unexpected status payload.");
            }

            var engine = ReadEnginePhase(doc, "enginePhase");
            var guard = ReadGuardPhase(doc, "guardPhase");
            var rev = doc.TryGetProperty("activeRevision", out var revEl) &&
                revEl.ValueKind == JsonValueKind.Number && revEl.TryGetInt64(out var r) ? r : 0;
            var fault = ReadFaultKind(doc, "faultKind");
            var faultNote = fault is { Length: > 0 } and not "None" ? $", fault {fault}" : "";
            return new DoctorCheckDto("root", "Pass", $"Reachable (engine {engine}, guard {guard}, active revision {rev}{faultNote}).");
        }
        catch (JsonException)
        {
            return new DoctorCheckDto("root", "Fail", "Root returned malformed JSON.");
        }
    }

    private static DoctorCheckDto EvaluateDaemon(Result<string> result)
    {
        if (result.TryGetError(out var error))
        {
            return new DoctorCheckDto("daemon", "Fail", error.Message);
        }

        try
        {
            var status = JsonSerializer.Deserialize(result.Value, CliJsonContext.Default.NetworkStatusDto);
            if (status is null || !CliOutput.IsSingleLine(status.EnginePhase) || !CliOutput.IsSingleLine(status.GuardPhase) ||
                !CliOutput.IsSingleLine(status.HealthPhase) || !CliOutput.IsSingleLine(status.RecoveryPhase))
            {
                return new DoctorCheckDto("daemon", "Fail", "Daemon returned an invalid status payload.");
            }

            var revisionHint = status.ActiveRevision == 0 ? "; no config imported yet" : "";
            var circuit = status.CircuitTripped ? ", circuit tripped" : "";
            return new DoctorCheckDto("daemon", "Pass",
                $"Reachable (engine {status.EnginePhase}, active revision {status.ActiveRevision}, health {status.HealthPhase}, " +
                $"recovery {status.RecoveryMode} {status.RecoveryPhase}{circuit}{revisionHint}).");
        }
        catch (JsonException)
        {
            return new DoctorCheckDto("daemon", "Fail", "Daemon returned malformed status JSON.");
        }
    }

    private static DoctorCheckDto EvaluateCaTrust(CaTrustStatusDto status) => status.Scope switch
    {
        "SystemAndUser" or "System" or "User" when status.Trusted && status.CaSha256Hex is { Length: >= 12 } fp =>
            new DoctorCheckDto("ca-trust", "Pass", $"Trusted ({status.Scope}, CA SHA-256 {fp[..12]}...)."),
        "Untrusted" => new DoctorCheckDto("ca-trust", "Warn",
            status.Detail ?? "Not trusted yet. Run 'switchboard ui' or 'switchboard trust-ca'."),
        _ => new DoctorCheckDto("ca-trust", "Fail", status.Detail ?? "Local public CA is missing or invalid."),
    };

    private static DoctorCheckDto EvaluateTampering(Result<string> result)
    {
        if (result.TryGetError(out var error))
        {
            return new DoctorCheckDto("tampering", "Warn", error.Message);
        }

        try
        {
            var dto = JsonSerializer.Deserialize(result.Value, CliJsonContext.Default.MachineTamperingDto);
            if (dto is null || !CliOutput.IsSingleLine(dto.Phase))
            {
                return new DoctorCheckDto("tampering", "Warn", "Tampering status payload was invalid.");
            }

            return dto.Phase switch
            {
                "BaselineValid" => new DoctorCheckDto("tampering", "Pass",
                    dto.RootPinnedDigest is { Length: >= 12 } digest
                        ? $"Baseline valid (root-pinned anchor {digest[..12]}...)."
                        : "Baseline valid."),
                "Unapproved" => new DoctorCheckDto("tampering", "Warn",
                    "No approved baseline yet. Run 'switchboard machine tampering approve'."),
                "Drifted" => new DoctorCheckDto("tampering", "Warn",
                    $"Baseline drifted across {dto.Sets.Count(static s => s.State == SetState.Changed)} set(s). Run 'switchboard machine tampering show'."),
                "AnchorMismatch" => new DoctorCheckDto("tampering", "Fail",
                    "Root baseline anchor mismatch. Inspect with 'switchboard machine tampering show'."),
                "Incomplete" => new DoctorCheckDto("tampering", "Warn",
                    $"Incomplete scan ({dto.Sets.Count(static s => s.State == SetState.NotRead)} unreadable set(s))."),
                _ => new DoctorCheckDto("tampering", "Warn",
                    $"Phase {dto.Phase}. Run 'switchboard machine tampering scan'."),
            };
        }
        catch (JsonException)
        {
            return new DoctorCheckDto("tampering", "Warn", "Tampering status returned malformed JSON.");
        }
    }

    private static DoctorCheckDto EvaluateUpdates(Result<string> result)
    {
        if (result.TryGetError(out var error))
        {
            return new DoctorCheckDto("updates", "Warn", error.Message);
        }

        try
        {
            var dto = JsonSerializer.Deserialize(result.Value, CliJsonContext.Default.UpdateStatusDto);
            if (dto is null || !CliOutput.IsSingleLine(dto.Channel) || !CliOutput.IsSingleLine(dto.Mode))
            {
                return new DoctorCheckDto("updates", "Warn", "Update status payload was invalid.");
            }

            if (dto.UpdateEligible && CliOutput.IsSingleLine(dto.AvailableVersion))
            {
                return new DoctorCheckDto("updates", "Warn",
                    $"Update available: {dto.AvailableVersion} ({dto.Channel}). Run 'switchboard update download'.");
            }

            if (dto.LastError is not null && CliOutput.IsSingleLine(dto.LastError))
            {
                return new DoctorCheckDto("updates", "Warn",
                    $"Channel {dto.Channel} ({dto.Mode}); last check error: {dto.LastError}");
            }

            var current = CliOutput.IsSingleLine(dto.CurrentVersion) ? dto.CurrentVersion : "unknown";
            var latest = CliOutput.IsSingleLine(dto.AvailableVersion) ? $", latest {dto.AvailableVersion}" : "";
            return new DoctorCheckDto("updates", "Pass", $"Channel {dto.Channel} ({dto.Mode}), current {current}{latest}.");
        }
        catch (JsonException)
        {
            return new DoctorCheckDto("updates", "Warn", "Update status returned malformed JSON.");
        }
    }

    internal static async Task<DoctorCheckDto> CheckHttpsHealthAsync(string? sandboxRoot, int port, TimeProvider clock, CancellationToken ct)
    {
        var loadedCa = UserKeychainTrustOperations.ReadCertificate(sandboxRoot, clock);
        if (loadedCa.TryGetError(out var caError))
        {
            return new DoctorCheckDto("https", "Fail", $"Cannot verify HTTPS: {caError.Message}");
        }

        using var caCert = loadedCa.Value;
        IPAddress[] targets = sandboxRoot is null
            ? [IPAddress.Loopback, IPAddress.IPv6Loopback]
            : [IPAddress.Loopback];
        var checkedLabels = new List<string>(targets.Length);
        var failures = new List<string>();

        foreach (var address in targets)
        {
            var label = address.AddressFamily == AddressFamily.InterNetworkV6
                ? $"[{address}]:{port}" : $"{address}:{port}";
            var check = await ProbeSingleLoopbackAsync(address, port, caCert, clock, ct);
            if (check.IsSuccess)
            {
                checkedLabels.Add(label);
            }
            else
            {
                failures.Add($"{label} ({check.Error.Message})");
            }
        }

        if (failures.Count == 0)
        {
            return new DoctorCheckDto("https", "Pass",
                $"{string.Join(" and ", checkedLabels)} /health OK (TLS verified against local CA).");
        }

        return new DoctorCheckDto("https", "Fail", $"HTTPS health check failed: {string.Join("; ", failures)}.");
    }

    private static async Task<UnitResult> ProbeSingleLoopbackAsync(
        IPAddress address, int port, X509Certificate2 pinnedCa, TimeProvider clock, CancellationToken ct)
    {
        using var handler = new SocketsHttpHandler
        {
            UseProxy = false,
            UseCookies = false,
            AllowAutoRedirect = false,
            ActivityHeadersPropagator = null,
            MaxResponseHeadersLength = 16,
            PooledConnectionLifetime = TimeSpan.Zero,
            ConnectCallback = async (_, token) =>
            {
                var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                try
                {
                    await socket.ConnectAsync(address, port, token);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch
                {
                    socket.Dispose();
                    throw;
                }
            },
            SslOptions = new SslClientAuthenticationOptions
            {
                TargetHost = UserKeychainTrustOperations.Host,
                RemoteCertificateValidationCallback = (_, certificate, _, policyErrors) =>
                {
                    if (certificate is null ||
                        (policyErrors & ~SslPolicyErrors.RemoteCertificateChainErrors) != SslPolicyErrors.None)
                    {
                        return false;
                    }

                    using var leaf = new X509Certificate2(certificate);
                    using var chain = new X509Chain();
                    chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                    chain.ChainPolicy.CustomTrustStore.Add(pinnedCa);
                    chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                    chain.ChainPolicy.VerificationTime = clock.GetUtcNow().UtcDateTime;
                    return chain.Build(leaf);
                },
            },
        };

        using var client = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(3), clock);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct, timeout.Token);
        try
        {
            using var response = await client.GetAsync(
                new Uri($"https://{UserKeychainTrustOperations.Host}:{port}/health"),
                HttpCompletionOption.ResponseHeadersRead,
                deadline.Token);
            if (response.StatusCode != HttpStatusCode.OK)
            {
                return new UnavailableError($"HTTP {(int)response.StatusCode}");
            }

            return UnitResult.Success();
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return new TimeoutError("timed out");
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or SocketException)
        {
            return new UnavailableError("connection or TLS verification failed");
        }
    }

    private static string ReadEnginePhase(JsonElement obj, string name) => ReadEnumLabel(obj, name,
        static value => value switch
        {
            1 => "Stopped",
            2 => "VerifyingBinary",
            3 => "Starting",
            4 => "Running",
            5 => "Reloading",
            6 => "Stopping",
            7 => "Crashed",
            8 => "Backoff",
            9 => "Faulted",
            _ => "Unknown",
        },
        static label => label is "Stopped" or "VerifyingBinary" or "Starting" or "Running" or
            "Reloading" or "Stopping" or "Crashed" or "Backoff" or "Faulted") ?? "Unknown";

    private static string ReadGuardPhase(JsonElement obj, string name) => ReadEnumLabel(obj, name,
        static value => value switch
        {
            1 => "Open",
            2 => "Activating",
            3 => "GuardTunnelActive",
            4 => "HoldingOnFault",
            5 => "Unsealing",
            6 => "FaultedOpen",
            _ => "Unknown",
        },
        static label => label is "Open" or "Activating" or "GuardTunnelActive" or
            "HoldingOnFault" or "Unsealing" or "FaultedOpen") ?? "Unknown";

    private static string? ReadFaultKind(JsonElement obj, string name) => ReadEnumLabel(obj, name,
        static value => value switch
        {
            0 => "None",
            1 => "ConfigOrCrashFault",
            2 => "BinaryIntegrityFault",
            _ => "Unknown",
        },
        static label => label is "None" or "ConfigOrCrashFault" or "BinaryIntegrityFault");

    private static string? ReadEnumLabel(
        JsonElement obj,
        string name,
        Func<int, string> mapNumeric,
        Func<string, bool> isAllowedString)
    {
        if (!obj.TryGetProperty(name, out var prop))
        {
            return null;
        }

        return prop.ValueKind switch
        {
            JsonValueKind.Number when prop.TryGetInt32(out var code) => mapNumeric(code),
            JsonValueKind.Number => "Unknown",
            JsonValueKind.String when prop.GetString() is { } text && isAllowedString(text) => text,
            JsonValueKind.Null => null,
            _ => "Unknown",
        };
    }
}
