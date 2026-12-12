using System.ComponentModel;
using System.Diagnostics;
using System.Text.Json;
using SwitchBoard.Transport;

namespace SwitchBoard.Cli;

internal static class CliOutput
{
    private const string StoreWarning = "Store it now: it is not shown again.";

    internal static bool IsSingleLine(string? text) =>
        !string.IsNullOrWhiteSpace(text) && !text.Any(c => char.IsControl(c) || c is '\u2028' or '\u2029');

    internal static string TrustResult(UserCaTrustResultDto result, bool json) => json
        ? JsonSerializer.Serialize(result, CliJsonContext.Default.UserCaTrustResultDto)
        : $"SSL trust for {result.Host} {(result.Trusted ? "installed" : "removed")} in {result.KeychainPath}.\n" +
          $"CA SHA-256 {result.CaSha256Hex}";

    internal static async Task<int> WriteAsync(CliArguments input, string payload, TextWriter stdout,
        TextWriter stderr, CancellationToken ct)
    {
        var json = CliJsonContext.Default;
        switch (input.Kind)
        {
            case IpcCommandKind.AccessTokenIssue:
                // SECURITY INVARIANT: INV-SECRETS-ISOLATED. The one-time value goes only to
                // stdout, once, as plain text or as part of the original JSON response.
                var issued = JsonSerializer.Deserialize(payload, json.IssuedToken) ?? throw new JsonException();
                var token = issued.Token;
                if (token.Id == Guid.Empty || !Enum.IsDefined(token.Permission) || !IsSingleLine(token.Label) ||
                    !IsSingleLine(issued.PlaintextSecret)) throw new JsonException();
                if (input.Json)
                {
                    stdout.WriteLine(payload);
                    stderr.WriteLine(StoreWarning);
                    return 0;
                }
                stdout.WriteLine($"{token.Id:D}  {token.Label}  {token.Permission}  created {token.CreatedAtUtc:O}  " +
                    $"expires {token.ExpiresAtUtc?.ToString("O") ?? "never"}");
                stdout.WriteLine(issued.PlaintextSecret);
                stdout.WriteLine(StoreWarning);
                return 0;
            case IpcCommandKind.UiIssueLoginNonce:
                var login = JsonSerializer.Deserialize(payload, json.LoginNonce) ?? throw new JsonException();
                if (login.Nonce.Length == 0 || !login.Nonce.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))
                    throw new JsonException();
                var url = $"https://switchboard.localhost:{input.Port}/#nonce={login.Nonce}";
                stdout.WriteLine(input.Json ? payload : url);
                if (!input.Json && !input.NoOpen && ReferenceEquals(stdout, Console.Out) && !Console.IsOutputRedirected)
                    return await OpenAsync(url, stderr, ct);
                return 0;
            case IpcCommandKind.EngineGetStatus when !input.Json:
                var status = JsonSerializer.Deserialize(payload, json.NetworkStatusDto) ?? throw new JsonException();
                if (!IsSingleLine(status.EnginePhase) || !IsSingleLine(status.GuardPhase) ||
                    !IsSingleLine(status.HealthPhase) || !IsSingleLine(status.RecoveryPhase) ||
                    !Enum.IsDefined(status.RecoveryMode)) throw new JsonException();
                stdout.WriteLine($"Engine {status.EnginePhase}  active revision {status.ActiveRevision}  guard {status.GuardPhase}  " +
                    $"health {status.HealthPhase}  recovery {status.RecoveryMode} {status.RecoveryPhase}" +
                    (status.CircuitTripped ? "  circuit tripped" : ""));
                return 0;
            default:
                var value = JsonSerializer.Deserialize(payload, json.JsonElement);
                if (value.ValueKind is not (JsonValueKind.Object or JsonValueKind.Array or JsonValueKind.Number))
                    throw new JsonException();
                if (input.Json || input.Kind == IpcCommandKind.ConfigExport) stdout.WriteLine(payload);
                else if (value.ValueKind == JsonValueKind.Object && !value.EnumerateObject().Any()) stdout.WriteLine("OK");
                else
                {
                    var pretty = new CliJsonContext(new JsonSerializerOptions(json.Options) { WriteIndented = true });
                    stdout.WriteLine(JsonSerializer.Serialize(value, pretty.JsonElement));
                }
                return 0;
        }
    }

    private static async Task<int> OpenAsync(string url, TextWriter stderr, CancellationToken ct)
    {
        // Never use a shell or forward the launcher's diagnostics (which can contain the URL).
        var start = new ProcessStartInfo("/usr/bin/open")
        {
            UseShellExecute = false,
            RedirectStandardError = true,
            RedirectStandardOutput = true,
            ArgumentList = { url },
        };
        try
        {
            using var process = Process.Start(start);
            if (process is not null)
            {
                await Task.WhenAll(process.StandardError.BaseStream.CopyToAsync(Stream.Null, ct),
                    process.StandardOutput.BaseStream.CopyToAsync(Stream.Null, ct), process.WaitForExitAsync(ct));
                if (process.ExitCode == 0) return 0;
            }
        }
        catch (Exception e) when (e is Win32Exception or IOException or InvalidOperationException) { }
        stderr.WriteLine("Could not open the browser. Open the printed URL.");
        return 1;
    }
}
