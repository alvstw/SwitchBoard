using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.Json;
using SwitchBoard.Machine.Contracts.Tampering;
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

    internal static string DoctorReport(DoctorReportDto report, bool json)
    {
        if (json)
        {
            return JsonSerializer.Serialize(report, CliJsonContext.Default.DoctorReportDto);
        }

        var lines = new StringBuilder();
        foreach (var check in report.Checks)
        {
            var tag = check.Status switch
            {
                "Pass" => "[PASS]",
                "Warn" => "[WARN]",
                _ => "[FAIL]",
            };
            lines.Append(tag)
                .Append(' ')
                .Append(check.Name.PadRight(10))
                .Append(' ')
                .AppendLine(check.Detail);
        }

        lines.Append(report.Healthy ? "Overall: healthy" : "Overall: unhealthy");
        return lines.ToString();
    }

    internal static string UpdateDownloadResult(UpdateDownloadResultDto result, bool json)
    {
        if (json)
        {
            return JsonSerializer.Serialize(result, CliJsonContext.Default.UpdateDownloadResultDto);
        }

        var sizeMiB = (result.ZipSizeBytes / (1024.0 * 1024.0)).ToString("F2", CultureInfo.InvariantCulture);
        var lines = new StringBuilder();
        lines.AppendLine($"Verified SwitchBoard {result.Version} ({result.Channel}, {result.RuntimeIdentifier})");
        lines.AppendLine($"Archive: {result.FilePath} ({sizeMiB} MiB)");
        lines.AppendLine($"SHA-256: {result.ZipSha256Hex}");
        if (!string.IsNullOrWhiteSpace(result.ReleaseNotesSummary))
        {
            lines.AppendLine($"Notes: {result.ReleaseNotesSummary}");
        }

        lines.Append($"Next: {result.UpgradeCommand}");
        return lines.ToString();
    }

    internal static string TamperingReview(MachineTamperingDto scan)
    {
        var lines = new StringBuilder();
        lines.AppendLine($"Observed tampering inventory digest: {scan.ObservedInventoryDigest}");
        var truncated = false;
        foreach (var set in scan.Sets)
        {
            var changeSummary = set.Changes.Count > 0 ? $" ({set.Changes.Count} change(s))" : "";
            lines.Append("  ")
                .Append(set.Set.ToString().PadRight(20))
                .Append(' ')
                .Append(set.ObservedMemberCount.ToString(CultureInfo.InvariantCulture).PadLeft(4))
                .Append(" member(s)  ")
                .Append(set.State)
                .AppendLine(changeSummary);
            for (var i = 0; i < Math.Min(set.Changes.Count, 5); i++)
            {
                var change = set.Changes[i];
                var marker = change.Kind switch
                {
                    MemberChangeKind.Added => "+",
                    MemberChangeKind.Removed => "-",
                    _ => "~",
                };
                var label = IsSingleLine(change.Identity) ? change.Identity : "(non-printable identity)";
                lines.Append("    ").Append(marker).Append(' ').AppendLine(label);
            }

            if (set.Changes.Count > 5)
            {
                truncated = true;
                lines.Append("    ... ").Append(set.Changes.Count - 5).AppendLine(" more change(s)");
            }
        }

        if (truncated)
        {
            lines.AppendLine("Run 'switchboard machine tampering show' to inspect every change before approving.");
        }

        return lines.ToString().TrimEnd();
    }

    internal static async Task<int> WriteAsync(CliArguments input, string payload, TextWriter stdout,
        TextWriter stderr, CancellationToken ct,
        Func<string, TextWriter, CancellationToken, Task<int>>? browserOpener = null,
        Func<TextWriter, bool>? isInteractive = null)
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
                var interactive = isInteractive?.Invoke(stdout) ?? (ReferenceEquals(stdout, Console.Out) && !Console.IsOutputRedirected);
                if (!input.Json && !input.NoOpen && interactive)
                    return await (browserOpener ?? OpenAsync)(url, stderr, ct);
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
