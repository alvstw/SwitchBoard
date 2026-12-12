using System.Formats.Asn1;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SwitchBoard.Kernel;

namespace SwitchBoard.Cli;

internal sealed partial class UserKeychainTrustOperations(SecurityCommand security, Func<uint> getEffectiveUid, string? home)
{
    private const string PublicCa = "/Library/Application Support/SwitchBoard/tls/public/ca.pem";
    private const string Host = "switchboard.localhost";
    private const string Subject = "SwitchBoard Local Root CA";

    [LibraryImport("/usr/lib/libSystem.B.dylib", EntryPoint = "geteuid")]
    private static partial uint GetEffectiveUid();

    internal static UserKeychainTrustOperations ForCurrentUser() =>
        new(SecurityTool.RunAsync, GetEffectiveUid, Environment.GetEnvironmentVariable("HOME"));

    // SECURITY INVARIANT: INV-TLS-NAME-CONSTRAINED
    // Only the caller's login keychain and user trust domain, only SSL for the dashboard hostname.
    internal async Task<Result<UserCaTrustResultDto>> ApplyAsync(string action, string? sandboxRoot,
        TimeProvider clock, CancellationToken ct)
    {
        if (action is not ("trust-ca" or "untrust-ca")) return new InvalidValueError("Unknown CA action.");
        if (getEffectiveUid() == 0)
            return new ForbiddenError($"Run switchboard {action} as your normal macOS desktop user, not with sudo.");
        if (home is null || !CliOutput.IsSingleLine(home) || !Path.IsPathFullyQualified(home) ||
            Path.GetFullPath(home) != home || home == "/")
            return new InvalidValueError("Set HOME to the absolute path of your macOS home directory.");

        var path = sandboxRoot + PublicCa;
        var install = action == "trust-ca";
        var fingerprint = ReadFingerprint(path, install ? clock.GetUtcNow() : null);
        if (fingerprint.TryGetError(out var invalid)) return invalid;
        var keychain = Path.Combine(home, "Library", "Keychains", "login.keychain-db");
        var result = new UserCaTrustResultDto(action, Host, fingerprint.Value, keychain, install);
        ct.ThrowIfCancellationRequested();
        if (!install)
        {
            var removal = await RemoveAsync(home, path, result, ct);
            return removal.Map(() => result);
        }

        var add = await security(home, ct, "add-trusted-cert", "-r", "trustRoot", "-p", "ssl", "-s", Host,
            "-k", keychain, path);
        if (add.ExitCode == 0 && await InKeychainAsync(home, result, ct) == true &&
            await HasTrustAsync(home, result.CaSha256Hex, ct) == true)
            return result;

        // A cancelled prompt or failed readback can leave an inserted certificate. Give cleanup
        // its own bounded calls even if the original cancellation token has already fired.
        var cleanup = await RemoveAsync(home, path, result, CancellationToken.None);
        var reason = add.ExitCode == 0 ? "Could not verify user CA trust." : "Could not add user CA trust.";
        return new UnavailableError(reason + (cleanup.IsFailure
            ? " Cleanup unconfirmed. Run switchboard untrust-ca from your macOS desktop."
            : " Run switchboard trust-ca from your macOS desktop and approve the prompt."));
    }

    private async Task<UnitResult> RemoveAsync(string userHome, string path, UserCaTrustResultDto ca, CancellationToken ct)
    {
        var remove = await security(userHome, ct, "remove-trusted-cert", path);
        if (await HasTrustAsync(userHome, ca.CaSha256Hex, ct) != false)
            return new UnavailableError("Could not confirm user trust settings were removed. Retry switchboard untrust-ca.");

        var present = await InKeychainAsync(userHome, ca, ct);
        if (present == true)
        {
            var delete = await security(userHome, ct, "delete-certificate", "-Z", ca.CaSha256Hex, ca.KeychainPath);
            present = await InKeychainAsync(userHome, ca, ct);
            if (delete.ExitCode != 0) return new UnavailableError("Could not delete the CA from your login keychain.");
        }

        // A retry may find the trust setting already absent. Both stores must confirm absence.
        return present == false && remove.ExitCode is 0 or 1 ? UnitResult.Success()
            : new UnavailableError("CA removal unconfirmed. Check your login keychain and retry switchboard untrust-ca.");
    }

    private async Task<bool?> InKeychainAsync(string userHome, UserCaTrustResultDto ca, CancellationToken ct)
    {
        var listing = await security(userHome, ct, "find-certificate", "-a", "-Z", ca.KeychainPath);
        if (listing.ExitCode != 0) return null;
        const string prefix = "SHA-256 hash:";
        var seen = false;
        var found = false;
        foreach (var line in listing.Output.AsSpan().EnumerateLines())
        {
            if (!line.TrimStart().StartsWith("SHA-256", StringComparison.OrdinalIgnoreCase)) continue;
            if (!line.StartsWith(prefix, StringComparison.Ordinal)) return null;
            var hash = line[prefix.Length..].Trim();
            if (hash.Length != 64 || hash.ContainsAnyExcept("0123456789abcdefABCDEF")) return null;
            seen = true;
            found |= hash.Equals(ca.CaSha256Hex, StringComparison.OrdinalIgnoreCase);
        }
        return seen || listing.Output.Length == 0 ? found : null;
    }

    private async Task<bool?> HasTrustAsync(string userHome, string fingerprint, CancellationToken ct)
    {
        var dump = await security(userHome, ct, "dump-trust-settings");
        const StringComparison comparison = StringComparison.OrdinalIgnoreCase;
        var text = (dump.Output + "\n" + dump.Error).Trim();
        if (text.TrimEnd('.') is "No Trust Settings were found" or
            "SecTrustSettingsCopyCertificates: No Trust Settings were found" or
            "security: SecTrustSettingsCopyCertificates: No Trust Settings were found") return false;
        if (dump.ExitCode != 0) return null;

        const string header = "Number of trusted certs = ";
        int? expected = null;
        var seen = 0;
        var found = false;
        foreach (var line in text.AsSpan().EnumerateLines())
        {
            var value = line.Trim();
            if (value.StartsWith(header, StringComparison.Ordinal))
            {
                if (expected.HasValue || !int.TryParse(value[header.Length..], NumberStyles.None,
                    CultureInfo.InvariantCulture, out var count)) return null;
                expected = count;
                continue;
            }
            if (value.StartsWith("Cert ", comparison))
            {
                var colon = value.IndexOf(':');
                if (colon < 5 || !int.TryParse(value[5..colon], NumberStyles.None, CultureInfo.InvariantCulture,
                    out var index) || index != seen++) return null;
                value = value[(colon + 1)..].Trim();
                if (value.IsEmpty) return null;
            }
            if (value.Equals(Subject, comparison) || value.Equals("CN=" + Subject, comparison)) found = true;
            if (value.StartsWith("SHA-256 hash:", comparison)) value = value["SHA-256 hash:".Length..].Trim();
            if (value.Equals(fingerprint, comparison)) found = true;
        }
        if (expected.HasValue && expected != seen) return null;
        return found || expected.HasValue ? found : null;
    }

    private static Result<string> ReadFingerprint(string path, DateTimeOffset? verifyAt)
    {
        var invalid = new SecurityViolationError("Invalid SwitchBoard public CA. Ask an administrator to repair the installation.");
        try
        {
            var input = SafeTextFile.Read(path, "Public CA", 16_384);
            if (input.TryGetError(out var error)) return error;
            var pem = input.Value.AsSpan().Trim();
            if (pem.Contains("PRIVATE KEY", StringComparison.Ordinal) || !PemEncoding.TryFind(pem, out var fields) ||
                !pem[fields.Label].SequenceEqual("CERTIFICATE") || pem[fields.Location].Length != pem.Length)
                return invalid;

            using var ca = X509Certificate2.CreateFromPem(pem);
            // An expired CA must still be removable.
            if (verifyAt is { } now && (now.UtcDateTime < ca.NotBefore.ToUniversalTime() ||
                now.UtcDateTime >= ca.NotAfter.ToUniversalTime())) return invalid;
            if (ca.RawDataMemory.Length != fields.DecodedDataLength ||
                ca.Subject != "CN=" + Subject || !ca.SubjectName.RawData.AsSpan().SequenceEqual(ca.IssuerName.RawData) ||
                ca.Extensions.Count != 4 ||
                ca.Extensions["2.5.29.19"] is not X509BasicConstraintsExtension
                { Critical: true, CertificateAuthority: true, HasPathLengthConstraint: true, PathLengthConstraint: 0 } ||
                ca.Extensions["2.5.29.15"] is not X509KeyUsageExtension
                { Critical: true, KeyUsages: X509KeyUsageFlags.KeyCertSign } ||
                ca.Extensions["2.5.29.37"] is not X509EnhancedKeyUsageExtension
                { EnhancedKeyUsages: [{ Value: "1.3.6.1.5.5.7.3.1" }] } ||
                ca.Extensions["2.5.29.30"] is not { Critical: true } constraints ||
                !HasDashboardScope(constraints.RawData) || !SelfSigned(ca))
                return invalid;
            return Convert.ToHexStringLower(SHA256.HashData(ca.RawData));
        }
        catch (Exception e) when (e is CryptographicException or ArgumentException or AsnContentException or
            IOException or UnauthorizedAccessException)
        {
            return invalid;
        }
    }

    private static bool SelfSigned(X509Certificate2 ca)
    {
        using var key = ca.GetECDsaPublicKey();
        if (key is null || key.ExportParameters(false).Curve.Oid.Value != ECCurve.NamedCurves.nistP384.Oid.Value)
            return false;
        var reader = new AsnReader(ca.RawData, AsnEncodingRules.DER);
        var certificate = reader.ReadSequence();
        reader.ThrowIfNotEmpty();
        var data = certificate.ReadEncodedValue();
        var algorithm = certificate.ReadSequence();
        var oid = algorithm.ReadObjectIdentifier();
        algorithm.ThrowIfNotEmpty();
        var signature = certificate.ReadBitString(out var padding);
        certificate.ThrowIfNotEmpty();
        return oid == "1.2.840.10045.4.3.3" && padding == 0 &&
            key.VerifyData(data.Span, signature, HashAlgorithmName.SHA384, DSASignatureFormat.Rfc3279DerSequence);
    }

    private static bool HasDashboardScope(byte[] der)
    {
        var reader = new AsnReader(der, AsnEncodingRules.DER);
        var constraints = reader.ReadSequence();
        reader.ThrowIfNotEmpty();
        var permitted = constraints.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true));
        var excluded = constraints.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 1, true));
        constraints.ThrowIfNotEmpty();
        // Match the installer's exact permitted name and exclusions (subdomains, all IPv4 and IPv6).
        return Dns(permitted) == Host && !permitted.HasData && Dns(excluded) == "." + Host &&
            AllIp(excluded, 8) && AllIp(excluded, 32) && !excluded.HasData;

        static string Dns(AsnReader names)
        {
            var subtree = names.ReadSequence();
            var name = subtree.ReadCharacterString(UniversalTagNumber.IA5String, new Asn1Tag(TagClass.ContextSpecific, 2));
            subtree.ThrowIfNotEmpty();
            return name;
        }

        static bool AllIp(AsnReader names, int size)
        {
            var subtree = names.ReadSequence();
            var range = subtree.ReadOctetString(new Asn1Tag(TagClass.ContextSpecific, 7));
            return !subtree.HasData && range.Length == size && !range.AsSpan().ContainsAnyExcept((byte)0);
        }
    }
}
