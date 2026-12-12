using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SwitchBoard.Installer.Tls;

namespace SwitchBoard.Cli.Tests;

public sealed class UserCaTrustTests
{
    private const string Home = "/Users/Test User";
    private const string Keychain = Home + "/Library/Keychains/login.keychain-db";
    private const string Host = "switchboard.localhost";
    private const string PublicCa = "/Library/Application Support/SwitchBoard/tls/public/ca.pem";
    private const string SubjectDump = "Number of trusted certs = 1\nCert 0: SwitchBoard Local Root CA\n";
    private static readonly TestClock Clock = new();
    private static readonly SecurityReply EmptyTrust = new(1, "", "SecTrustSettingsCopyCertificates: No Trust Settings were found.");

    [Theory]
    [InlineData("trust-ca")]
    [InlineData("untrust-ca")]
    public async Task LocalCommandsAcceptOnlyGlobalOptionsAndRefuseRoot(string action)
    {
        using var directory = new CliDirectory();
        var app = new SwitchBoardCliApp(null, Clock, new(Unexpected, () => 0, null));
        Assert.Contains("  " + action, (await CliResult.RunAsync(app, "--help")).Success());
        Assert.Contains("  " + action, (await CliResult.RunAsync(app, action, "-h")).Success());
        foreach (var extra in new[] { "ca.pem", "--no-open", "--apply", "--unknown", "--sandbox-root" })
            Assert.Equal(2, (await CliResult.RunAsync(app, action, extra)).ExitCode);
        (await CliResult.RunAsync(app, "--json", action, "--sandbox-root", directory.Root))
            .AssertFailure(1, $"Run switchboard {action} as your normal macOS desktop user, not with sudo.");
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("relative")]
    [InlineData("/Users/bad\nname")]
    [InlineData("/Users/user/../other")]
    [InlineData("/")]
    public async Task InvalidHomeIsRejectedBeforeReadingTheCa(string? home)
    {
        var app = new SwitchBoardCliApp(null, Clock, new(Unexpected, () => 501, home));
        (await CliResult.RunAsync(app, "trust-ca")).AssertFailure(1, "Set HOME to the absolute path of your macOS home directory.");
    }

    [Fact]
    public void SecurityUsesFixedExecutableMinimalEnvironmentAndNoShellOrInteractiveStdin()
    {
        var start = SecurityTool.StartInfo(Home, ["find-certificate", "-a", "-Z", Keychain]);
        Assert.Equal("/usr/bin/security", start.FileName);
        Assert.False(start.UseShellExecute);
        Assert.True(start.RedirectStandardInput && start.RedirectStandardOutput && start.RedirectStandardError);
        Assert.Equal(2, start.Environment.Count);
        Assert.Equal("/usr/bin:/bin:/usr/sbin:/sbin", start.Environment["PATH"]);
        Assert.Equal(Home, start.Environment["HOME"]);
        Assert.Equal(["find-certificate", "-a", "-Z", Keychain], start.ArgumentList);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task InstallsOnlyUserSslTrustAndReadsBackBothStores(bool subjectOnly)
    {
        using var fixture = new Fixture();
        var result = await fixture.RunAsync("trust-ca", [new(0), fixture.Listing,
            new(0, subjectOnly ? SubjectDump : fixture.Hash.ToUpperInvariant())]);
        var json = result.Json();
        Assert.Equal("trust-ca", json.GetProperty("action").GetString());
        Assert.Equal(Host, json.GetProperty("host").GetString());
        Assert.Equal(fixture.Hash, json.GetProperty("caSha256Hex").GetString());
        Assert.Equal(Keychain, json.GetProperty("keychainPath").GetString());
        Assert.True(json.GetProperty("trusted").GetBoolean());
        Assert.Collection(fixture.Calls,
            args => Assert.Equal(["add-trusted-cert", "-r", "trustRoot", "-p", "ssl", "-s", Host,
                "-k", Keychain, fixture.Path], args),
            args => Assert.Equal(["find-certificate", "-a", "-Z", Keychain], args),
            args => Assert.Equal(["dump-trust-settings"], args));
    }

    [Theory]
    [InlineData("leaf")]
    [InlineData("missing")]
    [InlineData("noncritical")]
    [InlineData("wrong-host")]
    [InlineData("path-length")]
    [InlineData("bad-signature")]
    [InlineData("malformed")]
    [InlineData("multiple")]
    [InlineData("private")]
    [InlineData("oversized")]
    [InlineData("symlink")]
    [InlineData("directory-link")]
    [InlineData("directory")]
    public async Task UnsafeInputNeverReachesSecurity(string kind)
    {
        using var fixture = new Fixture();
        var path = fixture.Path;
        var pem = File.ReadAllText(path);
        switch (kind)
        {
            case "symlink":
                File.Move(path, path + ".real");
                File.CreateSymbolicLink(path, path + ".real");
                break;
            case "directory-link":
                var parent = Path.GetDirectoryName(path)!;
                Directory.Move(parent, parent + ".real");
                Directory.CreateSymbolicLink(parent, parent + ".real");
                break;
            case "directory":
                File.Delete(path);
                Directory.CreateDirectory(path);
                break;
            case "malformed": File.WriteAllText(path, "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"); break;
            case "multiple": File.WriteAllText(path, pem + "\n" + pem); break;
            case "private": File.AppendAllText(path, "\n-----BEGIN PRIVATE KEY-----"); break;
            case "oversized": File.WriteAllText(path, pem.PadRight(16_385)); break;
            default: File.WriteAllText(path, InvalidCertificate(kind, pem)); break;
        }
        foreach (var action in new[] { "trust-ca", "untrust-ca" })
        {
            var result = await fixture.RunAsync(action, []);
            Assert.Equal(1, result.ExitCode);
            Assert.Empty(result.Output);
            Assert.DoesNotContain("PRIVATE KEY", result.Error);
            Assert.Empty(fixture.Calls);
        }
    }

    [Theory]
    [InlineData("denied")]
    [InlineData("timeout")]
    [InlineData("missing-cert")]
    [InlineData("missing-trust")]
    public async Task FailedAddCleansUpByExactFingerprintAndReturnsAnActionableError(string failure)
    {
        using var fixture = new Fixture();
        SecurityReply[] add = failure switch
        {
            "denied" => [new(1, "", "private diagnostic")],
            "timeout" => [new(-1)],
            "missing-cert" => [new(0), new(0, $"SHA-256 hash: {new string('0', 64)}")],
            _ => [new(0), fixture.Listing, EmptyTrust],
        };
        var result = await fixture.RunAsync("trust-ca", [.. add, new(1), EmptyTrust, fixture.Listing, new(0), new(0)]);
        Assert.Equal(1, result.ExitCode);
        Assert.Empty(result.Output);
        Assert.Contains("approve the prompt", result.Error);
        Assert.DoesNotContain("private diagnostic", result.Error);
        Assert.Equal(["remove-trusted-cert", fixture.Path], fixture.Calls[^5]);
        Assert.Equal(["delete-certificate", "-Z", fixture.Hash, Keychain], fixture.Calls[^2]);
        Assert.Equal(["find-certificate", "-a", "-Z", Keychain], fixture.Calls[^1]);
    }

    [Fact]
    public async Task FailedCleanupDirectsUserToUntrust()
    {
        using var fixture = new Fixture();
        var result = await fixture.RunAsync("trust-ca", [new(1), new(1), new(0, SubjectDump)]);
        Assert.Equal(1, result.ExitCode);
        Assert.Contains("Cleanup unconfirmed", result.Error);
        Assert.Contains("switchboard untrust-ca", result.Error);
    }

    [Fact]
    public async Task ExpiredCaCanBeRemovedButCannotGainTrust()
    {
        using var fixture = new Fixture();
        using var expired = ScopedRootCaGenerator.Generate(new OldClock());
        File.WriteAllText(fixture.Path, expired.CaCertificate.ExportCertificatePem());
        Assert.Equal(1, (await fixture.RunAsync("trust-ca", [])).ExitCode);
        var removal = await fixture.RunAsync("untrust-ca",
            [new(0), new(0, "Number of trusted certs = 1\nCert 0: Another CA\n"), new(0)]);
        Assert.False(removal.Json().GetProperty("trusted").GetBoolean());
    }

    private sealed class OldClock : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => Clock.GetUtcNow().AddYears(-11);
    }

    [Fact]
    public async Task RemovesOnlyTheExactCertificateAndVerifiesAbsence()
    {
        using var fixture = new Fixture();
        var result = await fixture.RunAsync("untrust-ca", [new(0), EmptyTrust, fixture.Listing, new(0),
            new(0, $"SHA-256 hash: {new string('a', 64)}\n")]);
        Assert.False(result.Json().GetProperty("trusted").GetBoolean());
        Assert.Equal("untrust-ca", result.Json().GetProperty("action").GetString());
        Assert.Collection(fixture.Calls,
            args => Assert.Equal(["remove-trusted-cert", fixture.Path], args),
            args => Assert.Equal(["dump-trust-settings"], args),
            args => Assert.Equal(["find-certificate", "-a", "-Z", Keychain], args),
            args => Assert.Equal(["delete-certificate", "-Z", fixture.Hash, Keychain], args),
            args => Assert.Equal(["find-certificate", "-a", "-Z", Keychain], args));
    }

    [Fact]
    public async Task AlreadyAbsentIsSafeAndReportsTheFingerprintInHumanOutput()
    {
        using var fixture = new Fixture();
        var result = await fixture.RunAsync("untrust-ca", [new(1), new(0, "Number of trusted certs = 0"), new(0)], json: false);
        Assert.Contains($"SSL trust for {Host} removed in {Keychain}", result.Success());
        Assert.Contains(fixture.Hash, result.Output);
        Assert.DoesNotContain(fixture.Calls, args => args[0] == "delete-certificate");
    }

    [Theory]
    [InlineData("subject")]
    [InlineData("hash")]
    [InlineData("unknown")]
    [InlineData("truncated")]
    [InlineData("malformed-count")]
    [InlineData("listing-error")]
    [InlineData("partial-hash")]
    [InlineData("delete-error")]
    [InlineData("still-present")]
    public async Task UntrustRefusesResidualOrUnverifiableState(string problem)
    {
        using var fixture = new Fixture();
        SecurityReply[] replies = problem switch
        {
            "subject" => [new(0), new(0, SubjectDump)],
            "hash" => [new(0), new(0, "SHA-256 hash: " + fixture.Hash)],
            "unknown" => [new(0), new(1, "", "cannot inspect")],
            "truncated" => [new(0), new(0, "Number of trusted certs = 1\n")],
            "malformed-count" => [new(0), new(0, "Number of trusted certs = ???\n")],
            "listing-error" => [new(0), EmptyTrust, new(1)],
            "partial-hash" => [new(0), EmptyTrust, new(0, "SHA-256 hash: " + fixture.Hash + "A")],
            "delete-error" => [new(0), EmptyTrust, fixture.Listing, new(1), new(0)],
            _ => [new(0), EmptyTrust, fixture.Listing, new(0), fixture.Listing],
        };
        var result = await fixture.RunAsync("untrust-ca", replies);
        Assert.Equal(1, result.ExitCode);
        Assert.Empty(result.Output);
        Assert.NotEmpty(result.Error);
    }

    private static string InvalidCertificate(string kind, string pem)
    {
        using var ca = X509Certificate2.CreateFromPem(pem);
        if (kind == "bad-signature")
        {
            var der = ca.RawData;
            der[^1] ^= 1;
            return PemEncoding.WriteString("CERTIFICATE", der);
        }

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var request = new CertificateRequest(ca.SubjectName, key, HashAlgorithmName.SHA384);
        foreach (var extension in ca.Extensions)
        {
            if (extension.Oid!.Value == "2.5.29.30")
            {
                if (kind == "missing") continue;
                if (kind == "noncritical") extension.Critical = false;
                if (kind == "wrong-host")
                {
                    var bytes = extension.RawData;
                    bytes[bytes.AsSpan().IndexOf("switchboard.localhost"u8)] = (byte)'x';
                    request.CertificateExtensions.Add(new X509Extension(extension.Oid, bytes, true));
                    continue;
                }
            }
            if (extension.Oid.Value == "2.5.29.19" && kind is "leaf" or "path-length")
                request.CertificateExtensions.Add(new X509BasicConstraintsExtension(kind != "leaf", kind != "leaf", 1, true));
            else request.CertificateExtensions.Add(extension);
        }
        var now = Clock.GetUtcNow();
        using var certificate = request.Create(ca.SubjectName, X509SignatureGenerator.CreateForECDsa(key),
            now, now.AddYears(10), RandomNumberGenerator.GetBytes(16));
        return certificate.ExportCertificatePem();
    }

    private static Task<SecurityReply> Unexpected(string home, CancellationToken ct, params string[] args) =>
        throw new InvalidOperationException("Unexpected security command.");

    private sealed class Fixture : IDisposable
    {
        private readonly CliDirectory _directory = new();
        internal string Path => _directory.Root + PublicCa;
        internal string Hash { get; }
        internal SecurityReply Listing => new(0, $"SHA-256 hash: {Hash.ToUpperInvariant()}\nSHA-1 hash: unrelated\n");
        internal List<string[]> Calls { get; } = [];

        internal Fixture()
        {
            using var certificates = ScopedRootCaGenerator.Generate(Clock);
            Directory.CreateDirectory(System.IO.Path.GetDirectoryName(Path)!);
            File.WriteAllText(Path, certificates.CaCertificate.ExportCertificatePem());
            Hash = certificates.CaCertificate.GetCertHashString(HashAlgorithmName.SHA256).ToLowerInvariant();
        }

        internal async Task<CliResult> RunAsync(string action, SecurityReply[] replies, bool json = true)
        {
            var queue = new Queue<SecurityReply>(replies);
            var app = new SwitchBoardCliApp(null, Clock, new(Security, () => 501, Home));
            string[] args = ["--sandbox-root", _directory.Root, action];
            var result = await CliResult.RunAsync(app, json ? [.. args, "--json"] : args);
            Assert.Empty(queue);
            return result;

            Task<SecurityReply> Security(string home, CancellationToken ct, params string[] arguments)
            {
                Assert.Equal(Home, home);
                Assert.DoesNotContain("-d", arguments);
                Assert.DoesNotContain(arguments, arg => arg.Contains("System.keychain", StringComparison.OrdinalIgnoreCase));
                Calls.Add(arguments);
                return Task.FromResult(queue.Dequeue());
            }
        }

        public void Dispose() => _directory.Dispose();
    }
}
