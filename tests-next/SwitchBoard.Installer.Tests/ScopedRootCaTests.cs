using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SwitchBoard.Installer.Tls;
using SwitchBoard.Kernel;

namespace SwitchBoard.Installer.Tests;

internal sealed class FixedTimeProvider : TimeProvider
{
    public override DateTimeOffset GetUtcNow() => new(2026, 10, 14, 12, 0, 0, TimeSpan.Zero);
    public override long GetTimestamp() => 0;
}

// SECURITY INVARIANT: INV-TLS-NAME-CONSTRAINED
public sealed class ScopedRootCaTests
{
    private const string Host = "switchboard.localhost";
    private const string ServerAuth = "1.3.6.1.5.5.7.3.1";
    private static readonly FixedTimeProvider Clock = new();
    private static readonly DateTimeOffset Now = Clock.GetUtcNow();

    [Fact]
    public void RootAllowsOnlyTheExactDashboardNameAndCannotDelegate()
    {
        using var pair = ScopedRootCaGenerator.Generate(Clock);
        var root = pair.CaCertificate;
        CheckUsage(root, true, X509KeyUsageFlags.KeyCertSign);
        var extension = root.Extensions["2.5.29.30"];
        Assert.NotNull(extension);
        Assert.True(extension.Critical);

        var reader = new AsnReader(extension.RawData, AsnEncodingRules.DER);
        var constraints = reader.ReadSequence();
        reader.ThrowIfNotEmpty();
        var permitted = constraints.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true));
        var excluded = constraints.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 1, true));
        constraints.ThrowIfNotEmpty();
        Assert.Equal(Host, ReadDns(permitted));
        permitted.ThrowIfNotEmpty();
        Assert.Equal("." + Host, ReadDns(excluded));
        foreach (var size in new[] { 8, 32 })
        {
            var subtree = excluded.ReadSequence();
            Assert.Equal(new byte[size], subtree.ReadOctetString(new Asn1Tag(TagClass.ContextSpecific, 7)));
            subtree.ThrowIfNotEmpty();
        }

        excluded.ThrowIfNotEmpty();

        static string ReadDns(AsnReader list)
        {
            var subtree = list.ReadSequence();
            var dns = subtree.ReadCharacterString(UniversalTagNumber.IA5String, new Asn1Tag(TagClass.ContextSpecific, 2));
            subtree.ThrowIfNotEmpty();
            return dns;
        }
    }

    [Fact]
    public void LeafHasExactlyOneDnsNameAndIsValidOnlyDuringItsLifetime()
    {
        using var pair = ScopedRootCaGenerator.Generate(Clock);
        var leaf = pair.LeafCertificate;
        CheckUsage(leaf, false, X509KeyUsageFlags.DigitalSignature);
        var san = Assert.IsType<X509SubjectAlternativeNameExtension>(leaf.Extensions["2.5.29.17"]);
        Assert.Equal(Host, Assert.Single(san.EnumerateDnsNames()));
        Assert.Empty(san.EnumerateIPAddresses());
        var expected = new SubjectAlternativeNameBuilder();
        expected.AddDnsName(Host);
        Assert.Equal(expected.Build().RawData, san.RawData);
        Assert.Equal(Now.UtcDateTime, leaf.NotBefore.ToUniversalTime());
        Assert.Equal(Now.AddDays(365).UtcDateTime, leaf.NotAfter.ToUniversalTime());
        Assert.True(ScopedRootCaGenerator.ValidateCertificateScope(pair.CaCertificate, leaf, Now).IsSuccess);
        Assert.IsType<SecurityViolationError>(ScopedRootCaGenerator.ValidateCertificateScope(
            pair.CaCertificate, leaf, Now.AddDays(365)).Error);
        Assert.True(BuildChain(pair.CaCertificate, leaf));
    }

    [Theory]
    [InlineData("sub.switchboard.localhost")]
    [InlineData("example.com")]
    [InlineData("127.0.0.1")]
    [InlineData("::1")]
    public void CorrectlySignedRogueSanFailsBothScopeAndChain(string name)
    {
        using var pair = ScopedRootCaGenerator.Generate(Clock);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var rogue = Issue(pair.CaCertificate, pair.CaKey, key, name);
        Assert.IsType<SecurityViolationError>(ScopedRootCaGenerator.ValidateCertificateScope(
            pair.CaCertificate, rogue, Now).Error);
        Assert.False(BuildChain(pair.CaCertificate, rogue));
    }

    [Fact]
    public void RogueIntermediateCannotIssueEvenForTheAllowedHost()
    {
        using var pair = ScopedRootCaGenerator.Generate(Clock);
        using var intermediateKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var intermediate = Issue(pair.CaCertificate, pair.CaKey, intermediateKey, Host, ca: true);
        using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var leaf = Issue(intermediate, intermediateKey, leafKey, Host);
        Assert.IsType<SecurityViolationError>(ScopedRootCaGenerator.ValidateCertificateScope(
            pair.CaCertificate, intermediate, Now).Error);
        Assert.IsType<SecurityViolationError>(ScopedRootCaGenerator.ValidateCertificateScope(
            pair.CaCertificate, leaf, Now).Error);
        // A path length limit counts intermediates, so the chain must terminate at a leaf below the rogue CA.
        Assert.False(BuildChain(pair.CaCertificate, leaf, intermediate));
    }

    private static void CheckUsage(X509Certificate2 certificate, bool ca, X509KeyUsageFlags flags)
    {
        var basic = Assert.IsType<X509BasicConstraintsExtension>(certificate.Extensions["2.5.29.19"]);
        Assert.True(basic.Critical);
        Assert.Equal(ca, basic.CertificateAuthority);
        Assert.Equal(ca, basic.HasPathLengthConstraint);
        Assert.Equal(0, basic.PathLengthConstraint);
        var usage = Assert.IsType<X509KeyUsageExtension>(certificate.Extensions["2.5.29.15"]);
        Assert.True(usage.Critical);
        Assert.Equal(flags, usage.KeyUsages);
        var eku = Assert.IsType<X509EnhancedKeyUsageExtension>(certificate.Extensions["2.5.29.37"]);
        Assert.Equal(ServerAuth, Assert.Single(eku.EnhancedKeyUsages.Cast<Oid>()).Value);
    }

    private static X509Certificate2 Issue(X509Certificate2 issuer, ECDsa issuerKey, ECDsa key, string name, bool ca = false)
    {
        // Keep the subject, lifetime, curve and signing algorithm identical to a legitimate leaf.
        var request = new CertificateRequest("CN=" + Host, key, HashAlgorithmName.SHA384);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(ca, ca, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            ca ? X509KeyUsageFlags.KeyCertSign : X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(ServerAuth)], false));
        var names = new SubjectAlternativeNameBuilder();
        if (IPAddress.TryParse(name, out var ip))
        {
            names.AddIpAddress(ip);
        }
        else
        {
            names.AddDnsName(name);
        }

        request.CertificateExtensions.Add(names.Build());
        return request.Create(issuer.SubjectName, X509SignatureGenerator.CreateForECDsa(issuerKey),
            Now, Now.AddDays(365), RandomNumberGenerator.GetBytes(16));
    }

    private static bool BuildChain(X509Certificate2 root, X509Certificate2 leaf, X509Certificate2? intermediate = null)
    {
        using var chain = new X509Chain();
        var policy = chain.ChainPolicy;
        policy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        policy.CustomTrustStore.Add(root);
        policy.VerificationTime = Now.AddHours(1).UtcDateTime;
        policy.RevocationMode = X509RevocationMode.NoCheck;
        policy.DisableCertificateDownloads = true;
        policy.ApplicationPolicy.Add(new Oid(ServerAuth));
        if (intermediate is not null)
        {
            policy.ExtraStore.Add(intermediate);
        }

        return chain.Build(leaf);
    }
}
