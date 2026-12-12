using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SwitchBoard.Installer.Layout;
using SwitchBoard.Kernel;

namespace SwitchBoard.Installer.Tls;

public sealed record CaTrustRecord(int SchemaVersion, string CaSha256Hex, string Policy, string PolicyString,
    bool InstalledToSystemTrust, DateTimeOffset InstalledAtUtc);

// Keep keys separate. Joining a key to an X509Certificate2 can create a temporary keychain on macOS.
public sealed class ScopedCertificates(X509Certificate2 caCertificate, ECDsa caKey,
    X509Certificate2 leafCertificate, ECDsa leafKey) : IDisposable
{
    public X509Certificate2 CaCertificate { get; } = caCertificate;
    public ECDsa CaKey { get; } = caKey;
    public X509Certificate2 LeafCertificate { get; } = leafCertificate;
    public ECDsa LeafKey { get; } = leafKey;

    public void Dispose()
    {
        LeafCertificate.Dispose();
        LeafKey.Dispose();
        CaCertificate.Dispose();
        CaKey.Dispose();
    }
}

public static class ScopedRootCaGenerator
{
    private const string Host = InstallerLayout.DashboardHost;
    private const string CaSubject = "CN=SwitchBoard Local Root CA";
    private const string ServerAuth = "1.3.6.1.5.5.7.3.1";

    public static ScopedCertificates Generate(TimeProvider clock)
    {
        var now = clock.GetUtcNow();
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        try
        {
            var request = Request(key, ca: true);
            var ca = request.Create(request.SubjectName, X509SignatureGenerator.CreateForECDsa(key),
                now, now.AddYears(10), RandomNumberGenerator.GetBytes(16));
            try
            {
                return IssueLeaf(ca, key, now);
            }
            catch
            {
                ca.Dispose();
                throw;
            }
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    internal static ScopedCertificates IssueLeaf(X509Certificate2 ca, ECDsa key, DateTimeOffset now)
    {
        var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        try
        {
            var leaf = Request(leafKey, ca: false).Create(ca.SubjectName, X509SignatureGenerator.CreateForECDsa(key),
                now, now.AddDays(365), RandomNumberGenerator.GetBytes(16));
            return new(ca, key, leaf, leafKey);
        }
        catch
        {
            leafKey.Dispose();
            throw;
        }
    }

    private static CertificateRequest Request(ECDsa key, bool ca)
    {
        var request = new CertificateRequest(ca ? CaSubject : $"CN={Host}", key, HashAlgorithmName.SHA384);
        foreach (var extension in Extensions(ca))
        {
            request.CertificateExtensions.Add(extension);
        }

        return request;
    }

    private static X509Extension[] Extensions(bool ca)
    {
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(Host);
        return
        [
            new X509BasicConstraintsExtension(ca, ca, 0, critical: true),
            new X509KeyUsageExtension(ca ? X509KeyUsageFlags.KeyCertSign : X509KeyUsageFlags.DigitalSignature, critical: true),
            new X509EnhancedKeyUsageExtension([new Oid(ServerAuth)], critical: false),
            ca ? new X509Extension("2.5.29.30", Constraints(), critical: true) : names.Build(),
        ];
    }

    // SECURITY INVARIANT: INV-TLS-NAME-CONSTRAINED
    // Implicit tags replace the SEQUENCE OF tag. Only the individual GeneralSubtree values get a SEQUENCE.
    private static byte[] Constraints()
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
            {
                Dns(Host);
            }

            using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1, true)))
            {
                Dns("." + Host);
                Ip(8);
                Ip(32);
            }
        }

        return writer.Encode();

        void Dns(string name)
        {
            using var subtree = writer.PushSequence();
            writer.WriteCharacterString(UniversalTagNumber.IA5String, name, new Asn1Tag(TagClass.ContextSpecific, 2));
        }

        void Ip(int length)
        {
            using var subtree = writer.PushSequence();
            writer.WriteOctetString(new byte[length], new Asn1Tag(TagClass.ContextSpecific, 7));
        }
    }

    public static UnitResult ValidateCertificateScope(X509Certificate2 caCert, X509Certificate2 leafCert, DateTimeOffset nowUtc)
    {
        try
        {
            using var issuer = caCert.GetECDsaPublicKey();
            using var leaf = leafCert.GetECDsaPublicKey();
            if (issuer is not null && leaf is not null &&
                issuer.ExportParameters(false).Curve.Oid.Value == ECCurve.NamedCurves.nistP384.Oid.Value &&
                leaf.ExportParameters(false).Curve.Oid.Value is "1.2.840.10045.3.1.7" or "1.3.132.0.34" &&
                !Matches(leafCert, issuer) && caCert.Subject == CaSubject && leafCert.Subject == $"CN={Host}" &&
                caCert.IssuerName.RawData.AsSpan().SequenceEqual(caCert.SubjectName.RawData) &&
                leafCert.IssuerName.RawData.AsSpan().SequenceEqual(caCert.SubjectName.RawData) &&
                leafCert.NotBefore >= caCert.NotBefore && leafCert.NotAfter <= caCert.NotAfter &&
                Valid(caCert, true, nowUtc, issuer) && Valid(leafCert, false, nowUtc, issuer))
            {
                return UnitResult.Success();
            }
        }
        catch (Exception e) when (e is CryptographicException or ArgumentException or AsnContentException)
        {
            return new SecurityViolationError("Malformed SwitchBoard TLS certificate.");
        }

        return new SecurityViolationError("SwitchBoard TLS certificate scope, key, signature or lifetime is invalid.");
    }

    internal static bool Matches(X509Certificate2 certificate, ECDsa key) =>
        certificate.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(key.ExportSubjectPublicKeyInfo());

    private static bool Valid(X509Certificate2 certificate, bool ca, DateTimeOffset now, ECDsa issuer)
    {
        var start = certificate.NotBefore.ToUniversalTime();
        var end = certificate.NotAfter.ToUniversalTime();
        if (now.UtcDateTime < start || now.UtcDateTime >= end || end != (ca ? start.AddYears(10) : start.AddDays(365)))
        {
            return false;
        }

        // Byte-exact DER equality disallows extra names, usages, subtrees, duplicate OIDs and altered criticality.
        var expected = Extensions(ca);
        if (certificate.Extensions.Count != expected.Length ||
            expected.Any(e => certificate.Extensions[e.Oid!.Value!] is not { } actual ||
                actual.Critical != e.Critical || !actual.RawData.AsSpan().SequenceEqual(e.RawData)))
        {
            return false;
        }

        using var attached = certificate.GetECDsaPrivateKey();
        if (certificate.HasPrivateKey && (attached is null || !Matches(certificate, attached)))
        {
            return false;
        }

        var reader = new AsnReader(certificate.RawData, AsnEncodingRules.DER);
        var sequence = reader.ReadSequence();
        reader.ThrowIfNotEmpty();
        var signed = sequence.ReadEncodedValue();
        var algorithm = sequence.ReadSequence();
        var oid = algorithm.ReadObjectIdentifier();
        algorithm.ThrowIfNotEmpty();
        var signature = sequence.ReadBitString(out var padding);
        sequence.ThrowIfNotEmpty();
        return oid == "1.2.840.10045.4.3.3" && padding == 0 &&
            issuer.VerifyData(signed.Span, signature, HashAlgorithmName.SHA384, DSASignatureFormat.Rfc3279DerSequence);
    }
}
