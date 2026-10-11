using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace SwitchBoard.Transport;

/// <summary>
/// A key and the certificate that goes with it, as text. It is what the installer makes on the Mac for the
/// daemon and for the web gateway. The key never leaves the Mac it was made on and is in no release.
/// </summary>
/// <param name="CertificatePem">The certificate. Anyone may read it: it is what a client binds to.</param>
/// <param name="KeyPem">The private key. Whoever writes it to a file gives that file to one account's group.</param>
public sealed record TransportIdentity(string CertificatePem, string KeyPem)
{
    /// <summary>
    /// Makes a key and a certificate within a scope, holding from a little before <paramref name="now"/> for as
    /// long as the scope allows.
    /// </summary>
    public static TransportIdentity Make(CertificateScope scope, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(scope);

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={scope.Label}", key, HashAlgorithmName.SHA256);

        // SECURITY INVARIANT: a certificate of SwitchBoard's is a leaf, its key signs a handshake and nothing
        // else, and it is for serving and nothing else. The first two are marked critical: whoever reads the
        // certificate and does not understand them must refuse it.
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(certificateAuthority: false, hasPathLengthConstraint: false, pathLengthConstraint: 0, critical: true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(CertificateScope.ServerAuthentication)], critical: false));

        var names = new SubjectAlternativeNameBuilder();
        foreach (var name in scope.Names)
        {
            names.AddDnsName(name);
        }

        foreach (var address in scope.Addresses)
        {
            names.AddIpAddress(address);
        }

        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, critical: false));

        // Signed with its own key by hand, and never joined with it. The shorter way, which hands back the
        // certificate with its key attached, has the Mac put that key into a store it makes for the purpose:
        // a file in the temporary directory, for an instant, which for root is a directory everyone shares.
        // An identity is made as text and stays text until a program serves with it.
        var from = now - CertificateScope.Slack;
        Span<byte> serial = stackalloc byte[16];
        RandomNumberGenerator.Fill(serial);
        serial[0] &= 0x7F;
        using var certificate = request.Create(request.SubjectName, X509SignatureGenerator.CreateForECDsa(key), from, from + scope.Lifetime, serial);
        return new TransportIdentity(certificate.ExportCertificatePem(), key.ExportPkcs8PrivateKeyPem());
    }

    /// <summary>
    /// Whether the key is the certificate's own, found by comparing the two public keys. The pair is not
    /// joined to find out, because joining them is what makes the Mac keep the key in a store.
    /// </summary>
    public bool KeyIsTheCertificatesOwn()
    {
        try
        {
            using var certificate = Certificate();
            using var stated = certificate.GetECDsaPublicKey();
            using var held = ECDsa.Create();
            held.ImportFromPem(KeyPem);
            return stated is not null && stated.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(held.ExportSubjectPublicKeyInfo());
        }
        catch (Exception unreadable) when (unreadable is CryptographicException or ArgumentException)
        {
            return false;
        }
    }

    /// <summary>The certificate alone, with no key: what a client reads to know whom to accept.</summary>
    public X509Certificate2 Certificate() => X509Certificate2.CreateFromPem(CertificatePem);

    /// <summary>
    /// The certificate with its key, as a server presents it.
    /// </summary>
    /// <remarks>
    /// On a Mac the system's own cryptography will not serve with a key that was only read from text: it has
    /// to be handed over in the container the system imports keys from. So the pair is put through one, in
    /// memory. What the runtime then does is not in memory: it keeps the key in a store of the system's, a
    /// file in the temporary directory, until what is returned here is disposed of. <see cref="ServingKeyScratch"/>
    /// says where that file goes and what removes one that was left. Whoever serves disposes of this when it stops.
    /// </remarks>
    public X509Certificate2 ForServing()
    {
        using var read = X509Certificate2.CreateFromPem(CertificatePem, KeyPem);
        return X509CertificateLoader.LoadPkcs12(read.Export(X509ContentType.Pkcs12), password: null);
    }

    // SECURITY INVARIANT: the key is never in what the identity says of itself. A record prints every member,
    // and whatever prints an identity, a log line or a failed assertion, would otherwise print its key.
    /// <summary>Says that it is an identity, and nothing of what it holds.</summary>
    public override string ToString() => $"{nameof(TransportIdentity)} {{ the certificate, and its key, which is not shown }}";

    /// <summary>Reads an identity from the two files it is kept in.</summary>
    public static TransportIdentity Read(string certificatePath, string keyPath) =>
        new(File.ReadAllText(certificatePath), File.ReadAllText(keyPath));
}
