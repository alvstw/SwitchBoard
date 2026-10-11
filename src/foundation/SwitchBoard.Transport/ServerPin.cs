using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace SwitchBoard.Transport;

/// <summary>
/// The one key a client accepts a server by: the SHA-256 of the server's public key as its certificate states
/// it. It is written the way <c>curl --pinnedpubkey</c> takes it, so that a person's script and SwitchBoard's
/// own programs bind to the same thing in the same words.
/// </summary>
public readonly record struct ServerPin
{
    private const string Prefix = "sha256//";

    private readonly string? _digest;

    private ServerPin(string digest) => _digest = digest;

    /// <summary>The pin of the key a certificate carries.</summary>
    public static ServerPin Of(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return new ServerPin(Convert.ToBase64String(SHA256.HashData(certificate.PublicKey.ExportSubjectPublicKeyInfo())));
    }

    /// <summary>Whether a certificate carries the pinned key. A pin that was never set matches nothing.</summary>
    public bool Matches(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return _digest is not null
            && CryptographicOperations.FixedTimeEquals(Convert.FromBase64String(_digest), SHA256.HashData(certificate.PublicKey.ExportSubjectPublicKeyInfo()));
    }

    // SECURITY INVARIANT: a client of the daemon's accepts the daemon by its key and by nothing else. Not by a
    // name, not by an authority, not by what this Mac's trust store says, and not by a date: a process that
    // took the daemon's port can present anything but that key, and is never sent a token. The errors the
    // system found are ignored on purpose, because a certificate that signs for itself always has one, and
    // none of them is what this decides by.
    /// <summary>What a client hands its connection so that it accepts only the server with this pin.</summary>
    public RemoteCertificateValidationCallback Accepts()
    {
        var pin = this;
        return (_, certificate, _, _) => certificate switch
        {
            X509Certificate2 presented => pin.Matches(presented),
            not null => MatchesCopyOf(pin, certificate),
            null => false,
        };
    }

    private static bool MatchesCopyOf(ServerPin pin, X509Certificate certificate)
    {
        using var presented = X509CertificateLoader.LoadCertificate(certificate.GetRawCertData());
        return pin.Matches(presented);
    }

    public override string ToString() => _digest is null ? "no pin" : Prefix + _digest;
}
