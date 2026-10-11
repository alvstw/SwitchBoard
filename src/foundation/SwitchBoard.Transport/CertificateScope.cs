using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace SwitchBoard.Transport;

/// <summary>
/// What a certificate of SwitchBoard's may be. Every one is the same kind of thing: a leaf that signs for
/// itself, with a key that may sign a handshake and do nothing else, for serving and for nothing else. What
/// differs is here: the names it answers to, and how long it may hold.
/// </summary>
/// <param name="Label">What the certificate calls itself. For a person reading it; nothing decides by it.</param>
/// <param name="Names">The host names it answers to, exactly these. No wildcard.</param>
/// <param name="Addresses">The addresses it answers to, exactly these.</param>
/// <param name="Lifetime">The longest it may hold, from the instant it was made.</param>
public sealed record CertificateScope(string Label, IReadOnlyList<string> Names, IReadOnlyList<IPAddress> Addresses, TimeSpan Lifetime)
{
    /// <summary>The one purpose a certificate of SwitchBoard's has: to say who a server is.</summary>
    public const string ServerAuthentication = "1.3.6.1.5.5.7.3.1";

    private const string EllipticCurveKey = "1.2.840.10045.2.1";
    private const string EcdsaWithSha256 = "1.2.840.10045.4.3.2";

    // The two kinds of name a certificate of ours answers to, as a certificate numbers them.
    private const int HostName = 2;
    private const int Address = 7;

    /// <summary>How far before the instant of making a certificate begins to hold, for clocks that disagree a little.</summary>
    public static readonly TimeSpan Slack = TimeSpan.FromMinutes(5);

    /// <summary>
    /// How long before a certificate runs out it is time to make another: what checks an installation warns
    /// from then, and what installs a release makes a new one from then.
    /// </summary>
    public static readonly TimeSpan RenewedWithin = TimeSpan.FromDays(30);

    // The extensions a certificate of ours has, and no others: a certificate that carries one more says
    // something this code has not read.
    private static readonly string[] Extensions =
    [
        "2.5.29.19", // basic constraints
        "2.5.29.15", // key usage
        "2.5.29.37", // extended key usage
        "2.5.29.17", // subject alternative name
        "2.5.29.14", // subject key identifier
    ];

    /// <summary>
    /// The daemon's. Nothing but SwitchBoard's own programs and a person's scripts hold it, and they hold it by
    /// its key. It is made again at every upgrade, so its length only has to outlast the time between two.
    /// </summary>
    public static CertificateScope Daemon { get; } = new(
        "SwitchBoard daemon",
        ["localhost"],
        [IPAddress.Loopback, IPAddress.IPv6Loopback],
        TimeSpan.FromDays(5 * 365));

    // SECURITY INVARIANT: the dashboard's certificate is the one a person's account is asked to trust, so it is
    // the narrowest thing that still works: one name of SwitchBoard's own, which nothing else serves, no
    // address, and a year. Whoever stole its key could pass for that one name on this Mac and for nothing else.
    /// <summary>The web gateway's, which a browser sees.</summary>
    public static CertificateScope Dashboard { get; } = new(
        "SwitchBoard dashboard",
        [DashboardName],
        [],
        TimeSpan.FromDays(365));

    /// <summary>The one name the dashboard is opened by. A name under <c>localhost</c> is loopback.</summary>
    public const string DashboardName = "switchboard.localhost";

    /// <summary>
    /// Everything about a certificate that is outside this scope, each in words. Empty when it is within it.
    /// </summary>
    /// <remarks>
    /// A certificate is read as an opponent's until this has passed: it is what stands between a file someone
    /// could have replaced and a person's trust settings, or a program's listener.
    /// </remarks>
    public IReadOnlyList<string> Violations(X509Certificate2 certificate, DateTimeOffset now)
    {
        var found = new List<string>(Wider(certificate));
        if (NotHolding(certificate, now) is { } lapse)
        {
            found.Add(lapse);
        }

        return found;
    }

    /// <summary>
    /// Says that a certificate does not hold at an instant, and from when to when it does. Nothing said: it holds.
    /// </summary>
    /// <remarks>
    /// Kept apart from <see cref="Wider"/> because the two are answered differently by a program that serves.
    /// A certificate wider than its scope is never served with. One that only ran out is: a clock can be wrong
    /// at start, and a client decides for itself what a date is worth to it.
    /// </remarks>
    public static string? NotHolding(X509Certificate2 certificate, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        var (notBefore, notAfter) = Holds(certificate);
        return now < notBefore || now > notAfter ? $"It does not hold now: it holds from {notBefore:u} to {notAfter:u}." : null;
    }

    /// <summary>
    /// Everything about a certificate that is wider than this scope, whatever the day is. Empty when nothing is.
    /// </summary>
    /// <remarks>
    /// It never throws for what a certificate holds: one that cannot be read through is outside the scope,
    /// and says so.
    /// </remarks>
    public IReadOnlyList<string> Wider(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        try
        {
            return Read(certificate);
        }
        catch (Exception unreadable) when (unreadable is CryptographicException or AsnContentException or InvalidOperationException or ArgumentException or FormatException or NotSupportedException)
        {
            return [$"It cannot be read through as a certificate of SwitchBoard's is: {unreadable.Message}"];
        }
    }

    private List<string> Read(X509Certificate2 certificate)
    {
        var found = new List<string>();

        if (certificate.Version != 3)
        {
            found.Add($"It is a version {certificate.Version} certificate, which cannot say what it may be used for.");
        }

        if (certificate.SignatureAlgorithm.Value != EcdsaWithSha256)
        {
            found.Add($"It says it is signed by {certificate.SignatureAlgorithm.Value ?? "nothing named"}, and a certificate of SwitchBoard's is signed by ECDSA with SHA-256.");
        }

        if (!certificate.SubjectName.RawData.AsSpan().SequenceEqual(certificate.IssuerName.RawData) || !SignedByItsOwnKey(certificate))
        {
            found.Add("It was not signed with its own key: something else vouches for it.");
        }

        if (!string.Equals(certificate.SubjectName.Name, $"CN={Label}", StringComparison.Ordinal))
        {
            found.Add($"It calls itself '{certificate.SubjectName.Name}', and this kind calls itself 'CN={Label}'.");
        }

        if (certificate.PublicKey.Oid.Value != EllipticCurveKey || CurveOf(certificate) is not { } curve || !IsP256(curve))
        {
            found.Add("Its key is not an elliptic curve key on P-256.");
        }

        var carried = certificate.Extensions.Select(extension => extension.Oid?.Value ?? "?").ToList();
        var unknown = carried.Where(oid => !Extensions.Contains(oid)).Distinct(StringComparer.Ordinal).ToList();
        if (unknown.Count > 0)
        {
            found.Add($"It carries what a certificate of SwitchBoard's does not: {string.Join(", ", unknown)}.");
        }

        // Said once more than once: which of two would a reader go by? Neither is read.
        var twice = carried.GroupBy(oid => oid, StringComparer.Ordinal).Where(group => group.Count() > 1).Select(group => group.Key).ToList();
        if (twice.Count > 0)
        {
            found.Add($"It says the same thing more than once: {string.Join(", ", twice)}.");
            return found;
        }

        // The two limits are critical in a certificate of ours: whoever reads it and does not understand them
        // must refuse it. One that carries them as remarks only is not of ours.
        var constraints = certificate.Extensions.OfType<X509BasicConstraintsExtension>().SingleOrDefault();
        if (constraints is null || constraints.CertificateAuthority || !constraints.Critical)
        {
            found.Add("It is an authority, or does not say bindingly that it is not one: it could sign other certificates.");
        }

        var usage = certificate.Extensions.OfType<X509KeyUsageExtension>().SingleOrDefault();
        if (usage is null || usage.KeyUsages != X509KeyUsageFlags.DigitalSignature || !usage.Critical)
        {
            found.Add($"Its key may do more than sign a handshake, or does not say bindingly what it may do: {usage?.KeyUsages.ToString() ?? "nothing said"}.");
        }

        var purposes = certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().SingleOrDefault();
        var named = purposes?.EnhancedKeyUsages.Cast<Oid>().Select(purpose => purpose.Value).ToList() ?? [];
        if (named is not [ServerAuthentication])
        {
            found.Add($"It is for more than serving, or does not say what it is for: {(named.Count == 0 ? "nothing said" : string.Join(", ", named))}.");
        }

        var (names, addresses, others) = AnswersTo(certificate.Extensions.OfType<X509SubjectAlternativeNameExtension>().SingleOrDefault());
        if (others.Count > 0)
        {
            found.Add($"It answers to something that is neither a host name nor an address: {string.Join(", ", others)}.");
        }

        if (!names.Order(StringComparer.Ordinal).SequenceEqual(Names.Order(StringComparer.Ordinal), StringComparer.Ordinal)
            || !addresses.Select(address => address.ToString()).Order(StringComparer.Ordinal).SequenceEqual(Addresses.Select(address => address.ToString()).Order(StringComparer.Ordinal), StringComparer.Ordinal))
        {
            found.Add($"It answers to {Said(names, addresses)}, and may answer to {Said(Names, Addresses)} and nothing else.");
        }

        var (notBefore, notAfter) = Holds(certificate);
        if (notAfter - notBefore > Lifetime + Slack)
        {
            found.Add($"It holds for {(notAfter - notBefore).TotalDays:0} days, and may hold for {Lifetime.TotalDays:0}.");
        }

        return found;
    }

    /// <summary>
    /// Every name a certificate answers to, read from the names themselves and not from what a library chooses
    /// to list: a host name, an address, and anything of another kind, which no certificate of ours carries.
    /// </summary>
    private static (List<string> Names, List<IPAddress> Addresses, List<string> Others) AnswersTo(X509SubjectAlternativeNameExtension? alternative)
    {
        var names = new List<string>();
        var addresses = new List<IPAddress>();
        var others = new List<string>();
        if (alternative is null)
        {
            return (names, addresses, others);
        }

        var all = new AsnReader(alternative.RawData, AsnEncodingRules.DER).ReadSequence();
        while (all.HasData)
        {
            var kind = all.PeekTag();
            if (kind.TagClass == TagClass.ContextSpecific && kind.TagValue == HostName && !kind.IsConstructed)
            {
                names.Add(all.ReadCharacterString(UniversalTagNumber.IA5String, kind));
            }
            else if (kind.TagClass == TagClass.ContextSpecific && kind.TagValue == Address && !kind.IsConstructed && all.ReadOctetString(kind) is { Length: 4 or 16 } bytes)
            {
                addresses.Add(new IPAddress(bytes));
            }
            else
            {
                others.Add($"a name of kind {kind.TagValue}");
                if (all.HasData && all.PeekTag() == kind)
                {
                    all.ReadEncodedValue();
                }
            }
        }

        return (names, addresses, others);
    }

    private static (DateTimeOffset From, DateTimeOffset To) Holds(X509Certificate2 certificate) =>
        (new DateTimeOffset(certificate.NotBefore.ToUniversalTime(), TimeSpan.Zero), new DateTimeOffset(certificate.NotAfter.ToUniversalTime(), TimeSpan.Zero));

    private static string Said(IEnumerable<string> names, IEnumerable<IPAddress> addresses)
    {
        var all = names.Concat(addresses.Select(address => address.ToString())).ToList();
        return all.Count == 0 ? "no name" : string.Join(", ", all);
    }

    private static ECCurve? CurveOf(X509Certificate2 certificate)
    {
        using var key = certificate.GetECDsaPublicKey();
        return key?.ExportParameters(includePrivateParameters: false).Curve;
    }

    private static bool IsP256(ECCurve curve) =>
        curve.IsNamed && (curve.Oid.Value == ECCurve.NamedCurves.nistP256.Oid.Value || curve.Oid.FriendlyName == ECCurve.NamedCurves.nistP256.Oid.FriendlyName);

    private static bool SignedByItsOwnKey(X509Certificate2 certificate)
    {
        try
        {
            using var key = certificate.GetECDsaPublicKey();
            if (key is null)
            {
                return false;
            }

            // The certificate is three parts in a row: what is signed, how, and the signature. The first is
            // checked against the last with the key the first one names.
            var whole = new AsnReader(certificate.RawData, AsnEncodingRules.DER).ReadSequence();
            var signed = whole.ReadEncodedValue();
            whole.ReadSequence();
            var signature = whole.ReadBitString(out _);
            return key.VerifyData(signed.Span, signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        }
        catch (Exception unreadable) when (unreadable is CryptographicException or AsnContentException)
        {
            return false;
        }
    }
}
