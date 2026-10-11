using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace SwitchBoard.Transport.Tests;

/// <summary>
/// What a certificate of SwitchBoard's may be, held from both sides: what the installer makes is within its
/// scope, and everything wider than the scope is said, by name, before anything trusts it or serves with it.
/// </summary>
public sealed class CertificateScopeTests
{
    private static readonly DateTimeOffset Now = new(2026, 10, 11, 8, 0, 0, TimeSpan.Zero);

    private static X509Certificate2 Made(CertificateScope scope) => TransportIdentity.Make(scope, Now).Certificate();

    /// <summary>A certificate made by hand, to be wider than a scope in exactly one way.</summary>
    private static X509Certificate2 Forged(
        Action<CertificateRequest>? more = null,
        bool authority = false,
        X509KeyUsageFlags usage = X509KeyUsageFlags.DigitalSignature,
        string[]? purposes = null,
        string[]? names = null,
        IPAddress[]? addresses = null,
        TimeSpan? lifetime = null,
        bool rsa = false,
        ECCurve? curve = null,
        string subject = "CN=SwitchBoard dashboard",
        bool bindingLimits = true,
        HashAlgorithmName? hash = null,
        Action<SubjectAlternativeNameBuilder>? otherNames = null)
    {
        using var elliptic = ECDsa.Create(curve ?? ECCurve.NamedCurves.nistP256);
        using var other = RSA.Create(2048);
        var request = rsa
            ? new CertificateRequest(subject, other, hash ?? HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            : new CertificateRequest(subject, elliptic, hash ?? HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(authority, false, 0, bindingLimits));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(usage, bindingLimits));
        var named = new OidCollection();
        foreach (var purpose in purposes ?? [CertificateScope.ServerAuthentication])
        {
            named.Add(new Oid(purpose));
        }

        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(named, false));
        var alternative = new SubjectAlternativeNameBuilder();
        foreach (var name in names ?? [CertificateScope.DashboardName])
        {
            alternative.AddDnsName(name);
        }

        foreach (var address in addresses ?? [])
        {
            alternative.AddIpAddress(address);
        }

        otherNames?.Invoke(alternative);
        request.CertificateExtensions.Add(alternative.Build());
        more?.Invoke(request);
        var from = Now - CertificateScope.Slack;
        return request.CreateSelfSigned(from, from + (lifetime ?? CertificateScope.Dashboard.Lifetime));
    }

    // ---- what is made ------------------------------------------------------------------------------------------

    [Fact]
    public void What_is_made_for_the_dashboard_is_within_the_dashboards_scope_and_says_exactly_this()
    {
        using var certificate = Made(CertificateScope.Dashboard);

        Assert.Empty(CertificateScope.Dashboard.Violations(certificate, Now));

        // SECURITY INVARIANT: the certificate a person's account is asked to trust is a leaf for one name of
        // SwitchBoard's own, for a year, with a key that signs a handshake and nothing else.
        Assert.False(certificate.Extensions.OfType<X509BasicConstraintsExtension>().Single().CertificateAuthority);
        Assert.True(certificate.Extensions.OfType<X509BasicConstraintsExtension>().Single().Critical);
        Assert.Equal(X509KeyUsageFlags.DigitalSignature, certificate.Extensions.OfType<X509KeyUsageExtension>().Single().KeyUsages);
        Assert.True(certificate.Extensions.OfType<X509KeyUsageExtension>().Single().Critical);
        Assert.Equal([CertificateScope.ServerAuthentication], certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().Single().EnhancedKeyUsages.Cast<Oid>().Select(purpose => purpose.Value));
        var names = certificate.Extensions.OfType<X509SubjectAlternativeNameExtension>().Single();
        Assert.Equal(["switchboard.localhost"], names.EnumerateDnsNames());
        Assert.Empty(names.EnumerateIPAddresses());
        Assert.Equal(TimeSpan.FromDays(365), certificate.NotAfter - certificate.NotBefore);
        Assert.Equal(certificate.SubjectName.RawData, certificate.IssuerName.RawData);
        Assert.Equal("1.2.840.10045.2.1", certificate.PublicKey.Oid.Value);
    }

    [Fact]
    public void What_is_made_for_the_daemon_is_within_the_daemons_scope_and_names_this_machine_only()
    {
        using var certificate = Made(CertificateScope.Daemon);

        Assert.Empty(CertificateScope.Daemon.Violations(certificate, Now));
        var names = certificate.Extensions.OfType<X509SubjectAlternativeNameExtension>().Single();
        Assert.Equal(["localhost"], names.EnumerateDnsNames());
        Assert.Equal([IPAddress.Loopback, IPAddress.IPv6Loopback], names.EnumerateIPAddresses());
        Assert.All(names.EnumerateIPAddresses(), address => Assert.True(IPAddress.IsLoopback(address)));
    }

    [Fact]
    public void One_scopes_certificate_is_outside_the_other()
    {
        using var daemon = Made(CertificateScope.Daemon);
        using var dashboard = Made(CertificateScope.Dashboard);

        Assert.NotEmpty(CertificateScope.Dashboard.Violations(daemon, Now));
        Assert.NotEmpty(CertificateScope.Daemon.Violations(dashboard, Now));
    }

    [Fact]
    public void Two_identities_never_share_a_key()
    {
        using var first = Made(CertificateScope.Dashboard);
        using var second = Made(CertificateScope.Dashboard);

        Assert.NotEqual(first.PublicKey.ExportSubjectPublicKeyInfo(), second.PublicKey.ExportSubjectPublicKeyInfo());
        Assert.NotEqual(first.SerialNumber, second.SerialNumber);
    }

    // ---- what is refused ---------------------------------------------------------------------------------------

    // SECURITY INVARIANT: a certificate wider than the scope is refused before a person's account trusts it or
    // a program serves with it. Each of these is wider in one way, and each is said in words that name the way.
    [Fact]
    public void An_authority_is_outside_the_scope()
    {
        using var certificate = Forged(authority: true, usage: X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyCertSign);

        var said = CertificateScope.Dashboard.Violations(certificate, Now);

        Assert.Contains(said, violation => violation.Contains("authority", StringComparison.Ordinal));
        Assert.Contains(said, violation => violation.Contains("more than sign a handshake", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("localhost")]
    [InlineData("switchboard.localhost", "localhost")]
    [InlineData("*.localhost")]
    [InlineData("*.switchboard.localhost")]
    [InlineData("switchboard.localhost", "example.com")]
    [InlineData("SWITCHBOARD.LOCALHOST")]
    public void Any_other_name_or_one_name_more_is_outside_the_scope(params string[] names)
    {
        using var certificate = Forged(names: names);

        Assert.Contains(CertificateScope.Dashboard.Violations(certificate, Now), violation => violation.Contains("may answer to switchboard.localhost and nothing else", StringComparison.Ordinal));
    }

    [Fact]
    public void An_address_is_outside_the_dashboards_scope()
    {
        using var certificate = Forged(addresses: [IPAddress.Loopback]);

        Assert.Contains(CertificateScope.Dashboard.Violations(certificate, Now), violation => violation.Contains("127.0.0.1", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment)]
    [InlineData(X509KeyUsageFlags.KeyEncipherment)]
    [InlineData(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyCertSign)]
    [InlineData(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.DataEncipherment)]
    public void A_key_that_may_do_more_than_sign_a_handshake_is_outside_the_scope(X509KeyUsageFlags usage)
    {
        using var certificate = Forged(usage: usage);

        Assert.Contains(CertificateScope.Dashboard.Violations(certificate, Now), violation => violation.Contains("more than sign a handshake", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("1.3.6.1.5.5.7.3.2")] // client authentication
    [InlineData("1.3.6.1.5.5.7.3.3")] // code signing
    [InlineData("1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.3")]
    [InlineData("1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.4")] // and mail
    [InlineData("2.5.29.37.0")] // any purpose
    public void A_purpose_beyond_serving_is_outside_the_scope(params string[] purposes)
    {
        using var certificate = Forged(purposes: purposes);

        Assert.Contains(CertificateScope.Dashboard.Violations(certificate, Now), violation => violation.Contains("more than serving", StringComparison.Ordinal));
    }

    [Fact]
    public void A_longer_life_is_outside_the_scope()
    {
        using var certificate = Forged(lifetime: TimeSpan.FromDays(366));

        Assert.Contains(CertificateScope.Dashboard.Violations(certificate, Now), violation => violation.Contains("may hold for 365", StringComparison.Ordinal));
    }

    [Fact]
    public void A_certificate_that_does_not_hold_now_is_outside_the_scope()
    {
        using var certificate = Forged();

        Assert.Empty(CertificateScope.Dashboard.Violations(certificate, Now));
        Assert.Contains(CertificateScope.Dashboard.Violations(certificate, Now.AddDays(366)), violation => violation.Contains("does not hold now", StringComparison.Ordinal));
        Assert.Contains(CertificateScope.Dashboard.Violations(certificate, Now.AddHours(-1)), violation => violation.Contains("does not hold now", StringComparison.Ordinal));
    }

    [Fact]
    public void Another_kind_of_key_or_another_curve_is_outside_the_scope()
    {
        using var rsa = Forged(rsa: true);
        using var larger = Forged(curve: ECCurve.NamedCurves.nistP384);

        Assert.Contains(CertificateScope.Dashboard.Violations(rsa, Now), violation => violation.Contains("P-256", StringComparison.Ordinal));
        Assert.Contains(CertificateScope.Dashboard.Violations(larger, Now), violation => violation.Contains("P-256", StringComparison.Ordinal));
    }

    [Fact]
    public void Anything_a_certificate_of_ours_does_not_carry_is_outside_the_scope()
    {
        // Name constraints: what an authority carries to say whom it may sign for.
        using var certificate = Forged(more: request => request.CertificateExtensions.Add(new X509Extension(new Oid("2.5.29.30"), [0x30, 0x00], critical: false)));

        Assert.Contains(CertificateScope.Dashboard.Violations(certificate, Now), violation => violation.Contains("2.5.29.30", StringComparison.Ordinal));
    }

    [Fact]
    public void A_certificate_that_another_key_signed_is_outside_the_scope()
    {
        using var authorityKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var authority = new CertificateRequest("CN=someone else", authorityKey, HashAlgorithmName.SHA256);
        authority.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var signer = authority.CreateSelfSigned(Now.AddDays(-1), Now.AddDays(400));

        using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var leaf = new CertificateRequest("CN=SwitchBoard dashboard", leafKey, HashAlgorithmName.SHA256);
        leaf.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        leaf.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        leaf.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(CertificateScope.ServerAuthentication)], false));
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(CertificateScope.DashboardName);
        leaf.CertificateExtensions.Add(names.Build());
        using var issued = leaf.Create(signer, Now - CertificateScope.Slack, Now.AddDays(300), [1, 2, 3, 4]);

        Assert.Contains(CertificateScope.Dashboard.Violations(issued, Now), violation => violation.Contains("not signed with its own key", StringComparison.Ordinal));
    }

    // The same name on both lines and a signature that is not the key's own: a certificate that only claims to
    // sign for itself.
    [Fact]
    public void A_certificate_that_only_claims_to_sign_for_itself_is_outside_the_scope()
    {
        using var claimedKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var realKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=SwitchBoard dashboard", claimedKey, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(CertificateScope.ServerAuthentication)], false));
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(CertificateScope.DashboardName);
        request.CertificateExtensions.Add(names.Build());
        var subject = new X500DistinguishedName("CN=SwitchBoard dashboard");
        using var forged = request.Create(subject, X509SignatureGenerator.CreateForECDsa(realKey), Now - CertificateScope.Slack, Now.AddDays(300), [9, 9, 9]);

        Assert.Equal(forged.SubjectName.RawData, forged.IssuerName.RawData);
        Assert.Contains(CertificateScope.Dashboard.Violations(forged, Now), violation => violation.Contains("not signed with its own key", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("CN=switchboard.localhost")]
    [InlineData("CN=SwitchBoard daemon")]
    [InlineData("CN=SwitchBoard dashboard, O=Someone")]
    [InlineData("CN=localhost")]
    public void A_certificate_that_calls_itself_anything_else_is_outside_the_scope(string subject)
    {
        using var certificate = Forged(subject: subject);

        Assert.Contains(CertificateScope.Dashboard.Violations(certificate, Now), violation => violation.Contains("this kind calls itself 'CN=SwitchBoard dashboard'", StringComparison.Ordinal));
    }

    // A limit that is not marked as binding is a remark: whoever reads the certificate may pass it over.
    [Fact]
    public void Limits_that_do_not_bind_whoever_reads_them_are_outside_the_scope()
    {
        using var certificate = Forged(bindingLimits: false);

        var said = CertificateScope.Dashboard.Violations(certificate, Now);

        Assert.Contains(said, violation => violation.Contains("does not say bindingly that it is not one", StringComparison.Ordinal));
        Assert.Contains(said, violation => violation.Contains("does not say bindingly what it may do", StringComparison.Ordinal));
    }

    public static TheoryData<string, Action<SubjectAlternativeNameBuilder>> NamesOfAnotherKind => new()
    {
        { "an address of a page", names => names.AddUri(new Uri("https://example.com/")) },
        { "a mail address", names => names.AddEmailAddress("someone@example.com") },
        { "a person's sign-in name", names => names.AddUserPrincipalName("someone@example.com") },
    };

    // What a library lists as host names and addresses is not all a certificate can answer to.
    [Theory]
    [MemberData(nameof(NamesOfAnotherKind))]
    public void A_name_of_any_other_kind_beside_the_right_one_is_outside_the_scope(string what, Action<SubjectAlternativeNameBuilder> add)
    {
        using var certificate = Forged(otherNames: add);

        Assert.Contains(CertificateScope.Dashboard.Violations(certificate, Now), violation => violation.Contains("neither a host name nor an address", StringComparison.Ordinal));
        Assert.NotEmpty(what);
    }

    [Fact]
    public void A_certificate_signed_another_way_is_outside_the_scope()
    {
        using var certificate = Forged(hash: HashAlgorithmName.SHA384);

        Assert.Contains(CertificateScope.Dashboard.Violations(certificate, Now), violation => violation.Contains("is signed by ECDSA with SHA-256", StringComparison.Ordinal));
    }

    /// <summary>
    /// A certificate with its extensions rewritten and signed again with its own key: what no library will make,
    /// and what a file on disk can still hold.
    /// </summary>
    private static X509Certificate2 Rewritten(Func<List<byte[]>, IEnumerable<byte[]>> change)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=SwitchBoard dashboard", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(CertificateScope.ServerAuthentication)], false));
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(CertificateScope.DashboardName);
        request.CertificateExtensions.Add(names.Build());
        using var made = request.CreateSelfSigned(Now - CertificateScope.Slack, Now.AddDays(300));

        var whole = new AsnReader(made.RawData, AsnEncodingRules.DER).ReadSequence();
        var signed = whole.ReadSequence();
        var algorithm = whole.ReadEncodedValue().ToArray();

        var again = new AsnWriter(AsnEncodingRules.DER);
        using (again.PushSequence())
        {
            var extensionsTag = new Asn1Tag(TagClass.ContextSpecific, 3, isConstructed: true);
            while (signed.HasData)
            {
                if (signed.PeekTag() != extensionsTag)
                {
                    again.WriteEncodedValue(signed.ReadEncodedValue().Span);
                    continue;
                }

                var extensions = signed.ReadSequence(extensionsTag).ReadSequence();
                var each = new List<byte[]>();
                while (extensions.HasData)
                {
                    each.Add(extensions.ReadEncodedValue().ToArray());
                }

                using (again.PushSequence(extensionsTag))
                using (again.PushSequence())
                {
                    foreach (var extension in change(each))
                    {
                        again.WriteEncodedValue(extension);
                    }
                }
            }
        }

        var body = again.Encode();
        var certificate = new AsnWriter(AsnEncodingRules.DER);
        using (certificate.PushSequence())
        {
            certificate.WriteEncodedValue(body);
            certificate.WriteEncodedValue(algorithm);
            certificate.WriteBitString(key.SignData(body, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
        }

        return X509CertificateLoader.LoadCertificate(certificate.Encode());
    }

    private static byte[] Extension(string oid, bool critical, byte[] value)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(oid);
            if (critical)
            {
                writer.WriteBoolean(true);
            }

            writer.WriteOctetString(value);
        }

        return writer.Encode();
    }

    [Fact]
    public void A_certificate_rewritten_to_say_the_same_as_before_is_still_within_the_scope()
    {
        using var certificate = Rewritten(extensions => extensions);

        Assert.Empty(CertificateScope.Dashboard.Violations(certificate, Now));
    }

    // Two of the same thing: which would a reader go by? The first says it is no authority, the second that it is.
    [Fact]
    public void A_certificate_that_says_one_thing_twice_is_outside_the_scope_and_nothing_is_thrown()
    {
        using var certificate = Rewritten(extensions => extensions.Append(Extension("2.5.29.19", critical: true, [0x30, 0x03, 0x01, 0x01, 0xFF])));

        var said = CertificateScope.Dashboard.Violations(certificate, Now);

        Assert.Contains(said, violation => violation.Contains("says the same thing more than once: 2.5.29.19", StringComparison.Ordinal));
    }

    public static TheoryData<string, string, byte[]> WhatCannotBeRead => new()
    {
        { "names that are no list", "2.5.29.17", [0x04, 0x02, 0xFF, 0xFF] },
        { "names cut short", "2.5.29.17", [0x30, 0x05, 0x82, 0x09, 0x73, 0x77, 0x69] },
        { "purposes that are no list", "2.5.29.37", [0x02, 0x01, 0x01] },
        { "a directory name beside the right name", "2.5.29.17", [0x30, 0x1B, 0x82, 0x15, .. "switchboard.localhost"u8, 0xA4, 0x02, 0x30, 0x00] },
        { "a registered number beside the right name", "2.5.29.17", [0x30, 0x1B, 0x82, 0x15, .. "switchboard.localhost"u8, 0x88, 0x02, 0x2A, 0x03] },
    };

    // SECURITY INVARIANT: whatever a certificate holds, reading it against the scope ends in words and never
    // in an exception: a file an opponent wrote must not be able to end the program that reads it any other
    // way than by being refused.
    [Theory]
    [MemberData(nameof(WhatCannotBeRead))]
    public void What_cannot_be_read_through_or_is_of_another_kind_is_outside_the_scope_and_nothing_is_thrown(string what, string oid, byte[] value)
    {
        using var certificate = Rewritten(extensions =>
        {
            var marker = new AsnWriter(AsnEncodingRules.DER);
            marker.WriteObjectIdentifier(oid);
            var encoded = marker.Encode();
            return extensions.Select(extension => extension.AsSpan().IndexOf(encoded) >= 0 ? Extension(oid, critical: false, value) : extension);
        });

        var said = CertificateScope.Dashboard.Violations(certificate, Now);

        Assert.NotEmpty(said);
        Assert.NotEmpty(what);
    }
}
