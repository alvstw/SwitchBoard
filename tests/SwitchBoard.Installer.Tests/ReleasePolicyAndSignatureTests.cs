using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SwitchBoard.Installer.Operations;
using SwitchBoard.Installer.System;
using SwitchBoard.Kernel;
using SwitchBoard.Release;

namespace SwitchBoard.Installer.Tests;

// SECURITY INVARIANT: INV-SIGNED-RELEASES
public sealed class ReleasePolicyAndSignatureTests
{
    private static readonly DateTimeOffset Now = new(2026, 10, 14, 0, 0, 0, TimeSpan.Zero);
    private static readonly string Pin = new('a', 64);
    private const string Origin = "https://github.com/example/SwitchBoard/releases/download/";
    private const string Zip = "switchboard-0.3.0-osx-arm64.zip";
    private const string Url = Origin + "v0.3.0/" + Zip;

    private static ReleaseVersion Parse(string name) => ReleaseVersion.Parse(name).Value;

    [Fact]
    public void ReleaseOrderComparesEveryPairByTargetThenDevelopmentTime()
    {
        string[] names =
        [
            "0.2.10", "0.3.0-alpha.1", "0.3.0-alpha.2", "0.3.0-beta.1",
            "0.3.0-beta.2-dev.20261012T004501Z", "0.3.0-beta.2-dev.20261012T004502Z",
            "0.3.0-beta.2", "0.3.0-dev.20261013T000000Z", "0.3.0", "0.3.1-alpha.1", "0.10.0", "1.0.0",
        ];
        var versions = names.Select(Parse).ToArray();
        for (var i = 0; i < versions.Length; i++)
        {
            var left = versions[i];
            Assert.Equal(names[i], left.ToString());
            for (var j = 0; j < versions.Length; j++)
            {
                var right = Parse(names[j]);
                Assert.Equal(i.CompareTo(j), Math.Sign(left.CompareTo(right)));
                Assert.Equal(i < j, left < right);
                Assert.Equal(i > j, left > right);
                Assert.Equal(i == j, left == right);
            }
        }

        var dev = Parse("0.3.0-beta.2-dev.20261012T004502Z");
        Assert.Equal(ReleaseStage.Beta, dev.Stage);
        Assert.Equal(2, dev.StageNumber);
        Assert.Equal(new DateTimeOffset(2026, 10, 12, 0, 45, 2, TimeSpan.Zero), dev.DevTimestampUtc);
        Assert.False(dev.IsPublishable);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("00.3.0")]
    [InlineData("0.03.0")]
    [InlineData("0.3.00")]
    [InlineData("0.3.0-beta.01")]
    [InlineData("0.3.0-alpha.0")]
    [InlineData("-1.3.0")]
    [InlineData("0.-3.0")]
    [InlineData("0.3.-1")]
    [InlineData("0.3.0-beta.-1")]
    [InlineData("0.3.0-dev.20260229T004502Z")]
    [InlineData("0.3.0-dev.20261012T240000Z")]
    [InlineData("0.3.0-dev.20261012T004502")]
    [InlineData(" 0.3.0")]
    [InlineData("0.3.0 ")]
    [InlineData("0.3.0\n")]
    [InlineData("0.3.0-rc.1")]
    [InlineData("1000000000.0.0")]
    public void NonCanonicalVersionsAreRefused(string? text) =>
        Assert.IsType<InvalidValueError>(ReleaseVersion.Parse(text).Error);

    [Theory]
    [InlineData(ReleaseChannel.Stable, false, false)]
    [InlineData(ReleaseChannel.Beta, false, true)]
    [InlineData(ReleaseChannel.Alpha, true, true)]
    public void ChannelAdmitsOnlyPublishedStages(ReleaseChannel channel, bool alpha, bool beta)
    {
        Assert.True(ReleaseChannelPolicy.Accepts(channel, Parse("0.3.0")));
        Assert.Equal(beta, ReleaseChannelPolicy.Accepts(channel, Parse("0.3.0-beta.1")));
        Assert.Equal(alpha, ReleaseChannelPolicy.Accepts(channel, Parse("0.3.0-alpha.1")));
        foreach (var target in new[] { "0.3.0", "0.3.0-alpha.1", "0.3.0-beta.1" })
        {
            Assert.False(ReleaseChannelPolicy.Accepts(channel, Parse(target + "-dev.20261013T000000Z")));
        }
    }

    [Fact]
    public void UpgradeRequiresForwardProgressWithinChannelAndSupportedRange()
    {
        static UnitResult Check(string installed, string candidate, string oldest = "0.2.0") =>
            ReleaseChannelPolicy.ValidateUpgradeEligibility(Parse(installed), Parse(candidate), Parse(oldest), ReleaseChannel.Stable);

        Assert.True(Check("0.2.0", "0.3.0").IsSuccess);
        Assert.IsType<BusinessRuleError>(Check("0.3.0", "0.2.0").Error);
        Assert.IsType<BusinessRuleError>(Check("0.3.0", "0.3.0").Error);
        Assert.IsType<BusinessRuleError>(Check("0.1.9", "0.3.0").Error);
        Assert.IsType<ForbiddenError>(Check("0.2.0", "0.3.0-beta.1").Error);
        const string dev = "0.3.0-dev.20261013T000000Z";
        Assert.IsType<SecurityViolationError>(Check(dev, "0.3.0").Error);
        Assert.IsType<SecurityViolationError>(Check("0.2.0", dev).Error);
        Assert.IsType<SecurityViolationError>(Check("0.3.0", "0.4.0", dev).Error);
    }

    [Fact]
    public void UpdatePolicyDefaultsAndStrictJsonRoundTrip()
    {
        var defaults = UpdatePolicy.CreateDefault(Now);
        Assert.Equal(ReleaseChannel.Stable, defaults.Channel);
        Assert.Equal(UpdateMode.DownloadAndNotify, defaults.Mode);
        Assert.Equal(Now, defaults.UpdatedAtUtc);
        Assert.Null(defaults.FeedBaseUrl);
        Assert.IsType<InvalidValueError>(UpdatePolicy.Create((ReleaseChannel)99, defaults.Mode, Now).Error);
        Assert.IsType<InvalidValueError>(UpdatePolicy.Create(defaults.Channel, (UpdateMode)99, Now).Error);

        var policy = UpdatePolicy.Create(ReleaseChannel.Beta, UpdateMode.AutoApply, Now, "https://updates.example.org/").Value;
        var document = new UpdatePolicyDocument(1, policy.Channel, policy.Mode, policy.UpdatedAtUtc, policy.FeedBaseUrl);
        var type = ReleaseJsonContext.Default.UpdatePolicyDocument;
        var json = JsonSerializer.Serialize(document, type);
        Assert.Equal(policy, JsonSerializer.Deserialize(json, type)!.ToPolicy().Value);
        Assert.IsType<InvalidValueError>((document with { UpdatedAtUtc = Now.ToOffset(TimeSpan.FromHours(1)) }).ToPolicy().Error);
        foreach (var suffix in new[] { "", "+01:00", "-08:00" })
        {
            var invalid = json.Replace("+00:00", suffix, StringComparison.Ordinal);
            Assert.Throws<JsonException>(() => JsonSerializer.Deserialize(invalid, type));
        }
    }

    [Theory]
    [InlineData("https://example.github.io/switchboard-releases")]
    [InlineData("https://updates.example.org")]
    [InlineData("https://updates.example.org:443/releases/stable")]
    public void FeedUrlNormalizesATrailingSlash(string feed)
    {
        var policy = UpdatePolicy.Create(ReleaseChannel.Stable, UpdateMode.NotifyOnly, Now, feed).Value;
        Assert.Equal(feed, policy.FeedBaseUrl);
        Assert.Equal(policy, UpdatePolicy.Create(policy.Channel, policy.Mode, Now, feed + "/").Value);
    }

    [Fact]
    public void FeedUrlLengthIsBoundedBeforeNormalization()
    {
        var feed = "https://example.org/".PadRight(256, 'a');
        Assert.True(UpdatePolicy.Create(ReleaseChannel.Stable, UpdateMode.NotifyOnly, Now, feed).IsSuccess);
        Assert.IsType<InvalidValueError>(UpdatePolicy.Create(ReleaseChannel.Stable, UpdateMode.NotifyOnly, Now, feed + "/").Error);
    }

    [Theory]
    [InlineData("")]
    [InlineData(" https://example.org")]
    [InlineData("https://example.org/ ")]
    [InlineData("http://example.org")]
    [InlineData("https://example.org:8443")]
    [InlineData("https://example.org/?query")]
    [InlineData("https://example.org/#fragment")]
    [InlineData("https://user@example.org")]
    [InlineData("https://@example.org")]
    [InlineData("https://localhost")]
    [InlineData("https://updates.LOCALHOST")]
    [InlineData("https://updates.localhost.")]
    [InlineData("https://updates")]
    [InlineData("https://bad_label.example.org")]
    [InlineData("https://127.0.0.1")]
    [InlineData("https://[::1]")]
    [InlineData("https://example.org/feed/../other")]
    [InlineData("https://example.org/feed/%2e%2e/other")]
    [InlineData("https://example.org/feed//other")]
    [InlineData("https://example.org/feed/%2Fother")]
    public void UnsafeFeedUrlsAreRefusedOnCreationAndReadback(string feed)
    {
        Assert.IsType<InvalidValueError>(UpdatePolicy.Create(ReleaseChannel.Stable, UpdateMode.NotifyOnly, Now, feed).Error);
        var document = new UpdatePolicyDocument(1, ReleaseChannel.Stable, UpdateMode.NotifyOnly, Now, feed);
        Assert.IsType<InvalidValueError>(document.ToPolicy().Error);
    }

    [Theory]
    [InlineData(EngineBinarySource.Bundled, false, false, true, "2", EngineUpgradeAction.UpgradeBundled)]
    [InlineData(EngineBinarySource.AdminOverride, false, false, true, "2", EngineUpgradeAction.PreserveAdminOverride)]
    [InlineData(EngineBinarySource.AdminOverride, true, false, true, "2", EngineUpgradeAction.UpgradeBundled)]
    [InlineData(EngineBinarySource.AdminOverride, false, true, true, "1", EngineUpgradeAction.PreserveAdminOverride)]
    [InlineData(EngineBinarySource.AdminOverride, false, true, true, "2", EngineUpgradeAction.BlockIncompatibleOverride)]
    [InlineData(EngineBinarySource.AdminOverride, true, false, false, "2", EngineUpgradeAction.BlockIncompatibleOverride)]
    [InlineData(EngineBinarySource.Bundled, false, false, false, "2", EngineUpgradeAction.BlockIncompatibleOverride)]
    public void EngineSelectionHonorsCompatibilityBeforeOverrides(EngineBinarySource source, bool reset,
        bool unattended, bool compatible, string target, EngineUpgradeAction expected)
    {
        var current = EngineBinaryState.Create(source, Pin, "1", "1", Now).Value;
        Assert.Equal(expected, EngineUpgradePolicy.Evaluate(current, target, reset, unattended, compatible).Action);
    }

    private static BundleArtifactRecord BundleArtifact(string rid = "osx-arm64") =>
        new(rid, Pin, Pin, Pin, Pin, "1.2.3", Pin, Pin, 42);

    private static ChannelManifestDocument ChannelDoc(string version = "0.3.0", long sequence = 7)
    {
        var zip = $"switchboard-{version}-osx-arm64.zip";
        var artifact = new ChannelArtifactRecord(zip, 123, Pin, $"{Origin}v{version}/{zip}", BundleArtifact());
        return new(2, version, ReleaseChannel.Stable, "0.2.0", Now, sequence, Now.AddDays(1), [artifact], "Notes");
    }

    private static BundleManifestDocument BundleDoc(string version = "0.3.0", long? sequence = 7) =>
        new(2, version, ReleaseChannel.Stable, "0.2.0", Now, BundleArtifact(), "Notes", sequence);

    private static byte[] Encode(ChannelManifestDocument document) =>
        JsonSerializer.SerializeToUtf8Bytes(document, ReleaseJsonContext.Default.ChannelManifestDocument);

    private static byte[] Encode(BundleManifestDocument document) =>
        JsonSerializer.SerializeToUtf8Bytes(document, ReleaseJsonContext.Default.BundleManifestDocument);

    private static ReleaseSigningPublicKey PublicKey(string id, ECDsa key) =>
        ReleaseSigningPublicKey.CreateFromSpkiDer(id, key.ExportSubjectPublicKeyInfo()).Value;

    private static byte[] Sign(byte[] bytes, string id, ECDsa key) =>
        ReleaseSignatureVerifier.SignManifestForTooling(bytes, id, key).Value;

    [Fact]
    public void CompiledProductionTrustPinsActiveKeyAndCompanionOrigins()
    {
        Assert.True(PinnedReleaseTrust.IsConfigured);
        var ring = PinnedReleaseTrust.CreateCompiledTrustRing();
        Assert.True(ring.IsSuccess);
        Assert.Equal("sb-rel-2026-01", ring.Value.ActiveKey.KeyId);
        Assert.Equal(ring.Value.ActiveKey.KeyId, new MacSystem().ReadTrustRing().ActiveKey.KeyId);
        Assert.Equal("https://alvstw.github.io/SwitchBoard-releases", PinnedReleaseTrust.DefaultFeedBaseUrl);
        Assert.Equal("https://github.com/alvstw/SwitchBoard-releases/releases/download/", PinnedReleaseTrust.DefaultDownloadUrlPrefix);
    }

    [Fact]
    public void PinnedTrustRequiresCompleteDistinctP384Keys()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        using var weak = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pem = key.ExportSubjectPublicKeyInfoPem();
        Assert.True(PinnedReleaseTrust.CreatePinnedTrustRing(null, pem).IsFailure);
        Assert.True(PinnedReleaseTrust.CreatePinnedTrustRing("a", null).IsFailure);
        Assert.True(PinnedReleaseTrust.CreatePinnedTrustRing("a", weak.ExportSubjectPublicKeyInfoPem()).IsFailure);
        Assert.True(PinnedReleaseTrust.CreatePinnedTrustRing("a", pem, "b").IsFailure);
        Assert.True(PinnedReleaseTrust.CreatePinnedTrustRing("a", pem, null, pem).IsFailure);
        Assert.True(PinnedReleaseTrust.CreatePinnedTrustRing("a", pem, "a", pem).IsFailure);
        Assert.True(PinnedReleaseTrust.CreatePinnedTrustRing("a", pem, "b", weak.ExportSubjectPublicKeyInfoPem()).IsFailure);
    }

    [Fact]
    public void ThreeReleaseRotationAcceptsTheNextKeyThenRetiresTheOldKey()
    {
        using var active = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        using var next = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var nextPem = next.ExportSubjectPublicKeyInfoPem();
        var overlap = PinnedReleaseTrust.CreatePinnedTrustRing("a", active.ExportSubjectPublicKeyInfoPem(), "b", nextPem).Value;
        var current = Encode(ChannelDoc());
        Assert.True(ReleaseSignatureVerifier.VerifyChannelManifest(current, Sign(current, "a", active), overlap).IsSuccess);
        Assert.True(ReleaseSignatureVerifier.VerifyChannelManifest(current, Sign(current, "b", next), overlap).IsSuccess);

        var successor = Encode(ChannelDoc("0.3.1", 8));
        Assert.True(ReleaseSignatureVerifier.VerifyChannelManifest(successor, Sign(successor, "b", next), overlap).IsSuccess);

        var promoted = PinnedReleaseTrust.CreatePinnedTrustRing("b", nextPem).Value;
        var final = Encode(ChannelDoc("0.3.2", 9));
        Assert.True(ReleaseSignatureVerifier.VerifyChannelManifest(final, Sign(final, "b", next), promoted).IsSuccess);
        Assert.IsType<SecurityViolationError>(ReleaseSignatureVerifier.VerifyChannelManifest(final, Sign(final, "a", active), promoted).Error);

        var bundle = Encode(BundleDoc("0.3.2", 9));
        Assert.True(ReleaseSignatureVerifier.VerifyBundleManifest(bundle, Sign(bundle, "b", next), promoted).IsSuccess);
        Assert.IsType<SecurityViolationError>(ReleaseSignatureVerifier.VerifyBundleManifest(bundle, Sign(bundle, "a", active), promoted).Error);
    }

    [Fact]
    public void BothPinnedKeysAuthenticateTheExactManifestAndNoOtherKeyDoes()
    {
        using var active = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        using var next = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var ring = ReleaseTrustRing.Create(PublicKey("active", active), PublicKey("next", next)).Value;
        var document = ChannelDoc();
        var bytes = Encode(document);
        var signature = Sign(bytes, "active", active);
        foreach (var signed in new[] { signature, Sign(bytes, "next", next) })
        {
            var manifest = ReleaseSignatureVerifier.VerifyChannelManifest(bytes, signed, ring).Value;
            Assert.Equal(Parse(document.Version), manifest.Version);
            Assert.Equal(document.Artifacts[0], Assert.Single(manifest.Artifacts));
            Assert.Equal(document.ManifestSequence, manifest.ManifestSequence);
        }

        Assert.IsType<SecurityViolationError>(ReleaseSignatureVerifier.VerifyChannelManifest(bytes, Sign(bytes, "unknown", active), ring).Error);
        Assert.IsType<SecurityViolationError>(ReleaseSignatureVerifier.VerifyChannelManifest(bytes, Sign(bytes, "active", next), ring).Error);

        bytes[bytes.AsSpan().IndexOf("\"Notes"u8) + 1] = (byte)'V';
        Assert.True(ChannelManifest.ParseAndValidate(bytes).IsSuccess);
        Assert.IsType<SecurityViolationError>(ReleaseSignatureVerifier.VerifyChannelManifest(bytes, signature, ring).Error);

        // BundleManifest cannot cross-verify as a ChannelManifest and vice versa.
        var bundleBytes = Encode(BundleDoc());
        var bundleSig = Sign(bundleBytes, "active", active);
        Assert.True(ReleaseSignatureVerifier.VerifyBundleManifest(bundleBytes, bundleSig, ring).IsSuccess);
        Assert.IsType<InvalidValueError>(ReleaseSignatureVerifier.VerifyChannelManifest(bundleBytes, bundleSig, ring).Error);
        Assert.IsType<InvalidValueError>(ReleaseSignatureVerifier.VerifyBundleManifest(bytes, Sign(bytes, "active", active), ring).Error);
    }

    [Fact]
    public void SmallerCurveIsRejectedByBothPinningAndSigning()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Assert.IsType<InvalidValueError>(ReleaseSigningPublicKey.CreateFromSpkiDer("active", key.ExportSubjectPublicKeyInfo()).Error);
        Assert.IsType<InvalidValueError>(ReleaseSignatureVerifier.SignManifestForTooling(Encode(ChannelDoc()), "active", key).Error);
    }

    [Theory]
    [InlineData("https://github.com/owner/repo/../evil/releases/download/v0.3.0/" + Zip)]
    [InlineData("https://github.com/owner/repo/%2e%2e/releases/download/v0.3.0/" + Zip)]
    [InlineData("https://github.com/owner/repo/releases/download/v0.3.0/" + Zip + "?x=1")]
    public void DownloadUrlTraversalAndEncodedPathsAreRejectedByChannelManifest(string badUrl)
    {
        var doc = ChannelDoc() with { Artifacts = [ChannelDoc().Artifacts[0] with { DownloadUrl = badUrl }] };
        Assert.IsType<InvalidValueError>(ChannelManifest.ParseAndValidate(Encode(doc)).Error);
    }

    [Fact]
    public void ChannelManifestEnforcesThe256MiBArchiveDownloadBoundAndExactOriginEquality()
    {
        var atLimit = ChannelDoc() with
        {
            Artifacts = [ChannelDoc().Artifacts[0] with { ZipSizeBytes = BundleManifest.MaxArchiveDownloadBytes }],
        };
        var valid = ChannelManifest.ParseAndValidate(Encode(atLimit));
        Assert.True(valid.IsSuccess);
        Assert.True(valid.Value.ValidateFreshness(
            atLimit.PublishedAtUtc.AddMinutes(1),
            requiredDownloadUrlPrefix: Origin).IsSuccess);
        Assert.IsType<SecurityViolationError>(valid.Value.ValidateFreshness(
            atLimit.PublishedAtUtc.AddMinutes(1),
            requiredDownloadUrlPrefix: "https://github.com/other/switchboard/releases/download/").Error);

        var overLimit = ChannelDoc() with
        {
            Artifacts = [ChannelDoc().Artifacts[0] with { ZipSizeBytes = BundleManifest.MaxArchiveDownloadBytes + 1 }],
        };
        Assert.IsType<InvalidValueError>(ChannelManifest.ParseAndValidate(Encode(overLimit)).Error);
    }

    [Theory]
    [InlineData("\"schemaVersion\":2", "\"schemaVersion\":2,\"schemaVersion\":2")]
    [InlineData("\"zipSizeBytes\":123", "\"zipSizeBytes\":123,\"zipSize\\u0042ytes\":123")]
    [InlineData("+00:00", "+01:00")]
    [InlineData("+00:00", "")]
    [InlineData("\"zipSha256Hex\":\"a", "\"zipSha256Hex\":\"g")]
    [InlineData("\"engineBinarySha256Hex\":\"a", "\"engineBinarySha256Hex\":\"A")]
    [InlineData(Zip, "switchboard-0.3.0-osx-x64.zip")]
    [InlineData("https://github.com/", "https://example.com/")]
    public void EvenSignedMalformedManifestsAreRefused(string original, string replacement)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var ring = ReleaseTrustRing.Create(PublicKey("active", key)).Value;
        var json = Encoding.UTF8.GetString(Encode(ChannelDoc()));
        var start = json.IndexOf(original, StringComparison.Ordinal);
        Assert.NotEqual(-1, start);
        var bytes = Encoding.UTF8.GetBytes(json.Remove(start, original.Length).Insert(start, replacement));
        var result = ReleaseSignatureVerifier.VerifyChannelManifest(bytes, Sign(bytes, "active", key), ring);
        Assert.IsType<InvalidValueError>(result.Error);
    }

    [Fact]
    public void ChannelFreshnessPinsRepositorySequenceAndExclusiveExpiry()
    {
        var document = ChannelDoc();
        var manifest = ChannelManifest.Create(Encode(document)).Value;
        Assert.True(manifest.ValidateFreshness(Now, 6, Origin).IsSuccess);
        Assert.True(manifest.ValidateFreshness(Now.AddDays(1).AddTicks(-1), 7, Origin).IsSuccess);
        Assert.IsType<SecurityViolationError>(manifest.ValidateFreshness(Now.AddDays(1), 7, Origin).Error);
        Assert.IsType<SecurityViolationError>(manifest.ValidateFreshness(Now, 8, Origin).Error);
        Assert.IsType<InvalidValueError>(ChannelManifest.Create(Encode(document with { ManifestSequence = 0 })).Error);

        var other = document with { Artifacts = [document.Artifacts[0] with { DownloadUrl = Url.Replace("example/", "other/", StringComparison.Ordinal) }] };
        Assert.IsType<SecurityViolationError>(ChannelManifest.Create(Encode(other)).Value.ValidateFreshness(Now, 7, Origin).Error);

        var bundle = BundleManifest.Create(Encode(BundleDoc(sequence: 7))).Value;
        Assert.True(bundle.ValidateSequence(7).IsSuccess);
        Assert.IsType<SecurityViolationError>(bundle.ValidateSequence(8).Error);
        var bundleNoSeq = BundleManifest.Create(Encode(BundleDoc(sequence: null))).Value;
        Assert.True(bundleNoSeq.ValidateSequence(null).IsSuccess);
        Assert.IsType<SecurityViolationError>(bundleNoSeq.ValidateSequence(7).Error);
    }
}
