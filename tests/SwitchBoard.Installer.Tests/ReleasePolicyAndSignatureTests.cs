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

    private static ReleaseManifestDocument Document(string version = "0.3.0", long sequence = 7)
    {
        var zip = $"switchboard-{version}-osx-arm64.zip";
        var artifact = new ReleaseArtifactRecord("osx-arm64", zip, 123, Pin, Pin, Pin, Pin, Pin, "1.2.3", Pin, Pin, 42,
            $"{Origin}v{version}/{zip}");
        return new(1, version, ReleaseChannel.Stable, "0.2.0", Now, [artifact], "Notes", sequence, Now.AddDays(1));
    }

    private static byte[] Encode(ReleaseManifestDocument document) =>
        JsonSerializer.SerializeToUtf8Bytes(document, ReleaseJsonContext.Default.ReleaseManifestDocument);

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
        var current = Encode(Document());
        Assert.True(ReleaseSignatureVerifier.VerifyManifest(current, Sign(current, "a", active), overlap).IsSuccess);
        Assert.True(ReleaseSignatureVerifier.VerifyManifest(current, Sign(current, "b", next), overlap).IsSuccess);

        var successor = Encode(Document("0.3.1", 8));
        Assert.True(ReleaseSignatureVerifier.VerifyManifest(successor, Sign(successor, "b", next), overlap).IsSuccess);

        var promoted = PinnedReleaseTrust.CreatePinnedTrustRing("b", nextPem).Value;
        var final = Encode(Document("0.3.2", 9));
        Assert.True(ReleaseSignatureVerifier.VerifyManifest(final, Sign(final, "b", next), promoted).IsSuccess);
        Assert.IsType<SecurityViolationError>(ReleaseSignatureVerifier.VerifyManifest(final, Sign(final, "a", active), promoted).Error);
    }

    [Fact]
    public void BothPinnedKeysAuthenticateTheExactManifestAndNoOtherKeyDoes()
    {
        using var active = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        using var next = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var ring = ReleaseTrustRing.Create(PublicKey("active", active), PublicKey("next", next)).Value;
        var document = Document();
        var bytes = Encode(document);
        var signature = Sign(bytes, "active", active);
        foreach (var signed in new[] { signature, Sign(bytes, "next", next) })
        {
            var manifest = ReleaseSignatureVerifier.VerifyManifest(bytes, signed, ring).Value;
            Assert.Equal(Parse(document.Version), manifest.Version);
            Assert.Equal(document.Artifacts[0], Assert.Single(manifest.Artifacts));
            Assert.Equal(document.ManifestSequence, manifest.ManifestSequence);
        }

        Assert.IsType<SecurityViolationError>(ReleaseSignatureVerifier.VerifyManifest(bytes, Sign(bytes, "unknown", active), ring).Error);
        Assert.IsType<SecurityViolationError>(ReleaseSignatureVerifier.VerifyManifest(bytes, Sign(bytes, "active", next), ring).Error);

        bytes[bytes.AsSpan().IndexOf("\"Notes"u8) + 1] = (byte)'V';
        Assert.True(ReleaseManifest.ParseAndValidate(bytes).IsSuccess);
        Assert.IsType<SecurityViolationError>(ReleaseSignatureVerifier.VerifyManifest(bytes, signature, ring).Error);
    }

    [Fact]
    public void SmallerCurveIsRejectedByBothPinningAndSigning()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Assert.IsType<InvalidValueError>(ReleaseSigningPublicKey.CreateFromSpkiDer("active", key.ExportSubjectPublicKeyInfo()).Error);
        Assert.IsType<InvalidValueError>(ReleaseSignatureVerifier.SignManifestForTooling(Encode(Document()), "active", key).Error);
    }

    [Theory]
    [InlineData("https://github.com/owner/repo/../evil/releases/download/v0.3.0/" + Zip)]
    [InlineData("https://github.com/owner/repo/%2e%2e/releases/download/v0.3.0/" + Zip)]
    [InlineData("https://github.com/owner/repo/releases/download/v0.3.0/" + Zip + "?x=1")]
    public void DownloadUrlTraversalAndEncodedPathsAreRejectedByReleaseManifest(string badUrl)
    {
        var doc = Document() with { Artifacts = [Document().Artifacts[0] with { DownloadUrl = badUrl }] };
        Assert.IsType<InvalidValueError>(ReleaseManifest.ParseAndValidate(Encode(doc)).Error);
    }

    [Fact]
    public void ReleaseManifestEnforcesThe256MiBArchiveDownloadBoundAndExactOriginEquality()
    {
        var atLimit = Document() with
        {
            Artifacts = [Document().Artifacts[0] with { ZipSizeBytes = ReleaseManifest.MaxArchiveDownloadBytes }],
        };
        var valid = ReleaseManifest.ParseAndValidate(Encode(atLimit));
        Assert.True(valid.IsSuccess);
        Assert.True(valid.Value.ValidateChannelFreshness(
            atLimit.PublishedAtUtc.AddMinutes(1),
            requiredDownloadUrlPrefix: Origin).IsSuccess);
        Assert.IsType<SecurityViolationError>(valid.Value.ValidateChannelFreshness(
            atLimit.PublishedAtUtc.AddMinutes(1),
            requiredDownloadUrlPrefix: "https://github.com/other/switchboard/releases/download/").Error);

        var overLimit = Document() with
        {
            Artifacts = [Document().Artifacts[0] with { ZipSizeBytes = ReleaseManifest.MaxArchiveDownloadBytes + 1 }],
        };
        Assert.IsType<InvalidValueError>(ReleaseManifest.ParseAndValidate(Encode(overLimit)).Error);
    }

    [Theory]
    [InlineData("\"schemaVersion\":1", "\"schemaVersion\":1,\"schemaVersion\":1")]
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
        var json = Encoding.UTF8.GetString(Encode(Document()));
        var start = json.IndexOf(original, StringComparison.Ordinal);
        Assert.NotEqual(-1, start);
        var bytes = Encoding.UTF8.GetBytes(json.Remove(start, original.Length).Insert(start, replacement));
        var result = ReleaseSignatureVerifier.VerifyManifest(bytes, Sign(bytes, "active", key), ring);
        Assert.IsType<InvalidValueError>(result.Error);
    }

    [Fact]
    public void ChannelFreshnessPinsRepositorySequenceAndExclusiveExpiry()
    {
        var document = Document();
        var manifest = ReleaseManifest.Create(Encode(document)).Value;
        Assert.True(manifest.ValidateChannelFreshness(Now, 6, Origin).IsSuccess);
        Assert.True(manifest.ValidateChannelFreshness(Now.AddDays(1).AddTicks(-1), 7, Origin).IsSuccess);
        Assert.IsType<SecurityViolationError>(manifest.ValidateChannelFreshness(Now.AddDays(1), 7, Origin).Error);
        Assert.IsType<SecurityViolationError>(manifest.ValidateChannelFreshness(Now, 8, Origin).Error);
        var missingSequence = ReleaseManifest.Create(Encode(document with { ManifestSequence = null })).Value;
        Assert.IsType<SecurityViolationError>(missingSequence.ValidateChannelFreshness(Now, 7, Origin).Error);
        foreach (var url in new[] { Url.Replace("example/", "other/", StringComparison.Ordinal), null })
        {
            var other = document with { Artifacts = [document.Artifacts[0] with { DownloadUrl = url }] };
            Assert.IsType<SecurityViolationError>(ReleaseManifest.Create(Encode(other)).Value.ValidateChannelFreshness(Now, 7, Origin).Error);
        }
    }
}
