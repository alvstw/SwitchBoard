using System.Security.Cryptography;
using System.Text.Json;
using SwitchBoard.Kernel;
using SwitchBoard.Release;
using SwitchBoard.Root.Ipc;
using SwitchBoard.Root.Layout;
using SwitchBoard.Root.MacOS.Native;
using SwitchBoard.Root.Storage;
using SwitchBoard.Root.Updates;

namespace SwitchBoard.Root.Tests;

public sealed class DetachedUpdaterVerifierTests : IDisposable
{
    private const string Rid = "osx-arm64";
    private static readonly DateTimeOffset Instant = new(2026, 10, 1, 12, 0, 0, TimeSpan.Zero);
    private readonly RootLayout _layout = new($"/tmp/sb-up-{Guid.NewGuid():N}");
    private readonly RootFilesystem _files;
    private readonly ECDsa _active = ECDsa.Create(ECCurve.NamedCurves.nistP384);
    private readonly ReleaseTrustRing _ring;

    public DetachedUpdaterVerifierTests()
    {
        _files = new(_layout.RootPrefix);
        _ring = PinnedReleaseTrust.CreatePinnedTrustRing("active", _active.ExportSubjectPublicKeyInfoPem()).Value;
        Install("1.1.0", 10);
        _files.Write(_layout.UpdatePolicyPath, new UpdatePolicyDocument(1, ReleaseChannel.Stable,
            UpdateMode.DownloadAndNotify, Instant), ReleaseJsonContext.Default.UpdatePolicyDocument);
    }

    [Fact]
    public void CompiledProductionRingRefusesEvenAValidSandboxSignature()
    {
        var bytes = Manifest();
        var signature = Sign(bytes);
        Assert.True(PinnedReleaseTrust.CreateCompiledTrustRing().IsSuccess);
        Assert.IsType<SecurityViolationError>(Verifier(null).Verify(bytes, signature, Rid).Error);
        Assert.True(Verifier(_ring).Verify(bytes, signature, Rid).IsSuccess);
    }

    [Fact]
    public void FreshStableUpgradeReturnsOnlyTheSignedArtifactForThisMac()
    {
        var bytes = Manifest();
        var result = Verifier(_ring).Verify(bytes, Sign(bytes), Rid);
        Assert.Equal(new VerifiedUpdateHandoff(ReleaseVersion.Parse("1.2.0").Value, Artifact("1.2.0", Rid), 11),
            result.Value);
    }

    [Fact]
    public void ChangingEvenInsignificantWhitespaceInvalidatesTheDetachedSignature()
    {
        var bytes = Manifest();
        var signature = Sign(bytes);
        byte[] changed = [.. bytes, (byte)'\n'];
        Assert.True(ReleaseManifest.ParseAndValidate(changed).IsSuccess);
        Assert.IsType<SecurityViolationError>(Verifier(_ring).Verify(changed, signature, Rid).Error);
    }

    [Theory]
    [InlineData("active")]
    [InlineData("unknown")]
    public void UntrustedSignerCannotUseEitherAKnownOrUnknownKeyId(string keyId)
    {
        using var stranger = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var bytes = Manifest();
        Assert.IsType<SecurityViolationError>(Verifier(_ring).Verify(bytes, Sign(bytes, keyId, stranger), Rid).Error);
    }

    [Theory]
    [InlineData(-1, 11)]
    [InlineData(0, 11)]
    [InlineData(60, 9)]
    public void ExpiryAndSequenceAreCheckedAgainstTheClockAndInstalledState(int remainingSeconds, long sequence)
    {
        var bytes = Manifest(sequence: sequence, expires: Instant.AddSeconds(remainingSeconds));
        Assert.IsType<SecurityViolationError>(Verifier(_ring).Verify(bytes, Sign(bytes), Rid).Error);
    }

    [Fact]
    public void StablePolicyRefusesASignedBeta()
    {
        var bytes = Manifest("1.2.0-beta.1", channel: ReleaseChannel.Beta);
        Assert.IsType<ForbiddenError>(Verifier(_ring).Verify(bytes, Sign(bytes), Rid).Error);
    }

    [Theory]
    [InlineData("1.1.0")]
    [InlineData("1.0.0")]
    public void StablePolicyRefusesReinstallationAndDowngrade(string version)
    {
        var bytes = Manifest(version);
        Assert.IsType<BusinessRuleError>(Verifier(_ring).Verify(bytes, Sign(bytes), Rid).Error);
    }

    [Fact]
    public void ThreeReleasesRotateFromActiveThroughNextAndRejectTheRetiredSigner()
    {
        using var next = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var overlap = PinnedReleaseTrust.CreatePinnedTrustRing("active", _active.ExportSubjectPublicKeyInfoPem(),
            "next", next.ExportSubjectPublicKeyInfoPem()).Value;
        var promoted = PinnedReleaseTrust.CreatePinnedTrustRing("next", next.ExportSubjectPublicKeyInfoPem()).Value;

        var first = Manifest("1.2.0", 11);
        Assert.Equal("1.2.0", Verifier(overlap).Verify(first, Sign(first), Rid).Value.TargetVersion.ToString());
        Install("1.2.0", 11);

        var second = Manifest("1.3.0", 12);
        var signature = Sign(second, "next", next);
        Assert.IsType<SecurityViolationError>(Verifier(_ring).Verify(second, signature, Rid).Error);
        Assert.Equal("1.3.0", Verifier(overlap).Verify(second, signature, Rid).Value.TargetVersion.ToString());
        Install("1.3.0", 12);

        var third = Manifest("1.4.0", 13);
        var verifier = Verifier(promoted);
        Assert.Equal("1.4.0", verifier.Verify(third, Sign(third, "next", next), Rid).Value.TargetVersion.ToString());
        Assert.IsType<SecurityViolationError>(verifier.Verify(third, Sign(third), Rid).Error);
    }

    [Fact]
    public void MissingFreshnessOrUnpinnedDownloadOriginIsRefused()
    {
        var noSequence = JsonSerializer.SerializeToUtf8Bytes(
            new ReleaseManifestDocument(1, "1.2.0", ReleaseChannel.Stable, "1.0.0", Instant.AddHours(-1),
                [Artifact("1.2.0", Rid)], ManifestSequence: null, ExpiresAtUtc: Instant.AddHours(1)),
            ReleaseJsonContext.Default.ReleaseManifestDocument);
        Assert.IsType<SecurityViolationError>(Verifier(_ring).Verify(noSequence, Sign(noSequence), Rid).Error);

        var noExpiry = JsonSerializer.SerializeToUtf8Bytes(
            new ReleaseManifestDocument(1, "1.2.0", ReleaseChannel.Stable, "1.0.0", Instant.AddHours(-1),
                [Artifact("1.2.0", Rid)], ManifestSequence: 11, ExpiresAtUtc: null),
            ReleaseJsonContext.Default.ReleaseManifestDocument);
        Assert.IsType<SecurityViolationError>(Verifier(_ring).Verify(noExpiry, Sign(noExpiry), Rid).Error);

        var foreignOrigin = JsonSerializer.SerializeToUtf8Bytes(
            new ReleaseManifestDocument(1, "1.2.0", ReleaseChannel.Stable, "1.0.0", Instant.AddHours(-1),
                [Artifact("1.2.0", Rid, "https://github.com/other/SwitchBoard-releases/releases/download/v1.2.0/switchboard-1.2.0-osx-arm64.zip")],
                ManifestSequence: 11, ExpiresAtUtc: Instant.AddHours(1)),
            ReleaseJsonContext.Default.ReleaseManifestDocument);
        Assert.IsType<SecurityViolationError>(Verifier(_ring).Verify(foreignOrigin, Sign(foreignOrigin), Rid).Error);
    }

    private DetachedUpdaterVerifier Verifier(ReleaseTrustRing? ring) => new(_layout, _files, new UpdateClock(), ring);

    private void Install(string version, long sequence)
    {
        var artifact = Artifact(version, Rid);
        var engine = new EngineBinaryDocument(1, EngineBinarySource.Bundled, artifact.EngineBinarySha256Hex,
            artifact.EngineVersion, artifact.EngineVersion, Instant);
        var slot = new ReleaseSlot(version, artifact, engine);
        _files.Write(_layout.ReleaseStatePath, new ReleaseState(1, slot, null, Instant, sequence),
            RootJsonContext.Default.ReleaseState);
    }

    private static ReleaseArtifactRecord Artifact(string version, string rid, string? downloadUrl = null) =>
        new(rid, $"switchboard-{version}-{rid}.zip", 8192, new('a', 64), new('b', 64), new('c', 64),
            new('d', 64), new('e', 64), "1.19.0", new('f', 64), new('1', 64), 4096,
            DownloadUrl: downloadUrl ?? $"{PinnedReleaseTrust.DefaultDownloadUrlPrefix}v{version}/switchboard-{version}-{rid}.zip");

    private static byte[] Manifest(string version = "1.2.0", long sequence = 11, DateTimeOffset? expires = null,
        ReleaseChannel channel = ReleaseChannel.Stable)
    {
        var document = new ReleaseManifestDocument(1, version, channel, "1.0.0", Instant.AddHours(-1),
            [Artifact(version, "osx-x64"), Artifact(version, Rid)], ManifestSequence: sequence,
            ExpiresAtUtc: expires ?? Instant.AddHours(1));
        return JsonSerializer.SerializeToUtf8Bytes(document, ReleaseJsonContext.Default.ReleaseManifestDocument);
    }

    private byte[] Sign(byte[] bytes, string keyId = "active", ECDsa? key = null) =>
        ReleaseSignatureVerifier.SignManifestForTooling(bytes, keyId, key ?? _active).Value;

    private sealed class UpdateClock : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => Instant;
    }

    public void Dispose()
    {
        _active.Dispose();
        Directory.Delete(_layout.RootPrefix, recursive: true);
    }
}
