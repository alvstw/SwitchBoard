using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Internal.Engine;
using SwitchBoard.Network.Mihomo;

namespace SwitchBoard.Network.Tests;

public sealed class MihomoReleaseCatalogTests
{
    private const string ValidSyntheticBinarySha256 =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    private const string AlternateSyntheticBinarySha256 =
        "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    private const long ValidSyntheticBinarySize = 35_000_000L;

    [Fact]
    public void PinnedRelease_MatchesMihomoV1_19_36Constants()
    {
        Assert.Equal("v1.19.36", MihomoReleaseCatalog.PinnedVersion);
        Assert.Equal("https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.36", MihomoReleaseCatalog.ReleasePageUrl);
        Assert.Equal("GPL-3.0", MihomoReleaseCatalog.LicenseSpdx);
        Assert.Equal(new DateTimeOffset(2026, 12, 24, 13, 46, 1, TimeSpan.Zero), MihomoReleaseCatalog.PublishedAtUtc);

        Assert.Equal("mihomo-darwin-arm64-v1.19.36.gz", MihomoReleaseCatalog.Arm64.ArchiveFileName);
        Assert.Equal("49ef7ee8877093f645c1c3b233af7846411591fca2c02c95e9626ae558536acb", MihomoReleaseCatalog.Arm64.ArchiveSha256Hex);
        Assert.Equal(22_903_729L, MihomoReleaseCatalog.Arm64.ArchiveSizeBytes);
        Assert.Equal(
            "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.36/mihomo-darwin-arm64-v1.19.36.gz",
            MihomoReleaseCatalog.Arm64.DownloadUrl);

        Assert.Equal("mihomo-darwin-amd64-v1.19.36.gz", MihomoReleaseCatalog.X64.ArchiveFileName);
        Assert.Equal("d6a4947b68651be583b503eac1e7bd1f5e3e735e338c373738c6673a423cac95", MihomoReleaseCatalog.X64.ArchiveSha256Hex);
        Assert.Equal(24_603_785L, MihomoReleaseCatalog.X64.ArchiveSizeBytes);
        Assert.Equal(
            "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.36/mihomo-darwin-amd64-v1.19.36.gz",
            MihomoReleaseCatalog.X64.DownloadUrl);

        IEngineBinaryCatalog catalog = new MihomoReleaseCatalog();
        Assert.Equal(MihomoReleaseCatalog.Arm64, catalog.GetPinnedRelease(EnginePlatformRid.OsxArm64));
        Assert.Equal(MihomoReleaseCatalog.X64, catalog.GetPinnedRelease(EnginePlatformRid.OsxX64));
        Assert.Equal(2, catalog.GetAllPinnedReleases().Count);
        Assert.Throws<ArgumentOutOfRangeException>(() => catalog.GetPinnedRelease((EnginePlatformRid)99));
    }

    [Theory]
    [InlineData("osx-arm64", true)]
    [InlineData("osx-x64", true)]
    [InlineData("linux-x64", false)]
    [InlineData("win-x64", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void TryGetByRuntimeIdentifier_OnlyResolvesSupportedMacOsArchitectures(string? rid, bool expectedFound)
    {
        var found = MihomoReleaseCatalog.TryGetByRuntimeIdentifier(rid, out var descriptor);
        Assert.Equal(expectedFound, found);
        Assert.Equal(expectedFound, descriptor is not null);
    }

    [Theory]
    [InlineData("49ef7ee8877093f645c1c3b233af7846411591fca2c02c95e9626ae558536acb", true)]
    [InlineData("49EF7EE8877093F645C1C3B233AF7846411591FCA2C02C95E9626AE558536ACB", false)]
    [InlineData("82964a17", false)]
    [InlineData("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", false)]
    [InlineData(null, false)]
    public void IsSha256Hex_Requires64LowercaseHexChars(string? hex, bool expectedValid)
    {
        Assert.Equal(expectedValid, MihomoReleaseCatalog.IsSha256Hex(hex));
    }

    [Fact]
    public void EngineBinaryPin_AcceptsAndVerifiesValidDualHashPinsForArm64AndX64()
    {
        IEngineBinaryCatalog catalog = new MihomoReleaseCatalog();

        var arm64Pin = MihomoReleaseCatalog.CreateBinaryPin(
            EnginePlatformRid.OsxArm64,
            ValidSyntheticBinarySha256,
            ValidSyntheticBinarySize);
        Assert.True(arm64Pin.IsSuccess);
        Assert.True(MihomoReleaseCatalog.IsValidPin(arm64Pin.Value));
        Assert.True(catalog.VerifyBinaryPin(arm64Pin.Value, ValidSyntheticBinarySha256, ValidSyntheticBinarySize).IsSuccess);

        var x64Pin = MihomoReleaseCatalog.CreateBinaryPin(
            MihomoReleaseCatalog.X64RuntimeIdentifier,
            ValidSyntheticBinarySha256,
            ValidSyntheticBinarySize);
        Assert.True(x64Pin.IsSuccess);
        Assert.True(MihomoReleaseCatalog.IsValidPin(x64Pin.Value));
        Assert.True(MihomoReleaseCatalog.VerifyBinaryPin(x64Pin.Value, ValidSyntheticBinarySha256, ValidSyntheticBinarySize).IsSuccess);

        // CreateBinaryPin refuses unsupported RID, invalid hex, and non-positive size.
        Assert.IsType<ValidationFailedError>(MihomoReleaseCatalog.CreateBinaryPin("linux-x64", ValidSyntheticBinarySha256, ValidSyntheticBinarySize).Error);
        Assert.IsType<ValidationFailedError>(MihomoReleaseCatalog.CreateBinaryPin((EnginePlatformRid)99, ValidSyntheticBinarySha256, ValidSyntheticBinarySize).Error);
        Assert.IsType<ValidationFailedError>(MihomoReleaseCatalog.CreateBinaryPin(EnginePlatformRid.OsxArm64, "SHORT", ValidSyntheticBinarySize).Error);
        Assert.IsType<ValidationFailedError>(MihomoReleaseCatalog.CreateBinaryPin(EnginePlatformRid.OsxArm64, ValidSyntheticBinarySha256, 0).Error);
    }

    [Theory]
    [InlineData("v1.19.35", MihomoReleaseCatalog.Arm64RuntimeIdentifier, MihomoReleaseCatalog.Arm64ArchiveSha256Hex, ValidSyntheticBinarySha256, ValidSyntheticBinarySize)]
    [InlineData(MihomoReleaseCatalog.PinnedVersion, "linux-x64", MihomoReleaseCatalog.Arm64ArchiveSha256Hex, ValidSyntheticBinarySha256, ValidSyntheticBinarySize)]
    [InlineData(MihomoReleaseCatalog.PinnedVersion, MihomoReleaseCatalog.Arm64RuntimeIdentifier, MihomoReleaseCatalog.X64ArchiveSha256Hex, ValidSyntheticBinarySha256, ValidSyntheticBinarySize)]
    [InlineData(MihomoReleaseCatalog.PinnedVersion, MihomoReleaseCatalog.Arm64RuntimeIdentifier, "0000000000000000000000000000000000000000000000000000000000000000", ValidSyntheticBinarySha256, ValidSyntheticBinarySize)]
    [InlineData(MihomoReleaseCatalog.PinnedVersion, MihomoReleaseCatalog.Arm64RuntimeIdentifier, MihomoReleaseCatalog.Arm64ArchiveSha256Hex, "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF", ValidSyntheticBinarySize)]
    [InlineData(MihomoReleaseCatalog.PinnedVersion, MihomoReleaseCatalog.Arm64RuntimeIdentifier, MihomoReleaseCatalog.Arm64ArchiveSha256Hex, "short", ValidSyntheticBinarySize)]
    [InlineData(MihomoReleaseCatalog.PinnedVersion, MihomoReleaseCatalog.Arm64RuntimeIdentifier, MihomoReleaseCatalog.Arm64ArchiveSha256Hex, "", ValidSyntheticBinarySize)]
    [InlineData(MihomoReleaseCatalog.PinnedVersion, MihomoReleaseCatalog.Arm64RuntimeIdentifier, MihomoReleaseCatalog.Arm64ArchiveSha256Hex, ValidSyntheticBinarySha256, 0L)]
    [InlineData(MihomoReleaseCatalog.PinnedVersion, MihomoReleaseCatalog.Arm64RuntimeIdentifier, MihomoReleaseCatalog.Arm64ArchiveSha256Hex, ValidSyntheticBinarySha256, -42L)]
    public void EngineBinaryPin_RejectsMismatchedVersionRidArchiveBinaryHashOrSize(
        string version,
        string rid,
        string archiveSha256,
        string binarySha256,
        long binarySizeBytes)
    {
        var pin = new EngineBinaryPin(version, rid, archiveSha256, binarySha256, binarySizeBytes);
        Assert.False(MihomoReleaseCatalog.IsValidPin(pin));

        var verification = MihomoReleaseCatalog.VerifyBinaryPin(pin, ValidSyntheticBinarySha256, ValidSyntheticBinarySize);
        Assert.True(verification.IsFailure);
        Assert.IsType<BinaryIntegrityError>(verification.Error);
        Assert.Equal(ErrorCode.SecurityViolation, verification.Error.Code);
    }

    [Fact]
    public void VerifyBinaryPin_RefusesObservedDigestMismatchSizeMismatchAndInvalidHex()
    {
        var pin = MihomoReleaseCatalog.CreateBinaryPin(
            EnginePlatformRid.OsxArm64,
            ValidSyntheticBinarySha256,
            ValidSyntheticBinarySize).Value;

        Assert.IsType<BinaryIntegrityError>(
            MihomoReleaseCatalog.VerifyBinaryPin(pin, AlternateSyntheticBinarySha256, ValidSyntheticBinarySize).Error);
        Assert.IsType<BinaryIntegrityError>(
            MihomoReleaseCatalog.VerifyBinaryPin(pin, ValidSyntheticBinarySha256.ToUpperInvariant(), ValidSyntheticBinarySize).Error);
        Assert.IsType<BinaryIntegrityError>(
            MihomoReleaseCatalog.VerifyBinaryPin(pin, "short", ValidSyntheticBinarySize).Error);
        Assert.IsType<BinaryIntegrityError>(
            MihomoReleaseCatalog.VerifyBinaryPin(pin, ValidSyntheticBinarySha256, ValidSyntheticBinarySize + 1).Error);
        Assert.IsType<BinaryIntegrityError>(
            MihomoReleaseCatalog.VerifyBinaryPin(pin, ValidSyntheticBinarySha256, 0).Error);
        Assert.IsType<BinaryIntegrityError>(
            MihomoReleaseCatalog.VerifyBinaryPin(pin, ValidSyntheticBinarySha256, -1).Error);
        Assert.False(MihomoReleaseCatalog.IsValidPin(null));
    }
}
