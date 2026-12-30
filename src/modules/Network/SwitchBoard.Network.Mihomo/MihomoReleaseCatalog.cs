using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Internal.Engine;

namespace SwitchBoard.Network.Mihomo;

/// <summary>
/// Pinned official upstream <c>mihomo v1.19.36</c> release catalog and dual-digest Mach-O binary pin verifier.
/// </summary>
// SECURITY INVARIANT: INV-ENGINE-PINNED
// Release builds, fresh installs, synthetic rehearsals, and tests pin strictly to this exact mihomo release.
// Signed upgrades authenticated by PinnedReleaseTrust trust the signed manifest's dual engine pins.
public sealed class MihomoReleaseCatalog : IEngineBinaryCatalog
{
    public const string PinnedVersion = "v1.19.36";

    public const string ReleasePageUrl = "https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.36";

    public const string LicenseSpdx = "GPL-3.0";

    public const string Arm64RuntimeIdentifier = "osx-arm64";

    public const string Arm64ArchiveFileName = "mihomo-darwin-arm64-v1.19.36.gz";

    public const long Arm64ArchiveSizeBytes = 22_903_729L;

    public const string Arm64ArchiveSha256Hex = "49ef7ee8877093f645c1c3b233af7846411591fca2c02c95e9626ae558536acb";

    public const string Arm64DownloadUrl =
        "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.36/mihomo-darwin-arm64-v1.19.36.gz";

    public const string X64RuntimeIdentifier = "osx-x64";

    public const string X64ArchiveFileName = "mihomo-darwin-amd64-v1.19.36.gz";

    public const long X64ArchiveSizeBytes = 24_603_785L;

    public const string X64ArchiveSha256Hex = "d6a4947b68651be583b503eac1e7bd1f5e3e735e338c373738c6673a423cac95";

    public const string X64DownloadUrl =
        "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.36/mihomo-darwin-amd64-v1.19.36.gz";

    public static readonly DateTimeOffset PublishedAtUtc = new(2026, 12, 24, 13, 46, 1, TimeSpan.Zero);

    public static EngineReleaseDescriptor Arm64 { get; } = new(
        PinnedVersion,
        Arm64RuntimeIdentifier,
        Arm64ArchiveFileName,
        Arm64ArchiveSizeBytes,
        Arm64ArchiveSha256Hex,
        Arm64DownloadUrl,
        LicenseSpdx,
        PublishedAtUtc);

    public static EngineReleaseDescriptor X64 { get; } = new(
        PinnedVersion,
        X64RuntimeIdentifier,
        X64ArchiveFileName,
        X64ArchiveSizeBytes,
        X64ArchiveSha256Hex,
        X64DownloadUrl,
        LicenseSpdx,
        PublishedAtUtc);

    public static IReadOnlyList<EngineReleaseDescriptor> All { get; } = [Arm64, X64];

    public EngineReleaseDescriptor GetPinnedRelease(EnginePlatformRid platform) => platform switch
    {
        EnginePlatformRid.OsxArm64 => Arm64,
        EnginePlatformRid.OsxX64 => X64,
        _ => throw new ArgumentOutOfRangeException(
            nameof(platform),
            platform,
            "Unsupported macOS engine target architecture."),
    };

    public IReadOnlyList<EngineReleaseDescriptor> GetAllPinnedReleases() => All;

    UnitResult IEngineBinaryCatalog.VerifyBinaryPin(
        EngineBinaryPin pin,
        string observedExecutableSha256Hex,
        long observedExecutableSizeBytes) =>
        VerifyBinaryPin(pin, observedExecutableSha256Hex, observedExecutableSizeBytes);

    public static bool TryGetByRuntimeIdentifier(
        string? runtimeIdentifier,
        [NotNullWhen(true)] out EngineReleaseDescriptor? descriptor)
    {
        descriptor = runtimeIdentifier switch
        {
            Arm64RuntimeIdentifier => Arm64,
            X64RuntimeIdentifier => X64,
            _ => null,
        };

        return descriptor is not null;
    }

    public static bool IsSha256Hex(string? value)
    {
        if (value is null || value.Length != NetworkLimits.DigestHexLength)
        {
            return false;
        }

        foreach (var ch in value)
        {
            if (ch is not ((>= '0' and <= '9') or (>= 'a' and <= 'f')))
            {
                return false;
            }
        }

        return true;
    }

    public static Result<EngineBinaryPin> CreateBinaryPin(
        EnginePlatformRid platform,
        string extractedBinarySha256Hex,
        long extractedBinarySizeBytes)
    {
        var descriptor = platform switch
        {
            EnginePlatformRid.OsxArm64 => Arm64,
            EnginePlatformRid.OsxX64 => X64,
            _ => null,
        };

        if (descriptor is null)
        {
            return new ValidationFailedError("Unsupported macOS engine target architecture.");
        }

        return CreateBinaryPinForDescriptor(descriptor, extractedBinarySha256Hex, extractedBinarySizeBytes);
    }

    public static Result<EngineBinaryPin> CreateBinaryPin(
        string? runtimeIdentifier,
        string extractedBinarySha256Hex,
        long extractedBinarySizeBytes)
    {
        if (!TryGetByRuntimeIdentifier(runtimeIdentifier, out var descriptor))
        {
            return new ValidationFailedError("Unsupported macOS engine runtime identifier.");
        }

        return CreateBinaryPinForDescriptor(descriptor, extractedBinarySha256Hex, extractedBinarySizeBytes);
    }

    public static bool IsValidPin(EngineBinaryPin? pin) =>
        pin is not null && ValidatePinMetadata(pin).IsSuccess;

    // SECURITY INVARIANT: INV-ENGINE-PINNED
    // Verifies that the pin matches the compiled-in v1.19.36 archive digest for the architecture and that the
    // observed executable SHA-256 and positive byte length match the pinned extracted Mach-O digest in constant time.
    public static UnitResult VerifyBinaryPin(
        EngineBinaryPin pin,
        string observedExecutableSha256Hex,
        long observedExecutableSizeBytes)
    {
        if (pin is null)
        {
            return new BinaryIntegrityError("Engine binary pin must not be null.");
        }

        if (ValidatePinMetadata(pin).TryGetError(out var metadataError))
        {
            return metadataError;
        }

        if (!IsSha256Hex(observedExecutableSha256Hex))
        {
            return new BinaryIntegrityError(
                $"Observed engine executable SHA-256 must be {NetworkLimits.DigestHexLength} lowercase hexadecimal characters.");
        }

        if (observedExecutableSizeBytes <= 0 || observedExecutableSizeBytes != pin.ExtractedBinarySizeBytes)
        {
            return new BinaryIntegrityError(
                "Observed engine executable size does not match the pinned release manifest.");
        }

        if (!FixedTimeEqualsAsciiHex(pin.ExtractedBinarySha256Hex, observedExecutableSha256Hex))
        {
            return new BinaryIntegrityError(
                "Observed engine executable SHA-256 does not match the pinned release manifest.");
        }

        return UnitResult.Success();
    }

    private static Result<EngineBinaryPin> CreateBinaryPinForDescriptor(
        EngineReleaseDescriptor descriptor,
        string extractedBinarySha256Hex,
        long extractedBinarySizeBytes)
    {
        if (!IsSha256Hex(extractedBinarySha256Hex))
        {
            return new ValidationFailedError(
                $"Extracted engine binary SHA-256 must be {NetworkLimits.DigestHexLength} lowercase hexadecimal characters.");
        }

        if (extractedBinarySizeBytes <= 0)
        {
            return new ValidationFailedError("Extracted engine binary size must be positive.");
        }

        return Result.Success(
            new EngineBinaryPin(
                descriptor.Version,
                descriptor.RuntimeIdentifier,
                descriptor.ArchiveSha256Hex,
                extractedBinarySha256Hex,
                extractedBinarySizeBytes));
    }

    private static UnitResult ValidatePinMetadata(EngineBinaryPin pin)
    {
        if (!string.Equals(pin.Version, PinnedVersion, StringComparison.Ordinal))
        {
            return new BinaryIntegrityError(
                $"Engine binary pin version mismatch: expected '{PinnedVersion}'.");
        }

        if (!TryGetByRuntimeIdentifier(pin.RuntimeIdentifier, out var expectedRelease))
        {
            return new BinaryIntegrityError(
                "Engine binary pin runtime identifier is not a supported macOS architecture.");
        }

        if (!IsSha256Hex(pin.ArchiveSha256Hex)
            || !FixedTimeEqualsAsciiHex(expectedRelease.ArchiveSha256Hex, pin.ArchiveSha256Hex))
        {
            return new BinaryIntegrityError(
                "Engine binary pin archive SHA-256 does not match the pinned upstream release.");
        }

        if (!IsSha256Hex(pin.ExtractedBinarySha256Hex))
        {
            return new BinaryIntegrityError(
                $"Engine binary pin extracted SHA-256 must be {NetworkLimits.DigestHexLength} lowercase hexadecimal characters.");
        }

        if (pin.ExtractedBinarySizeBytes <= 0)
        {
            return new BinaryIntegrityError("Engine binary pin extracted size must be positive.");
        }

        return UnitResult.Success();
    }

    private static bool FixedTimeEqualsAsciiHex(string expectedHex, string observedHex)
    {
        if (expectedHex.Length != NetworkLimits.DigestHexLength
            || observedHex.Length != NetworkLimits.DigestHexLength)
        {
            return false;
        }

        Span<byte> expectedBytes = stackalloc byte[NetworkLimits.DigestHexLength];
        Span<byte> observedBytes = stackalloc byte[NetworkLimits.DigestHexLength];

        for (var i = 0; i < NetworkLimits.DigestHexLength; i++)
        {
            var expectedChar = expectedHex[i];
            var observedChar = observedHex[i];
            if (expectedChar > 0x7F || observedChar > 0x7F)
            {
                return false;
            }

            expectedBytes[i] = (byte)expectedChar;
            observedBytes[i] = (byte)observedChar;
        }

        return CryptographicOperations.FixedTimeEquals(expectedBytes, observedBytes);
    }
}
