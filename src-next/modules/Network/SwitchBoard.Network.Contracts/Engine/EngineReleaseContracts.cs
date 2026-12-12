namespace SwitchBoard.Network.Contracts.Engine;

/// <summary>
/// Supported macOS target architectures for bundled engine binaries.
/// </summary>
public enum EnginePlatformRid
{
    OsxArm64 = 1,
    OsxX64 = 2,
}

/// <summary>
/// Release-manifest descriptor pinning an upstream compressed engine archive.
/// </summary>
public sealed record EngineReleaseDescriptor(
    string Version,
    string RuntimeIdentifier,
    string ArchiveFileName,
    long ArchiveSizeBytes,
    string ArchiveSha256Hex,
    string DownloadUrl,
    string LicenseSpdx,
    DateTimeOffset PublishedAtUtc);

/// <summary>
/// Dual-digest pin recording both the upstream compressed archive SHA-256 and the extracted Mach-O executable SHA-256.
/// </summary>
// SECURITY INVARIANT: INV-ENGINE-PINNED
// Releases record both archive and extracted binary digests so SwitchBoard.Root verifies the executable before every launch.
public sealed record EngineBinaryPin(
    string Version,
    string RuntimeIdentifier,
    string ArchiveSha256Hex,
    string ExtractedBinarySha256Hex,
    long ExtractedBinarySizeBytes);
