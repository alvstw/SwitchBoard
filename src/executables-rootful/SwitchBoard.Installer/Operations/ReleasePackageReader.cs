using System.IO.Compression;
using SwitchBoard.Installer.System;
using SwitchBoard.Kernel;
using SwitchBoard.Release;

namespace SwitchBoard.Installer.Operations;

internal interface IReleasePackageReader : IDisposable
{
    byte[] ReadManifestBytes();
    byte[] ReadSignatureBytes();
    byte[] ReadPayloadFile(string relativePath, int maxBytes);
}

internal static class ReleasePackageReader
{
    private const int MaxManifestBytes = 256 * 1024;
    private const int MaxSignatureBytes = 4 * 1024;
    private const int MaxZipEntries = 512;

    internal static IReleasePackageReader Open(ISystem system, string sourcePath)
    {
        var full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(sourcePath));
        if (system.IsExternalRegularFile(full))
        {
            return new ZipReleasePackageReader(system.ReadExternalInputBounded(full, (int)BundleManifest.MaxArchiveDownloadBytes));
        }

        return new DirectoryReleasePackageReader(system, full);
    }

    internal static bool IsAllowedBundleEntry(string relativePath)
    {
        if (string.IsNullOrEmpty(relativePath) ||
            relativePath.StartsWith('/') ||
            relativePath.Contains("..", StringComparison.Ordinal) ||
            relativePath.Contains("//", StringComparison.Ordinal) ||
            relativePath.Contains("/.", StringComparison.Ordinal) ||
            relativePath.Contains('\\') ||
            relativePath.Any(char.IsControl))
        {
            return false;
        }

        if (relativePath is BundleManifest.FileName or BundleManifest.SignatureFileName or "README.md" or
            "bin/switchboard" or "bin/switchboard-daemon" or "bin/switchboard-installer" or
            "bin/switchboard-root" or "engine/mihomo")
        {
            return true;
        }

        if (relativePath.StartsWith("documents/", StringComparison.Ordinal))
        {
            var name = relativePath["documents/".Length..];
            return name.Length > 3 && !name.Contains('/') && name.EndsWith(".md", StringComparison.Ordinal) &&
                name.All(static c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.');
        }

        if (relativePath.StartsWith("dashboard/", StringComparison.Ordinal))
        {
            return relativePath.All(static c => char.IsAsciiLetterOrDigit(c) || c is '/' or '-' or '_' or '.') &&
                Path.GetExtension(relativePath) is ".html" or ".js" or ".mjs" or ".css" or ".svg" or ".png" or
                    ".ico" or ".woff2" or ".json" or ".txt";
        }

        return false;
    }

    private sealed class DirectoryReleasePackageReader(ISystem system, string directory) : IReleasePackageReader
    {
        public byte[] ReadManifestBytes() =>
            system.ReadExternalInputBounded(Path.Combine(directory, BundleManifest.FileName), MaxManifestBytes);

        public byte[] ReadSignatureBytes() =>
            system.ReadExternalInputBounded(Path.Combine(directory, BundleManifest.SignatureFileName), MaxSignatureBytes);

        public byte[] ReadPayloadFile(string relativePath, int maxBytes)
        {
            if (!IsAllowedBundleEntry(relativePath))
            {
                throw new InstallerFailure(new SecurityViolationError("Unexpected release payload entry."));
            }

            return system.ReadExternalInputBounded(Path.Combine(directory, relativePath), maxBytes);
        }

        public void Dispose() { }
    }

    // SECURITY INVARIANT: INV-SIGNED-RELEASES & PRES-ROOT-PLACEMENT
    // Parse a bounded regular-file snapshot in memory without spawning unzip, rejecting symlinks,
    // path traversal, duplicate entries, unexpected files, and decompressed zip bombs.
    private sealed class ZipReleasePackageReader : IReleasePackageReader
    {
        private readonly MemoryStream _stream;
        private readonly ZipArchive _archive;
        private readonly Dictionary<string, ZipArchiveEntry> _entries = new(StringComparer.Ordinal);

        internal ZipReleasePackageReader(byte[] archiveBytes)
        {
            _stream = new MemoryStream(archiveBytes, writable: false);
            ZipArchive? archive = null;
            try
            {
                archive = new ZipArchive(_stream, ZipArchiveMode.Read, leaveOpen: false);
                if (archive.Entries.Count is 0 or > MaxZipEntries)
                {
                    throw new InstallerFailure(new SecurityViolationError("Release archive entry count is invalid."));
                }

                string? sharedRoot = null;
                var fileEntries = new List<(string RawName, ZipArchiveEntry Entry)>(archive.Entries.Count);
                foreach (var entry in archive.Entries)
                {
                    var name = entry.FullName;
                    if (string.IsNullOrEmpty(name) || name.StartsWith('/') || name.Contains('\\') ||
                        name.Contains("..", StringComparison.Ordinal) || name.Any(char.IsControl))
                    {
                        throw new InstallerFailure(new SecurityViolationError("Release archive contains an unsafe entry path."));
                    }

                    // Reject Unix symlink entries (S_IFLNK = 0xA000 in upper 16 bits of ExternalAttributes).
                    var unixMode = (entry.ExternalAttributes >> 16) & 0xF000;
                    if (unixMode == 0xA000)
                    {
                        throw new InstallerFailure(new SecurityViolationError("Release archive must not contain symbolic links."));
                    }

                    if (name.EndsWith('/'))
                    {
                        continue;
                    }

                    fileEntries.Add((name, entry));
                }

                if (fileEntries.Count == 0)
                {
                    throw new InstallerFailure(new SecurityViolationError("Release archive contains no files."));
                }

                // Support both single top-level directory (`switchboard-<ver>-<rid>/...`) and flat archives.
                var firstSlash = fileEntries[0].RawName.IndexOf('/');
                if (firstSlash > 0)
                {
                    var candidatePrefix = fileEntries[0].RawName[..(firstSlash + 1)];
                    if (candidatePrefix.StartsWith("switchboard-", StringComparison.Ordinal) &&
                        candidatePrefix[..^1].All(static c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.') &&
                        fileEntries.All(item => item.RawName.StartsWith(candidatePrefix, StringComparison.Ordinal)))
                    {
                        sharedRoot = candidatePrefix;
                    }
                }

                var seenIgnoreCase = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var (rawName, entry) in fileEntries)
                {
                    var relative = sharedRoot is null ? rawName : rawName[sharedRoot.Length..];
                    if (!IsAllowedBundleEntry(relative) || !seenIgnoreCase.Add(relative) || !_entries.TryAdd(relative, entry))
                    {
                        throw new InstallerFailure(new SecurityViolationError("Release archive contains an unexpected or duplicate entry."));
                    }
                }

                _archive = archive;
            }
            catch
            {
                archive?.Dispose();
                _stream.Dispose();
                throw;
            }
        }

        public byte[] ReadManifestBytes() => ReadEntry(BundleManifest.FileName, MaxManifestBytes);
        public byte[] ReadSignatureBytes() => ReadEntry(BundleManifest.SignatureFileName, MaxSignatureBytes);

        public byte[] ReadPayloadFile(string relativePath, int maxBytes)
        {
            if (!IsAllowedBundleEntry(relativePath))
            {
                throw new InstallerFailure(new SecurityViolationError("Unexpected release payload entry."));
            }

            return ReadEntry(relativePath, maxBytes);
        }

        private byte[] ReadEntry(string relativePath, int maxBytes)
        {
            if (!_entries.TryGetValue(relativePath, out var entry))
            {
                throw new FileNotFoundException($"Missing release archive entry '{relativePath}'.");
            }

            if (entry.Length < 0 || entry.Length > maxBytes)
            {
                throw new InstallerFailure(new SecurityViolationError("Release archive entry exceeds its size limit."));
            }

            using var source = entry.Open();
            using var buffer = new MemoryStream((int)Math.Min(entry.Length, maxBytes));
            var chunk = new byte[Math.Min(65536, Math.Max(4096, maxBytes))];
            long total = 0;
            int read;
            while ((read = source.Read(chunk, 0, chunk.Length)) > 0)
            {
                total += read;
                if (total > maxBytes)
                {
                    throw new InstallerFailure(new SecurityViolationError("Release archive entry exceeded its decompressed size limit."));
                }

                buffer.Write(chunk, 0, read);
            }

            if (total != entry.Length)
            {
                throw new InstallerFailure(new SecurityViolationError("Release archive entry length mismatch."));
            }

            return buffer.ToArray();
        }

        public void Dispose()
        {
            _archive.Dispose();
            _stream.Dispose();
        }
    }
}
