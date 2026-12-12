using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Domain.Engine;

namespace SwitchBoard.Network.Mihomo.Control;

public sealed record EngineExecutable(string Path, string Sha256Hex, long? SizeBytes = null);

public static class MihomoBinaryVerifier
{
    private const int MaxBytes = 256 * 1024 * 1024;

    // SECURITY INVARIANT: INV-ENGINE-PINNED
    // Inspect and hash the same bounded descriptor immediately before each start, including offline validation.
    public static Result<string> Verify(string enginePath, string expectedSha256Hex, long? expectedSizeBytes = null)
    {
        if (!MihomoReleaseCatalog.IsSha256Hex(expectedSha256Hex) || expectedSizeBytes is <= 0 or > MaxBytes)
        {
            return new BinaryIntegrityError("Invalid engine executable pin.");
        }

        try
        {
            using var file = EngineFiles.OpenRegular(enginePath, MaxBytes);
            var size = file.Length;
            if (size is < 32 or > MaxBytes || (expectedSizeBytes.HasValue && size != expectedSizeBytes))
            {
                return new BinaryIntegrityError("Unexpected engine executable size.");
            }

            Span<byte> header = stackalloc byte[32];
            file.ReadExactly(header);
            var cpu = RuntimeInformation.ProcessArchitecture switch
            {
                Architecture.Arm64 => 0x0100000C,
                Architecture.X64 => 0x01000007,
                _ => 0,
            };

            if (cpu == 0 || BinaryPrimitives.ReadUInt32LittleEndian(header) != 0xFEEDFACF
                || BinaryPrimitives.ReadInt32LittleEndian(header[4..]) != cpu
                || BinaryPrimitives.ReadInt32LittleEndian(header[12..]) != 2)
            {
                return new BinaryIntegrityError("The engine is not a native 64-bit Mach-O executable.");
            }

            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            hash.AppendData(header);
            var buffer = new byte[64 * 1024];
            for (var remaining = size - header.Length; remaining > 0;)
            {
                var count = (int)Math.Min(remaining, buffer.Length);
                file.ReadExactly(buffer.AsSpan(0, count));
                hash.AppendData(buffer, 0, count);
                remaining -= count;
            }

            var digest = hash.GetHashAndReset();
            if (file.ReadByte() != -1 || !CryptographicOperations.FixedTimeEquals(digest, Convert.FromHexString(expectedSha256Hex)))
            {
                return new BinaryIntegrityError("The engine executable does not match the pinned digest.");
            }

            return Convert.ToHexStringLower(digest);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException or CryptographicException)
        {
            return new BinaryIntegrityError("The engine executable could not be verified.");
        }
    }
}
