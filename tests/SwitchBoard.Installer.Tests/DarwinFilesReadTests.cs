using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;
using SwitchBoard.Installer.System;

namespace SwitchBoard.Installer.Tests;

public sealed class DarwinFilesReadTests
{
    private const int ReadFlags = Native.CloseOnExec | Native.NonBlocking | Native.NoFollowAnywhere;

    [Fact]
    public void ReadAtHonorsExplicitOffsetsOnNonBlockingDescriptors()
    {
        var dir = CreateTempDir();
        try
        {
            var path = Path.Combine(dir, "offsets.bin");
            var payload = new byte[128];
            for (var i = 0; i < payload.Length; i++)
            {
                payload[i] = (byte)i;
            }

            File.WriteAllBytes(path, payload);

            using var handle = OpenNonBlocking(path);
            var slice = new byte[32];

            Assert.Equal(32, Native.ReadAt(handle, slice, 32));
            Assert.Equal(payload.AsSpan(32, 32).ToArray(), slice);

            Assert.Equal(32, Native.ReadAt(handle, slice, 0));
            Assert.Equal(payload.AsSpan(0, 32).ToArray(), slice);

            Assert.Equal(32, Native.ReadAt(handle, slice, 0));
            Assert.Equal(payload.AsSpan(0, 32).ToArray(), slice);

            Assert.Equal(0, Native.ReadAt(handle, Span<byte>.Empty, 0));
            Assert.Throws<ArgumentOutOfRangeException>(() => Native.ReadAt(handle, slice, -1));
        }
        finally
        {
            DeleteTempDir(dir);
        }
    }

    [Theory]
    [InlineData(64)]
    [InlineData(96 * 1024)]
    public void HashOpenFileSinglePassValidatesMachOHeaderAndHashesMultiChunkNonBlockingFile(int length)
    {
        var dir = CreateTempDir();
        try
        {
            var path = Path.Combine(dir, $"macho-{length}.bin");
            var payload = BuildMachOPayload(length, NativeCpuType(), fileType: 2u);
            var expectedSha = Convert.ToHexStringLower(SHA256.HashData(payload));
            File.WriteAllBytes(path, payload);

            using var handle = OpenNonBlocking(path);

            var preRead = new byte[32];
            Assert.Equal(32, Native.ReadAt(handle, preRead, 0));
            Assert.Equal(payload.AsSpan(0, 32).ToArray(), preRead);

            var actualSha = DarwinFiles.HashOpenFile(handle, payload.Length, 256 * 1024, "Refusing non-Mach-O.");
            Assert.Equal(expectedSha, actualSha);

            var bounded = DarwinFiles.ReadBounded(handle, 256 * 1024);
            Assert.Equal(payload, bounded);
        }
        finally
        {
            DeleteTempDir(dir);
        }
    }

    [Fact]
    public void HashOpenFileRejectsNonMachOShortWrongArchAndNonExecutableFiles()
    {
        const string expectedError = "Refusing to remove non-Mach-O binary 'bin/test'.";
        var dir = CreateTempDir();
        try
        {
            var wrongCpu = NativeCpuType() == 0x0100000Cu ? 0x01000007u : 0x0100000Cu;
            var shell = Encoding.UTF8.GetBytes("#!/bin/sh\necho not a mach-o executable payload for testing 000000\n");
            var shortFile = BuildMachOPayload(16, NativeCpuType(), fileType: 2u);
            var wrongArch = BuildMachOPayload(64, wrongCpu, fileType: 2u);
            var dylib = BuildMachOPayload(64, NativeCpuType(), fileType: 6u);

            (string Name, byte[] Bytes)[] cases =
            [
                ("shell.sh", shell),
                ("short.bin", shortFile),
                ("wrong-arch.bin", wrongArch),
                ("dylib.bin", dylib),
            ];

            foreach (var (name, bytes) in cases)
            {
                var path = Path.Combine(dir, name);
                File.WriteAllBytes(path, bytes);
                using var handle = OpenNonBlocking(path);
                var ex = Assert.Throws<IOException>(
                    () => DarwinFiles.HashOpenFile(handle, bytes.Length, 64 * 1024, expectedError));
                Assert.Equal(expectedError, ex.Message);
            }
        }
        finally
        {
            DeleteTempDir(dir);
        }
    }

    private static uint NativeCpuType() => RuntimeInformation.ProcessArchitecture switch
    {
        Architecture.Arm64 => 0x0100000Cu,
        Architecture.X64 => 0x01000007u,
        var other => throw new PlatformNotSupportedException($"Unsupported architecture {other}."),
    };

    private static byte[] BuildMachOPayload(int length, uint cpuType, uint fileType)
    {
        var data = new byte[length];
        for (var i = 0; i < data.Length; i++)
        {
            data[i] = (byte)((i * 31 + 7) & 0xFF);
        }

        if (length >= 4)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(0, 4), 0xFEEDFACFu);
        }

        if (length >= 8)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(4, 4), cpuType);
        }

        if (length >= 16)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(12, 4), fileType);
        }

        return data;
    }

    private static SafeFileHandle OpenNonBlocking(string path)
    {
        var fd = Native.Open(path, ReadFlags);
        Assert.True(fd >= 0, $"Native.Open failed for {path} with errno {Marshal.GetLastPInvokeError()}.");
        return new SafeFileHandle(fd, ownsHandle: true);
    }

    private static string CreateTempDir()
    {
        var raw = Path.Combine(Path.GetTempPath(), $"sb-darwin-read-{Guid.NewGuid():N}");
        var canonical = raw.StartsWith("/var/", StringComparison.OrdinalIgnoreCase) ||
            raw.StartsWith("/tmp/", StringComparison.OrdinalIgnoreCase)
                ? "/private" + raw
                : raw;
        Directory.CreateDirectory(canonical);
        return canonical;
    }

    private static void DeleteTempDir(string path)
    {
        if (Directory.Exists(path))
        {
            Directory.Delete(path, recursive: true);
        }
    }
}
