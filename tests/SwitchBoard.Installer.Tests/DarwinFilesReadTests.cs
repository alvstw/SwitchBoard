using System.Runtime.InteropServices;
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
    public void ReadBoundedReadsSmallAndMultiChunkNonBlockingFilesViaReadAt(int length)
    {
        var dir = CreateTempDir();
        try
        {
            var path = Path.Combine(dir, $"bounded-{length}.bin");
            var payload = new byte[length];
            for (var i = 0; i < payload.Length; i++)
            {
                payload[i] = (byte)((i * 31 + 7) & 0xFF);
            }

            File.WriteAllBytes(path, payload);

            using var handle = OpenNonBlocking(path);

            var preRead = new byte[32];
            Assert.Equal(32, Native.ReadAt(handle, preRead, 0));
            Assert.Equal(payload.AsSpan(0, 32).ToArray(), preRead);

            var bounded = DarwinFiles.ReadBounded(handle, 256 * 1024);
            Assert.Equal(payload, bounded);
        }
        finally
        {
            DeleteTempDir(dir);
        }
    }

    [Fact]
    public void ReadBoundedRejectsFilesExceedingMaxBytes()
    {
        var dir = CreateTempDir();
        try
        {
            var path = Path.Combine(dir, "oversized.bin");
            File.WriteAllBytes(path, Encoding.UTF8.GetBytes(new string('x', 128)));
            using var handle = OpenNonBlocking(path);
            Assert.Throws<IOException>(() => DarwinFiles.ReadBounded(handle, 64));
        }
        finally
        {
            DeleteTempDir(dir);
        }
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
        Directory.CreateDirectory(raw);
        return raw.StartsWith("/var/", StringComparison.Ordinal) || raw.StartsWith("/tmp/", StringComparison.Ordinal)
            ? "/private" + raw
            : raw;
    }

    private static void DeleteTempDir(string dir)
    {
        if (Directory.Exists(dir))
        {
            Directory.Delete(dir, recursive: true);
        }
    }
}
