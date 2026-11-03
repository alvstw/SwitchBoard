using System.Security.Cryptography;
using System.Runtime.InteropServices;
using System.Text;

// The zip's identity travels with it, from the build or the earlier release's tag to where it is used.
sealed record ReleaseZip(string File, string Sha256);

static partial class ReleaseFiles
{
    // The override exists for tests, so their scratch stays in the fixture. It must make none of the
    // tool's guarantees weaker than /private/tmp does without it. Resolve links before trusting ancestry.
    // SECURITY INVARIANT: another account cannot replace a scratch pathname through its temporary root.
    // The root is this account's private directory; each ancestor is root's or this account's, and shared
    // write permission is accepted only with the sticky bit that prevents renaming another owner's entry.
    public static string TemporaryRoot(string asked)
    {
        var pointer = RealPath(asked, 0);
        if (pointer == 0) throw new InvalidDataException("SWITCHBOARD_RELEASE_TEMP could not be resolved to a real directory. Nothing was made.");
        string real;
        try { real = Marshal.PtrToStringUTF8(pointer) ?? throw new InvalidDataException("SWITCHBOARD_RELEASE_TEMP has no real path. Nothing was made."); }
        finally { Free(pointer); }
        var account = EffectiveUser();
        for (var path = real; ; path = Path.GetDirectoryName(path)!)
        {
            // Read the opened directory, through no link anywhere, so a changed link is a refusal.
            var descriptor = Open(path, 0x0004 | 0x00100000 | 0x01000000 | 0x20000000);
            if (descriptor < 0) throw new InvalidDataException($"SWITCHBOARD_RELEASE_TEMP: {path} could not be opened as a real directory. Nothing was made.");
            using var opened = new Microsoft.Win32.SafeHandles.SafeFileHandle(descriptor, ownsHandle: true);
            var result = RuntimeInformation.ProcessArchitecture == Architecture.X64 ? StatusOnIntel(descriptor, out var status) : Status(descriptor, out status);
            var root = path == real;
            if (result != 0 || (status.Mode & 0xF000) != 0x4000
                || (root ? status.Owner != account || (status.Mode & 0x003F) != 0
                    : status.Owner != 0 && status.Owner != account || (status.Mode & 0x0012) != 0 && (status.Mode & 0x0200) == 0))
            {
                throw new InvalidDataException($"SWITCHBOARD_RELEASE_TEMP: {path} has unsafe ownership or permissions. It needs an account-owned private directory and root- or account-owned ancestors, with no group or other write permission unless sticky. Nothing was made.");
            }
            if (path == "/") break;
        }
        return real;
    }

    // sys/stat.h: the 144-byte, 64-bit-inode layout is the same on arm64 and x86_64.
    [StructLayout(LayoutKind.Explicit, Size = 144)]
    private struct DirectoryStatus
    {
        [FieldOffset(4)] public ushort Mode;
        [FieldOffset(16)] public uint Owner;
    }

    private const string SystemLibrary = "/usr/lib/libSystem.B.dylib";
    [LibraryImport(SystemLibrary, EntryPoint = "realpath", StringMarshalling = StringMarshalling.Utf8)]
    private static partial nint RealPath(string path, nint buffer);
    [LibraryImport(SystemLibrary, EntryPoint = "free")]
    private static partial void Free(nint pointer);
    [LibraryImport(SystemLibrary, EntryPoint = "geteuid")]
    private static partial uint EffectiveUser();
    [LibraryImport(SystemLibrary, EntryPoint = "open", StringMarshalling = StringMarshalling.Utf8)]
    private static partial int Open(string path, int flags);
    [LibraryImport(SystemLibrary, EntryPoint = "fstat")]
    private static partial int Status(int descriptor, out DirectoryStatus status);
    [LibraryImport(SystemLibrary, EntryPoint = "fstat$INODE64")]
    private static partial int StatusOnIntel(int descriptor, out DirectoryStatus status);

    public static string CopyForVerification(ReleaseZip zip, string directory)
    {
        Directory.CreateDirectory(directory);
        var copy = Path.Combine(directory, Path.GetFileName(zip.File));
        File.Copy(zip.File, copy);
        // SECURITY INVARIANT: verification unpacks only its own copy, held to the identity handed by the
        // build or the earlier release's tag at this boundary, after the copy is made and before it is used.
        var found = Sha256Of(copy);
        if (found != zip.Sha256)
        {
            File.Delete(copy);
            throw new InvalidDataException($"{Path.GetFileName(zip.File)} has SHA-256 {found}, expected {zip.Sha256}. Nothing of it was run.");
        }
        return copy;
    }

    // Short because verification's engine socket has to fit in about a hundred bytes. TMPDIR can name a
    // fixture's own area; the caller resolves links before the installer is given anything beneath it.
    public static string Scratch(string prefix)
    {
        // The fixture can identify this invocation's scratch even if a regression makes it outside the
        // requested area. The private root is unique per invocation; other tools' scratch is never owned.
        var identity = Environment.GetEnvironmentVariable("SWITCHBOARD_RELEASE_TEMP");
        var owner = identity is null ? string.Empty
            : Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(identity)), 0, 8)
                .TrimEnd('=').Replace('+', '-').Replace('/', '_') + ".";
        var directory = Directory.CreateTempSubdirectory(prefix + owner).FullName;
        File.SetUnixFileMode(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        return directory;
    }

    public static string Sha256Of(string file)
    {
        using var content = File.OpenRead(file);
        return Convert.ToHexStringLower(SHA256.HashData(content));
    }

    public static string? Keep(string zipped, string directory, string expectedSha256)
    {
        Directory.CreateDirectory(directory);
        var target = Path.Combine(directory, Path.GetFileName(zipped));
        var arriving = Path.Combine(directory, $".{Path.GetFileName(zipped)}.{Path.GetRandomFileName()[..6]}");
        try
        {
            File.Copy(zipped, arriving);
            // SECURITY INVARIANT: keeping cannot give changed bytes a new identity after verification.
            // The candidate's hash was taken when the zip was made, and that same hash is handed on.
            if (Sha256Of(arriving) != expectedSha256)
            {
                Console.Error.WriteLine($"{target} is not the zip that was verified. Nothing was kept.");
                return null;
            }
            File.Move(arriving, target, overwrite: false);
        }
        catch (IOException) when (File.Exists(target))
        {
            Console.Error.WriteLine($"{target} was kept while this one was being built, and nothing is kept in place of a kept release. This one was not kept.");
            return null;
        }
        finally
        {
            File.Delete(arriving);
        }

        try
        {
            if (Sha256Of(target) == expectedSha256)
            {
                return target;
            }
        }
        catch (Exception failed) when (failed is IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine($"The kept zip could not be checked: {failed.Message}");
        }

        // Only this invocation made target. A failed check removes it, and says when even that cannot be done.
        try
        {
            File.Delete(target);
            Console.Error.WriteLine($"{target} is not the zip that was verified. It was removed again; nothing was kept.");
        }
        catch (Exception failed) when (failed is IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine($"{target} is not the zip that was verified, and could not be removed: {failed.Message} Remove it by hand before trying again.");
        }

        return null;
    }
}
