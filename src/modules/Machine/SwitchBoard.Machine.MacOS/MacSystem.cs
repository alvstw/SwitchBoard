using System.Runtime.InteropServices;
using System.Text;

namespace SwitchBoard.Machine.MacOS;

/// <summary>What one call into macOS answered: a value, or the number of the error it failed with.</summary>
/// <param name="Value">What it answered. Meaningless when <paramref name="Error"/> is not zero.</param>
/// <param name="Error">Zero, or the system's error number.</param>
internal readonly record struct SystemAnswer<T>(T Value, int Error)
{
    public bool Failed => Error != 0;
}

/// <summary>The flags the root volume is mounted with.</summary>
internal readonly record struct RootMount(uint Flags);

/// <summary>Asks which parts of system integrity protection are switched off. Zero is none of them.</summary>
internal delegate SystemAnswer<uint> IntegrityConfigurationCall();

/// <summary>Asks how the volume at "/" is mounted.</summary>
internal delegate SystemAnswer<RootMount> RootMountCall();

/// <summary>Reads one value of the kernel's by its name, as bytes, and never more than <paramref name="most"/> of them.</summary>
internal delegate SystemAnswer<byte[]> KernelValueCall(string name, int most);

/// <summary>Asks who is in a group. No such group is an answer with no list, not an error.</summary>
internal delegate SystemAnswer<IReadOnlyList<string>?> GroupMembersCall(string group);

/// <summary>The system's own call for a group by its name, as grp.h declares it. A test answers in its place.</summary>
internal unsafe delegate int GroupEntryCall(string name, byte* group, byte* buffer, nuint length, out byte* found);

/// <summary>
/// The calls this adapter makes into macOS, each one a read, and each behind a delegate so that a test can
/// answer in its place. Nothing here starts a program, opens a connection, or changes anything.
/// </summary>
/// <remarks>
/// Every signature, size, offset, and constant used here is that of the macOS SDK's headers: sys/mount.h,
/// sys/sysctl.h, grp.h, sys/errno.h. The adapter's tests hold each of them to those headers, for arm64 and for
/// x86_64, on a Mac that has an SDK. One call has no header in the SDK and is said so.
/// </remarks>
internal static partial class MacSystem
{
    public const int NoSuchEntry = 2;
    public const int NotPermitted = 1;
    public const int AccessDenied = 13;
    public const int NotADirectory = 20;
    public const int ResultTooLarge = 34;
    public const int LinkMet = 62;

    // struct statfs, the same on both kinds of Mac: 2168 bytes, f_flags at 64. On an Intel Mac the plain name
    // is an older call with another layout; the one with this layout has a name of its own there.
    internal const int MountAnswerBytes = 2168;
    internal const int MountFlagsAt = 64;

    // struct group, the same on both kinds of Mac: 32 bytes, gr_mem, a pointer to a list of names ended by
    // a null, at 24.
    internal const int GroupBytes = 32;
    internal const int GroupMembersAt = 24;

    // Bytes that are not text are refused, and not replaced by a character that stands for "something was here".
    private static readonly UTF8Encoding ExactText = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>The most a group's names may take together. A group that needs more is not read.</summary>
    internal const int MostGroupBytes = 64 * 1024;

    /// <summary>The longest name of a member that is taken. macOS allows no longer one for an account.</summary>
    internal const int LongestMemberName = 255;

    /// <summary>
    /// The members of a group taken at most. One more than a reading holds, so that whoever asked can tell a
    /// group that is too large from one that is exactly full.
    /// </summary>
    internal const int MostMembersTaken = 257;

    public static SystemAnswer<uint> IntegrityConfiguration() =>
        ActiveIntegrityConfiguration(out var configuration) == 0
            ? new SystemAnswer<uint>(configuration, 0)
            : new SystemAnswer<uint>(0, ErrorOrUnknown());

    public static SystemAnswer<RootMount> RootMount()
    {
        Span<byte> answer = stackalloc byte[MountAnswerBytes];
        var failed = RuntimeInformation.ProcessArchitecture == Architecture.X64
            ? StatusOfVolumeOnIntel("/", answer)
            : StatusOfVolume("/", answer);

        return failed == 0
            ? new SystemAnswer<RootMount>(new RootMount(BitConverter.ToUInt32(answer[MountFlagsAt..])), 0)
            : new SystemAnswer<RootMount>(default, ErrorOrUnknown());
    }

    public static SystemAnswer<byte[]> KernelValue(string name, int most)
    {
        var buffer = new byte[most];
        var length = (nuint)buffer.Length;

        // A value longer than the buffer fails with "not enough room", and nothing of it is taken.
        return KernelValueByName(name, buffer, ref length, 0, 0) == 0 && length <= (nuint)buffer.Length
            ? new SystemAnswer<byte[]>(buffer[..(int)length], 0)
            : new SystemAnswer<byte[]>([], ErrorOrUnknown());
    }

    public static unsafe SystemAnswer<IReadOnlyList<string>?> GroupMembers(string group) => GroupMembers(group, GroupByName);

    internal static unsafe SystemAnswer<IReadOnlyList<string>?> GroupMembers(string group, GroupEntryCall ask)
    {
        // The call writes the names into a buffer of the caller's and says when it is too small. It is tried
        // with a larger one up to the limit, and never beyond.
        Span<byte> answer = stackalloc byte[GroupBytes];
        for (var size = 4096; ; size *= 4)
        {
            var names = new byte[size];
            fixed (byte* held = names, entry = answer)
            {
                // The call answers with its error, and does not leave it where other calls do.
                var error = ask(group, entry, held, (nuint)names.Length, out var found);
                if (error == ResultTooLarge && size < MostGroupBytes)
                {
                    continue;
                }

                if (error != 0)
                {
                    return new SystemAnswer<IReadOnlyList<string>?>(null, error);
                }

                if (found == null)
                {
                    return new SystemAnswer<IReadOnlyList<string>?>(null, 0);
                }

                // The names are read while the buffer they are in is still held in place.
                return new SystemAnswer<IReadOnlyList<string>?>(Members(*(nint*)(entry + GroupMembersAt), (nint)held, names.Length), 0);
            }
        }
    }

    // SECURITY INVARIANT: what the system hands back is read as input, inside the buffer it was given and
    // nowhere else. A list that is not in the buffer or runs off its end, and a name that points outside it,
    // has no end in it, is longer than a name can be, or is not text, each end the reading there with a name
    // that is none: what whoever asked then sees is a group it does not understand, and never the names up to
    // there as if they were the whole list. This holds what the system handed back to being read whole. It
    // does not hold the system to having answered with the whole group: whoever asks sees to that.
    internal static unsafe List<string> Members(nint list, nint buffer, int length)
    {
        var members = new List<string>();
        var start = (byte*)buffer;
        var end = start + length;
        for (var at = (byte**)list; members.Count < MostMembersTaken; at++)
        {
            if ((byte*)at < start || (byte*)at >= end || end - (byte*)at < sizeof(nint))
            {
                members.Add(string.Empty);
                break;
            }

            // A null ends the list.
            var name = *at;
            if (name == null)
            {
                break;
            }

            if (name < start || name >= end)
            {
                members.Add(string.Empty);
                break;
            }

            var bytes = new ReadOnlySpan<byte>(name, (int)Math.Min(end - name, LongestMemberName + 1));
            var ends = bytes.IndexOf((byte)0);
            members.Add(ends is >= 0 and <= LongestMemberName ? TextOf(bytes[..ends]) : string.Empty);
        }

        return members;
    }

    private static string TextOf(ReadOnlySpan<byte> bytes)
    {
        try
        {
            return ExactText.GetString(bytes);
        }
        catch (DecoderFallbackException)
        {
            return string.Empty;
        }
    }

    // A call that failed and left no error number is still a call that failed.
    private static int ErrorOrUnknown() => Marshal.GetLastPInvokeError() is var error and not 0 ? error : -1;

    // int csr_get_active_config(uint32_t *config). The SDK has the symbol, in libsystem_kernel's list of what
    // it exports for arm64 and x86_64, and no header for it: the declaration is in the kernel's own
    // bsd/sys/csr.h, where csr_config_t is a uint32_t and each bit set is one protection switched off.
    [LibraryImport(MacLibraries.System, EntryPoint = "csr_get_active_config", SetLastError = true)]
    private static partial int ActiveIntegrityConfiguration(out uint configuration);

    // int statfs(const char *, struct statfs *), sys/mount.h.
    [LibraryImport(MacLibraries.System, EntryPoint = "statfs", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int StatusOfVolume(string path, Span<byte> answer);

    [LibraryImport(MacLibraries.System, EntryPoint = "statfs$INODE64", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int StatusOfVolumeOnIntel(string path, Span<byte> answer);

    // int sysctlbyname(const char *, void *oldp, size_t *oldlenp, void *newp, size_t newlen), sys/sysctl.h.
    // Nothing is ever given as a new value: this only reads.
    [LibraryImport(MacLibraries.System, EntryPoint = "sysctlbyname", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int KernelValueByName(string name, Span<byte> value, ref nuint length, nint newValue, nuint newLength);

    // int getgrnam_r(const char *, struct group *, char *, size_t, struct group **), grp.h. The form of the
    // call that writes into the caller's buffer: the plain one answers from memory every thread shares.
    [LibraryImport(MacLibraries.System, EntryPoint = "getgrnam_r", StringMarshalling = StringMarshalling.Utf8)]
    private static unsafe partial int GroupByName(string name, byte* group, byte* buffer, nuint length, out byte* found);
}
