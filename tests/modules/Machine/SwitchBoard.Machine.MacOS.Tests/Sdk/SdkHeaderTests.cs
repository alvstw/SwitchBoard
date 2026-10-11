using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using SwitchBoard.Machine.MacOS.Files;
using SwitchBoard.Machine.MacOS.Posture;
using SwitchBoard.Machine.MacOS.PropertyLists;
using SwitchBoard.Machine.MacOS.Tests.Fakes;
using SwitchBoard.Machine.MacOS.Tests.Posture;

namespace SwitchBoard.Machine.MacOS.Tests.Sdk;

/// <summary>
/// The adapter against the macOS SDK's own headers. Every size, every place in a structure, every constant,
/// and every signature the adapter relies on when it calls into macOS is written out as a small C file of
/// static assertions, from the adapter's own numbers, and that file is compiled with the system's compiler
/// against the SDK, for each kind of Mac. It compiles only while every one of them is what the header says.
/// </summary>
/// <remarks>
/// The compiling needs an SDK, which a Mac that only runs the tests does not have. There those tests are
/// reported as skipped, with the reason, and never as passed. What needs no SDK runs everywhere: that the file
/// states the numbers, and that the adapter makes no call the file does not know.
/// </remarks>
// SECURITY INVARIANT: a call into a system library reads memory by numbers written in this repository. A size
// or a place that is not the header's reads something else, and says nothing when it does. So the numbers are
// held to the headers by a compiler, and a call that joins the adapter joins this check or fails it.
public sealed partial class SdkHeaderTests : IDisposable
{
    private const string System = "MacLibraries.System";
    private const string CoreFoundation = "MacLibraries.CoreFoundation";

    /// <summary>
    /// Every call the adapter makes into a system library: where it is imported from, the name it is imported
    /// by, and how the SDK's header declares it. A call with no header in the SDK says so by having none here.
    /// On an Intel Mac two of them are imported by another name, which is the same function to the header.
    /// </summary>
    private static readonly Call[] Calls =
    [
        new(System, "csr_get_active_config", Declared: null),
        new(System, "statfs", new("statfs", "int", "const char *, struct statfs *")),
        new(System, "statfs$INODE64", new("statfs", "int", "const char *, struct statfs *")),
        new(System, "sysctlbyname", new("sysctlbyname", "int", "const char *, void *, size_t *, void *, size_t")),
        new(System, "getgrnam_r", new("getgrnam_r", "int", "const char *, struct group *, char *, size_t, struct group **")),
        new(System, "open", new("open", "int", "const char *, int, ...")),
        new(System, "fstat", new("fstat", "int", "int, struct stat *")),
        new(System, "fstat$INODE64", new("fstat", "int", "int, struct stat *")),
        new(CoreFoundation, "CFDataCreate", new("CFDataCreate", "CFDataRef", "CFAllocatorRef, const UInt8 *, CFIndex")),
        new(CoreFoundation, "CFPropertyListCreateWithData", new("CFPropertyListCreateWithData", "CFPropertyListRef", "CFAllocatorRef, CFDataRef, CFOptionFlags, CFPropertyListFormat *, CFErrorRef *")),
        new(CoreFoundation, "CFRelease", new("CFRelease", "void", "CFTypeRef")),
        new(CoreFoundation, "CFGetTypeID", new("CFGetTypeID", "CFTypeID", "CFTypeRef")),
        new(CoreFoundation, "CFDictionaryGetTypeID", new("CFDictionaryGetTypeID", "CFTypeID", "void")),
        new(CoreFoundation, "CFArrayGetTypeID", new("CFArrayGetTypeID", "CFTypeID", "void")),
        new(CoreFoundation, "CFStringGetTypeID", new("CFStringGetTypeID", "CFTypeID", "void")),
        new(CoreFoundation, "CFNumberGetTypeID", new("CFNumberGetTypeID", "CFTypeID", "void")),
        new(CoreFoundation, "CFBooleanGetTypeID", new("CFBooleanGetTypeID", "CFTypeID", "void")),
        new(CoreFoundation, "CFDateGetTypeID", new("CFDateGetTypeID", "CFTypeID", "void")),
        new(CoreFoundation, "CFDataGetTypeID", new("CFDataGetTypeID", "CFTypeID", "void")),
        new(CoreFoundation, "CFDictionaryGetCount", new("CFDictionaryGetCount", "CFIndex", "CFDictionaryRef")),
        new(CoreFoundation, "CFDictionaryGetKeysAndValues", new("CFDictionaryGetKeysAndValues", "void", "CFDictionaryRef, const void **, const void **")),
        new(CoreFoundation, "CFArrayGetCount", new("CFArrayGetCount", "CFIndex", "CFArrayRef")),
        new(CoreFoundation, "CFArrayGetValues", new("CFArrayGetValues", "void", "CFArrayRef, CFRange, const void **")),
        new(CoreFoundation, "CFStringGetLength", new("CFStringGetLength", "CFIndex", "CFStringRef")),
        new(CoreFoundation, "CFStringGetCharacters", new("CFStringGetCharacters", "void", "CFStringRef, CFRange, UniChar *")),
        new(CoreFoundation, "CFBooleanGetValue", new("CFBooleanGetValue", "Boolean", "CFBooleanRef")),
        new(CoreFoundation, "CFNumberIsFloatType", new("CFNumberIsFloatType", "Boolean", "CFNumberRef")),
        new(CoreFoundation, "CFNumberGetValue", new("CFNumberGetValue", "Boolean", "CFNumberRef, CFNumberType, void *")),
        new(CoreFoundation, "CFDateGetAbsoluteTime", new("CFDateGetAbsoluteTime", "CFAbsoluteTime", "CFDateRef")),
        new(CoreFoundation, "CFDataGetLength", new("CFDataGetLength", "CFIndex", "CFDataRef")),
        new(CoreFoundation, "CFDataGetBytes", new("CFDataGetBytes", "void", "CFDataRef, CFRange, UInt8 *")),
    ];

    /// <summary>The calls a test makes to ask macOS another way. They read memory by numbers too, and are held the same.</summary>
    private static readonly Declaration[] AskedAnotherWay =
    [
        new("getattrlist", "int", "const char *, void *, void *, size_t, unsigned int"),
        new("getgrnam", "struct group *", "const char *"),
    ];

    private readonly TemporaryFolder _folder = new();

    public void Dispose() => _folder.Dispose();

    [GeneratedRegex(@"\[(?:LibraryImport|DllImport)\(\s*(?<library>[\w.]+|""[^""]*"")(?<rest>[^\]]*)\)\]\s*(?:\[[^\]]*\]\s*)*[^;({]*?\b(?<method>\w+)\s*\(")]
    private static partial Regex Import();

    [GeneratedRegex(@"EntryPoint\s*=\s*""(?<name>[^""]+)""")]
    private static partial Regex EntryPoint();

    // ---- what is held ------------------------------------------------------------------------------------------

    /// <summary>The C file: one static assertion for each number, and one typed pointer for each signature.</summary>
    private static string Assertions(string architecture)
    {
        var file = new StringBuilder();
        foreach (var header in new[] { "stddef.h", "stdint.h", "unistd.h", "grp.h", "sys/types.h", "sys/errno.h", "sys/mount.h", "sys/stat.h", "sys/fcntl.h", "sys/sysctl.h", "sys/attr.h", "CoreFoundation/CoreFoundation.h" })
        {
            file.AppendLine(CultureInfo.InvariantCulture, $"#include <{header}>");
        }

        void Hold(string says, string condition) => file.AppendLine(CultureInfo.InvariantCulture, $"_Static_assert({condition}, \"{says}\");");
        void Is(string ours, string theirs, long value) => Hold($"{ours} is not {theirs}", $"{theirs} == {value.ToString(CultureInfo.InvariantCulture)}");
        void IsFlags(string ours, string theirs, uint value) => Hold($"{ours} is not {theirs}", $"{theirs} == 0x{value:X8}u");
        void Wide(string what, string type, int bytes) => Hold($"{what} is not as wide as it is read", $"sizeof({type}) == {bytes}");

        // The errors a call fails with, sys/errno.h.
        Is("MacSystem.NoSuchEntry", "ENOENT", MacSystem.NoSuchEntry);
        Is("MacSystem.NotPermitted", "EPERM", MacSystem.NotPermitted);
        Is("MacSystem.AccessDenied", "EACCES", MacSystem.AccessDenied);
        Is("MacSystem.NotADirectory", "ENOTDIR", MacSystem.NotADirectory);
        Is("MacSystem.ResultTooLarge", "ERANGE", MacSystem.ResultTooLarge);
        Is("MacSystem.LinkMet", "ELOOP", MacSystem.LinkMet);

        // How a volume is mounted, sys/mount.h. The flags are read as 32 bits.
        Is("MacSystem.MountAnswerBytes", "sizeof(struct statfs)", MacSystem.MountAnswerBytes);
        Is("MacSystem.MountFlagsAt", "offsetof(struct statfs, f_flags)", MacSystem.MountFlagsAt);
        Wide("f_flags of struct statfs", "((struct statfs *)0)->f_flags", sizeof(uint));
        IsFlags("SealedVolumeSource.ReadOnly", "MNT_RDONLY", SealedVolumeSource.ReadOnly);
        IsFlags("SealedVolumeSource.Snapshot", "MNT_SNAPSHOT", SealedVolumeSource.Snapshot);

        // A group, grp.h. Its members are a pointer to pointers, each read as the runtime's own pointer.
        Is("MacSystem.GroupBytes", "sizeof(struct group)", MacSystem.GroupBytes);
        Is("MacSystem.GroupMembersAt", "offsetof(struct group, gr_mem)", MacSystem.GroupMembersAt);
        Wide("gr_mem of struct group", "((struct group *)0)->gr_mem", nint.Size);
        Wide("a pointer to a name", "char *", nint.Size);
        Wide("size_t", "size_t", nuint.Size);

        // What the system answers about a file, sys/stat.h, and how one is opened, sys/fcntl.h.
        Is("BoundedFile.AnswerBytes", "sizeof(struct stat)", BoundedFile.AnswerBytes);
        Is("BoundedFile.ModeAt", "offsetof(struct stat, st_mode)", BoundedFile.ModeAt);
        Wide("st_mode of struct stat", "((struct stat *)0)->st_mode", sizeof(ushort));
        Is("BoundedFile.SizeAt", "offsetof(struct stat, st_size)", BoundedFile.SizeAt);
        Wide("st_size of struct stat", "((struct stat *)0)->st_size", sizeof(long));
        Is("BoundedFile.KindMask", "S_IFMT", BoundedFile.KindMask);
        Is("BoundedFile.RegularFile", "S_IFREG", BoundedFile.RegularFile);
        Is("BoundedFile.Folder", "S_IFDIR", BoundedFile.Folder);
        Is("BoundedFile.ReadOnly", "O_RDONLY", BoundedFile.ReadOnly);
        Is("BoundedFile.NeverWaiting", "O_NONBLOCK", BoundedFile.NeverWaiting);
        Is("BoundedFile.NotPassedOn", "O_CLOEXEC", BoundedFile.NotPassedOn);
        Is("BoundedFile.NoLinkAnywhere", "O_NOFOLLOW_ANY", BoundedFile.NoLinkAnywhere);

        // On an Intel Mac the calls that answer in these layouts have a name of their own, and on an Apple
        // silicon Mac they have not. The header says which by what it puts after the name.
        Hold(
            "the calls about a file and a volume do not have the names they are imported by on this kind of Mac",
            $"__builtin_strcmp(\"\" __DARWIN_SUF_64_BIT_INO_T, \"{(architecture == "x86_64" ? "$INODE64" : string.Empty)}\") == 0");

        // The library that parses a property list: its widths, its one structure, and its constants.
        Wide("CFIndex", "CFIndex", nint.Size);
        Wide("CFTypeID", "CFTypeID", nuint.Size);
        Wide("CFOptionFlags", "CFOptionFlags", nuint.Size);
        Wide("CFPropertyListFormat", "CFPropertyListFormat", nint.Size);
        Wide("CFNumberType", "CFNumberType", nint.Size);
        Wide("Boolean", "Boolean", sizeof(byte));
        Wide("UniChar", "UniChar", sizeof(ushort));
        Hold("CFAbsoluteTime is not the double it is read as", "__builtin_types_compatible_p(CFAbsoluteTime, double)");
        Is("PropertyListReader.CFRange", "sizeof(CFRange)", Marshal.SizeOf<PropertyListReader.CFRange>());
        Is("PropertyListReader.CFRange.Location", "offsetof(CFRange, location)", Marshal.OffsetOf<PropertyListReader.CFRange>(nameof(PropertyListReader.CFRange.Location)));
        Is("PropertyListReader.CFRange.Length", "offsetof(CFRange, length)", Marshal.OffsetOf<PropertyListReader.CFRange>(nameof(PropertyListReader.CFRange.Length)));
        Is("PropertyListReader.Immutable", "kCFPropertyListImmutable", (long)PropertyListReader.Immutable);
        Is("PropertyListReader.XmlFormat", "kCFPropertyListXMLFormat_v1_0", PropertyListReader.XmlFormat);
        Is("PropertyListReader.BinaryFormat", "kCFPropertyListBinaryFormat_v1_0", PropertyListReader.BinaryFormat);
        Is("PropertyListReader.SignedInteger64", "kCFNumberSInt64Type", PropertyListReader.SignedInteger64);
        Is("PropertyListReader.Float64", "kCFNumberFloat64Type", PropertyListReader.Float64);

        // What a test asks another way: a volume's attributes, sys/attr.h, and a group as the runtime lays it out.
        Is("AnotherWayOfAsking.AttributeList", "sizeof(struct attrlist)", Marshal.SizeOf<AnotherWayOfAsking.AttributeList>());
        Is("AnotherWayOfAsking.AttributeList.OfTheVolume", "offsetof(struct attrlist, volattr)", Marshal.OffsetOf<AnotherWayOfAsking.AttributeList>(nameof(AnotherWayOfAsking.AttributeList.OfTheVolume)));
        Is("AnotherWayOfAsking.AttributeGroups", "ATTR_BIT_MAP_COUNT", AnotherWayOfAsking.AttributeGroups);
        IsFlags("AnotherWayOfAsking.OfTheVolume", "ATTR_VOL_INFO", AnotherWayOfAsking.OfTheVolume);
        IsFlags("AnotherWayOfAsking.ItsMountFlags", "ATTR_VOL_MOUNTFLAGS", AnotherWayOfAsking.ItsMountFlags);
        IsFlags("AnotherWayOfAsking.FlagsThatAreShown", "MNT_VISFLAGMASK", AnotherWayOfAsking.FlagsThatAreShown);
        IsFlags("AnotherWayOfAsking.RootVolume", "MNT_ROOTFS", AnotherWayOfAsking.RootVolume);
        Is("AnotherWayOfAsking.GroupEntry", "sizeof(struct group)", Marshal.SizeOf<AnotherWayOfAsking.GroupEntry>());
        Is("AnotherWayOfAsking.GroupEntry.Number", "offsetof(struct group, gr_gid)", Marshal.OffsetOf<AnotherWayOfAsking.GroupEntry>(nameof(AnotherWayOfAsking.GroupEntry.Number)));
        Is("AnotherWayOfAsking.GroupEntry.Members", "offsetof(struct group, gr_mem)", Marshal.OffsetOf<AnotherWayOfAsking.GroupEntry>(nameof(AnotherWayOfAsking.GroupEntry.Members)));

        // Every signature: a pointer of the type the call is taken to have, pointed at the call the header
        // declares. Where the two are not one type, that does not compile.
        var declared = Calls.Select(call => call.Declared).OfType<Declaration>().Concat(AskedAnotherWay).Distinct().ToList();
        foreach (var (declaration, number) in declared.Select((declaration, number) => (declaration, number)))
        {
            file.AppendLine(CultureInfo.InvariantCulture, $"static {declaration.Returns} (*const held_{number})({declaration.Takes}) __attribute__((unused)) = {declaration.Function};");
        }

        return file.ToString();
    }

    private void IsHeldFor(string architecture)
    {
        var (compiled, said) = Compiled($"held-{architecture}.c", Assertions(architecture), architecture);

        Assert.True(compiled, $"For {architecture}, the adapter relies on something that is not what the SDK's headers say:{Environment.NewLine}{said}");
    }

    /// <summary>Compiles a file of the test's own, and says what the compiler said without where on this Mac anything is.</summary>
    private (bool Compiled, string Said) Compiled(string name, string text, string architecture)
    {
        var sdk = MacSdk.Installed!;
        var (compiled, said) = sdk.Compile(_folder.Write(name, text), architecture);
        return (compiled, said.Replace(_folder.Path + Path.DirectorySeparatorChar, string.Empty, StringComparison.Ordinal).Replace(sdk.Root, "<SDK>", StringComparison.Ordinal));
    }

    // ---- against the SDK ---------------------------------------------------------------------------------------

    [NeedsTheSdkFact("arm64")]
    public void What_the_adapter_relies_on_is_what_the_SDKs_headers_say_for_an_Apple_silicon_Mac() => IsHeldFor("arm64");

    [NeedsTheSdkFact("x86_64")]
    public void What_the_adapter_relies_on_is_what_the_SDKs_headers_say_for_an_Intel_Mac() => IsHeldFor("x86_64");

    // A check that cannot fail holds nothing. A place moved by four bytes, a constant with one bit more, and a
    // call taken to have one argument fewer are each written into the file in turn, and each stops it compiling,
    // with the words that say which.
    [NeedsTheSdkFact("arm64")]
    public void A_number_or_a_signature_that_is_not_the_headers_does_not_compile()
    {
        var held = Assertions("arm64");
        (string Written, string Instead, string Says)[] wrong =
        [
            ($"offsetof(struct statfs, f_flags) == {MacSystem.MountFlagsAt}", $"offsetof(struct statfs, f_flags) == {MacSystem.MountFlagsAt - 4}", "MacSystem.MountFlagsAt is not offsetof(struct statfs, f_flags)"),
            ($"offsetof(struct group, gr_mem) == {MacSystem.GroupMembersAt},", $"offsetof(struct group, gr_mem) == {MacSystem.GroupMembersAt - 8},", "MacSystem.GroupMembersAt is not offsetof(struct group, gr_mem)"),
            ($"O_NOFOLLOW_ANY == {BoundedFile.NoLinkAnywhere}", $"O_NOFOLLOW_ANY == {BoundedFile.NoLinkAnywhere | 0x100}", "BoundedFile.NoLinkAnywhere is not O_NOFOLLOW_ANY"),
            ("(const char *, struct group *, char *, size_t, struct group **)", "(const char *, struct group *, char *, size_t)", "getgrnam_r"),
            ("__DARWIN_SUF_64_BIT_INO_T, \"\")", "__DARWIN_SUF_64_BIT_INO_T, \"$INODE64\")", "do not have the names they are imported by"),
        ];

        Assert.All(wrong, mistake =>
        {
            Assert.Contains(mistake.Written, held, StringComparison.Ordinal);
            var (compiled, said) = Compiled("wrong.c", held.Replace(mistake.Written, mistake.Instead, StringComparison.Ordinal), "arm64");

            Assert.False(compiled, $"The file compiled with '{mistake.Instead}' in it.");
            Assert.Contains(mistake.Says, said, StringComparison.Ordinal);
        });
    }

    // One call has no header in the SDK, and its import says so. That is held too: the SDK has the symbol in its
    // list of what the kernel's library exports, and names it in no header.
    [NeedsTheSdkFact("arm64")]
    public void The_one_call_with_no_header_is_among_the_SDKs_symbols_and_in_none_of_its_headers()
    {
        var sdk = MacSdk.Installed!;
        var undeclared = Assert.Single(Calls, call => call.Declared is null);

        var exported = File.ReadAllText(Path.Combine(sdk.Root, "usr/lib/system/libsystem_kernel.tbd"));
        var naming = Directory.EnumerateFiles(Path.Combine(sdk.Root, "usr/include"), "*.h", SearchOption.AllDirectories)
            .Where(header => File.ReadAllText(header).Contains(undeclared.ImportedBy, StringComparison.Ordinal))
            .Select(header => Path.GetRelativePath(sdk.Root, header))
            .ToList();

        Assert.Equal("csr_get_active_config", undeclared.ImportedBy);
        Assert.Contains($"_{undeclared.ImportedBy}", exported, StringComparison.Ordinal);
        Assert.Empty(naming);
    }

    // ---- what needs no SDK -------------------------------------------------------------------------------------

    // The numbers the adapter reads memory by, as the file states them. They are written out here once more, so
    // that one of them changed in the adapter fails a test on a Mac with no SDK as well.
    [Theory]
    [InlineData("sizeof(struct statfs) == 2168")]
    [InlineData("offsetof(struct statfs, f_flags) == 64")]
    [InlineData("_Static_assert(sizeof(struct group) == 32, \"MacSystem.GroupBytes is not sizeof(struct group)\");")]
    [InlineData("_Static_assert(offsetof(struct group, gr_mem) == 24, \"MacSystem.GroupMembersAt is not offsetof(struct group, gr_mem)\");")]
    [InlineData("sizeof(struct stat) == 144")]
    [InlineData("offsetof(struct stat, st_mode) == 4")]
    [InlineData("offsetof(struct stat, st_size) == 96")]
    [InlineData("S_IFMT == 61440")]
    [InlineData("S_IFREG == 32768")]
    [InlineData("S_IFDIR == 16384")]
    [InlineData("O_RDONLY == 0")]
    [InlineData("O_NONBLOCK == 4")]
    [InlineData("O_CLOEXEC == 16777216")]
    [InlineData("O_NOFOLLOW_ANY == 536870912")]
    [InlineData("MNT_RDONLY == 0x00000001u")]
    [InlineData("MNT_SNAPSHOT == 0x40000000u")]
    [InlineData("ENOENT == 2")]
    [InlineData("EPERM == 1")]
    [InlineData("EACCES == 13")]
    [InlineData("ENOTDIR == 20")]
    [InlineData("ERANGE == 34")]
    [InlineData("ELOOP == 62")]
    [InlineData("sizeof(CFRange) == 16")]
    [InlineData("offsetof(CFRange, length) == 8")]
    [InlineData("sizeof(CFIndex) == 8")]
    [InlineData("kCFPropertyListImmutable == 0")]
    [InlineData("kCFPropertyListXMLFormat_v1_0 == 100")]
    [InlineData("kCFPropertyListBinaryFormat_v1_0 == 200")]
    [InlineData("kCFNumberSInt64Type == 4")]
    [InlineData("kCFNumberFloat64Type == 6")]
    [InlineData("(const char *, struct group *, char *, size_t, struct group **) __attribute__((unused)) = getgrnam_r;")]
    [InlineData("(const char *, struct statfs *) __attribute__((unused)) = statfs;")]
    [InlineData("(CFAllocatorRef, CFDataRef, CFOptionFlags, CFPropertyListFormat *, CFErrorRef *) __attribute__((unused)) = CFPropertyListCreateWithData;")]
    public void The_file_states_each_number_the_adapter_reads_by(string stated)
    {
        Assert.Contains($"{stated}", Assertions("arm64"), StringComparison.Ordinal);
        Assert.Contains($"{stated}", Assertions("x86_64"), StringComparison.Ordinal);
    }

    [Fact]
    public void The_file_says_for_each_kind_of_Mac_which_names_the_calls_about_a_file_and_a_volume_have()
    {
        Assert.Contains("__DARWIN_SUF_64_BIT_INO_T, \"\") == 0", Assertions("arm64"), StringComparison.Ordinal);
        Assert.Contains("__DARWIN_SUF_64_BIT_INO_T, \"$INODE64\") == 0", Assertions("x86_64"), StringComparison.Ordinal);
    }

    // SECURITY INVARIANT: the calls the adapter can make are a list, and a call joins the adapter by joining it:
    // with how the SDK declares it, which is then compiled against, or with the word that it has no header. An
    // import nobody wrote down here fails this test, and so does a line here for a call that is gone.
    [Fact]
    public void Every_call_the_adapter_makes_into_a_system_library_is_one_this_check_holds()
    {
        var imported = Imported().ToList();

        Assert.True(imported.Count >= 30, $"Only {imported.Count} imports were found in the adapter's source: the check no longer sees them.");
        Assert.Equal(
            Calls.Select(call => $"{call.Library}: {call.ImportedBy}").Order(StringComparer.Ordinal),
            imported.Select(import => $"{import.Library}: {import.ImportedBy}").Distinct().Order(StringComparer.Ordinal));
    }

    [Fact]
    public void The_check_sees_an_import_however_it_is_written()
    {
        const string source = """
            [LibraryImport(MacLibraries.System, EntryPoint = "open", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
            private static partial int Open(string path, int flags);

            [LibraryImport(MacLibraries.CoreFoundation)]
            [return: MarshalAs(UnmanagedType.U1)]
            private static partial bool CFBooleanGetValue(nint boolean);

            [LibraryImport(MacLibraries.CoreFoundation, EntryPoint = "CFNumberGetValue")]
            [return: MarshalAs(UnmanagedType.U1)]
            private static partial bool CFNumberGetReal(nint number, nint type, out double value);

            [DllImport("/usr/lib/libSystem.B.dylib")]
            internal static extern unsafe int getgrnam_r(string name, byte* group);
            """;

        Assert.Equal(
            [("MacLibraries.System", "open"), ("MacLibraries.CoreFoundation", "CFBooleanGetValue"), ("MacLibraries.CoreFoundation", "CFNumberGetValue"), ("\"/usr/lib/libSystem.B.dylib\"", "getgrnam_r")],
            ImportedIn(source));
    }

    private static IEnumerable<(string Library, string ImportedBy)> ImportedIn(string source) =>
        from Match import in Import().Matches(source)
        let named = EntryPoint().Match(import.Groups["rest"].Value)
        select (import.Groups["library"].Value, named.Success ? named.Groups["name"].Value : import.Groups["method"].Value);

    private static IEnumerable<(string Library, string ImportedBy)> Imported()
    {
        var adapter = Path.Combine(RepositoryRoot(), "src", "modules", "Machine", "SwitchBoard.Machine.MacOS");
        return Directory.EnumerateFiles(adapter, "*.cs", SearchOption.AllDirectories)
            .Where(file => !file.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal)
                && !file.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", StringComparison.Ordinal))
            .SelectMany(file => ImportedIn(File.ReadAllText(file)));
    }

    private static string RepositoryRoot()
    {
        for (var folder = new DirectoryInfo(AppContext.BaseDirectory); folder is not null; folder = folder.Parent)
        {
            if (File.Exists(Path.Combine(folder.FullName, "SwitchBoard.slnx")))
            {
                return folder.FullName;
            }
        }

        throw new InvalidOperationException("The repository these tests were built from was not found above where they run.");
    }

    /// <summary>A call the adapter imports: from which library, by which name, and how the SDK declares it, if it does.</summary>
    private sealed record Call(string Library, string ImportedBy, Declaration? Declared);

    /// <summary>How a header declares a function: what it returns and what it takes.</summary>
    private sealed record Declaration(string Function, string Returns, string Takes);
}
