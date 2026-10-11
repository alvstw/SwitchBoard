using System.Text.RegularExpressions;
using SwitchBoard.CodeGen;

namespace SwitchBoard.Integration.Tests;

/// <summary>
/// Every call into a native library names that library by its full path.
/// </summary>
// SECURITY INVARIANT: a library named by its file name alone is searched for, and on a Mac the search includes
// the directory the program was started in. Whoever can put a file there would have their code run as whoever
// started the program: the service's account through the command's wrapper, and root through the installer.
// So no import in this repository leaves the choice of file to a search.
public sealed partial class NativeImportTests
{
    private static readonly string Root = GeneratedPipeline.FindRepositoryRoot(AppContext.BaseDirectory);

    [GeneratedRegex(@"\b(?:LibraryImport|DllImport)\s*\(\s*(?<named>""[^""]*""|[\w.]+)")]
    private static partial Regex Import();

    [GeneratedRegex(@"\bNativeLibrary\.(?:Load|TryLoad)\s*\(\s*(?<named>""[^""]*""|[\w.]+)")]
    private static partial Regex Loaded();

    [GeneratedRegex(@"\bconst\s+string\s+(?<name>\w+)\s*=\s*""(?<value>[^""]*)""")]
    private static partial Regex Constant();

    [GeneratedRegex(@"\b(?:class|struct|record)\s+(?<name>\w+)")]
    private static partial Regex Type();

    /// <summary>Every library a body of source names, as (where, what it resolves to or null when that cannot be told).</summary>
    private static List<(string Where, string Named, string? Library)> LibrariesNamedIn(IReadOnlyDictionary<string, string> sources)
    {
        // A constant can be used by its own name in its file, and by its type's name anywhere.
        var everywhere = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var source in sources.Values)
        {
            foreach (Match type in Type().Matches(source))
            {
                foreach (Match constant in Constant().Matches(source))
                {
                    everywhere[$"{type.Groups["name"].Value}.{constant.Groups["name"].Value}"] = constant.Groups["value"].Value;
                }
            }
        }

        var found = new List<(string, string, string?)>();
        foreach (var (file, source) in sources)
        {
            // Two types in one file may each have a constant of one name. An import is resolved by the one
            // nearest before it, which is the one its own type declares.
            var here = Constant().Matches(source).Select(match => (At: match.Index, Name: match.Groups["name"].Value, Value: match.Groups["value"].Value)).ToList();
            foreach (Match import in Import().Matches(source).Concat(Loaded().Matches(source)))
            {
                var named = import.Groups["named"].Value;
                var declared = here.Where(constant => constant.Name == named).ToList();
                var library = named.StartsWith('"') ? named.Trim('"')
                    : declared.Count > 0 ? declared.LastOrDefault(constant => constant.At < import.Index, declared[0]).Value
                    : everywhere.GetValueOrDefault(named);
                found.Add((file, named, library));
            }
        }

        return found;
    }

    private static Dictionary<string, string> Sources() =>
        new[] { "src", "tools" }
            .SelectMany(directory => Directory.EnumerateFiles(Path.Combine(Root, directory), "*.cs", SearchOption.AllDirectories))
            .Where(file => !file.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal)
                && !file.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", StringComparison.Ordinal))
            .ToDictionary(file => Path.GetRelativePath(Root, file), File.ReadAllText, StringComparer.Ordinal);

    [Fact]
    public void Every_native_library_is_named_by_its_full_path()
    {
        var libraries = LibrariesNamedIn(Sources());

        // The installer, the command's words for an account's trust, and the sockets from launchd all call the system.
        Assert.True(libraries.Count >= 30, $"Only {libraries.Count} imports were found: the check no longer sees them.");
        Assert.All(libraries, library =>
        {
            Assert.True(library.Library is not null, $"{library.Where} names a library as '{library.Named}', and what that is cannot be told from the source. Name it by a constant.");
            Assert.True(library.Library!.StartsWith('/'), $"{library.Where} names the library '{library.Library}' by its file name. Name it by its full path.");
        });
    }

    [Fact]
    public void The_check_sees_a_library_named_by_file_name_however_it_is_named()
    {
        var libraries = LibrariesNamedIn(new Dictionary<string, string>
        {
            ["One.cs"] = """
                static partial class One
                {
                    private const string Ours = "libSystem.dylib";
                    [LibraryImport("libc", EntryPoint = "open")] static partial int Open();
                    [LibraryImport(Ours)] static partial int Close();
                    [DllImport(Shared.System)] static extern int Read();
                    [LibraryImport(Unknown.Somewhere)] static partial int Write();
                    static void Load() => NativeLibrary.Load("CoreFoundation");
                }
                """,
            ["Shared.cs"] = """static class Shared { public const string System = "/usr/lib/libSystem.B.dylib"; }""",
        });

        Assert.Equal(["libc", "libSystem.dylib", "/usr/lib/libSystem.B.dylib", null, "CoreFoundation"], libraries.Select(library => library.Library));
    }
}
