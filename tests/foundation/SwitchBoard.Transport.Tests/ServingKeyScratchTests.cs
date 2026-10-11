using System.Runtime.InteropServices;

namespace SwitchBoard.Transport.Tests;

/// <summary>
/// These tests change where the whole process keeps temporary files, so nothing else runs beside them.
/// </summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class ChangesTheTemporaryDirectory
{
    public const string Name = "changes the temporary directory";
}

/// <summary>
/// Where a served key is kept on a Mac while a program runs, and that nothing of it lingers: the runtime's
/// key store goes to the directory the program was given, a clean stop removes it, and what a killed run left
/// is removed at the next start. The first test is what holds the assumption about the runtime that the rest
/// is built on.
/// </summary>
[Collection(ChangesTheTemporaryDirectory.Name)]
public sealed class ServingKeyScratchTests : IDisposable
{
    private const UnixFileMode OwnAccountOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
    private const string ALeftStore = "0123456789abcdef0123456789abcdef.keychain";
    private const string ALeftLock = ".fl0123ABCD";

    private readonly string? _temporaryBefore = Environment.GetEnvironmentVariable("TMPDIR");
    private readonly string _root = Directory.CreateTempSubdirectory("switchboard-scratch-").FullName;

    public void Dispose()
    {
        Environment.SetEnvironmentVariable("TMPDIR", _temporaryBefore);
        Directory.Delete(_root, recursive: true);
    }

    private string ADirectory(string name, UnixFileMode mode = OwnAccountOnly)
    {
        var directory = Directory.CreateDirectory(Path.Combine(_root, Guid.NewGuid().ToString("N"), name)).FullName;
        File.SetUnixFileMode(directory, mode);

        return directory;
    }

    private string AScratch(UnixFileMode mode = OwnAccountOnly) => ADirectory(ServingKeyScratch.DirectoryName, mode);

    private static string[] Held(string directory) => [.. Directory.EnumerateFileSystemEntries(directory).Select(entry => Path.GetFileName(entry)!).Order(StringComparer.Ordinal)];

    [Fact]
    public void On_a_Mac_the_served_key_is_kept_in_the_scratch_and_is_gone_when_serving_stops()
    {
        var scratch = AScratch();
        ServingKeyScratch.Take(scratch);
        var identity = TransportIdentity.Make(CertificateScope.Daemon, DateTimeOffset.UtcNow);

        using (identity.ForServing())
        {
            // One store, locked, and the empty file the system locks it by. Nothing else, and not the key as it was read.
            var held = Held(scratch);
            Assert.Equal(2, held.Length);
            var store = Assert.Single(held, name => name.EndsWith(".keychain", StringComparison.Ordinal));
            Assert.Single(held, name => name.StartsWith(".fl", StringComparison.Ordinal));
            Assert.DoesNotContain(identity.KeyPem.Split('\n')[1], File.ReadAllText(Path.Combine(scratch, store), System.Text.Encoding.Latin1), StringComparison.Ordinal);
        }

        Assert.Empty(Held(scratch));
    }

    [Fact]
    public void What_a_killed_run_left_is_removed_at_the_next_start_and_counted()
    {
        var scratch = AScratch();
        File.WriteAllText(Path.Combine(scratch, ALeftStore), "left");
        File.WriteAllText(Path.Combine(scratch, ALeftLock), string.Empty);
        File.WriteAllText(Path.Combine(scratch, "a-request-body-that-was-being-read.tmp"), "left by something else the program did");

        var removed = ServingKeyScratch.Take(scratch);

        Assert.Equal(3, removed);
        Assert.Empty(Held(scratch));
    }

    [Fact]
    public void A_directory_in_it_goes_with_what_it_holds_and_a_link_is_removed_and_never_followed()
    {
        var scratch = AScratch();
        var below = Directory.CreateDirectory(Path.Combine(scratch, "below", "deeper")).FullName;
        File.WriteAllText(Path.Combine(below, ALeftStore), "left below");

        var anothers = Directory.CreateDirectory(Path.Combine(_root, "anothers")).FullName;
        var kept = Path.Combine(anothers, "kept.txt");
        File.WriteAllText(kept, "another's");
        File.CreateSymbolicLink(Path.Combine(scratch, "a-link-to-a-file"), kept);
        Directory.CreateSymbolicLink(Path.Combine(scratch, "a-link-to-a-directory"), anothers);
        Directory.CreateSymbolicLink(Path.Combine(scratch, "below", "a-link-below"), anothers);

        var removed = ServingKeyScratch.Take(scratch);

        Assert.Equal(3, removed);
        Assert.Empty(Held(scratch));
        Assert.Equal("another's", File.ReadAllText(kept));
        Assert.Equal(["kept.txt"], Held(anothers));
    }

    // SECURITY INVARIANT: only a directory named for what it is can be emptied. A setting that named the
    // store's directory, or a person's own, costs nothing that was in it.
    [Theory]
    [InlineData("data")]
    [InlineData("Scratch")]
    [InlineData("scratch2")]
    [InlineData("tmp")]
    public void A_directory_by_any_other_name_is_refused_and_nothing_in_it_is_touched(string name)
    {
        var directory = ADirectory(name);
        File.WriteAllText(Path.Combine(directory, "switchboard.db"), "what must be kept");
        var before = Path.GetTempPath();

        Assert.Contains($"is not named '{ServingKeyScratch.DirectoryName}'", Assert.Single(ServingKeyScratch.Violations(directory)), StringComparison.Ordinal);
        Assert.Throws<InvalidOperationException>(() => ServingKeyScratch.Take(directory));

        Assert.Equal(["switchboard.db"], Held(directory));
        Assert.Equal(before, Path.GetTempPath());
    }

    [Fact]
    public void The_runtime_is_pointed_at_the_scratch_only_when_it_was_taken()
    {
        var scratch = AScratch();

        ServingKeyScratch.Take(scratch);

        Assert.Equal(Path.TrimEndingDirectorySeparator(scratch), Path.TrimEndingDirectorySeparator(Path.GetTempPath()));
    }

    [Theory]
    [InlineData(UnixFileMode.GroupRead)]
    [InlineData(UnixFileMode.GroupExecute)]
    [InlineData(UnixFileMode.GroupWrite)]
    [InlineData(UnixFileMode.OtherRead)]
    [InlineData(UnixFileMode.OtherExecute)]
    [InlineData(UnixFileMode.OtherWrite)]
    public void A_directory_others_can_reach_is_refused_and_nothing_in_it_is_touched(UnixFileMode more)
    {
        var scratch = AScratch(OwnAccountOnly | more);
        File.WriteAllText(Path.Combine(scratch, ALeftStore), "left");
        var before = Path.GetTempPath();

        Assert.Contains("can be entered by others", Assert.Single(ServingKeyScratch.Violations(scratch)), StringComparison.Ordinal);
        Assert.Throws<InvalidOperationException>(() => ServingKeyScratch.Take(scratch));

        Assert.Equal([ALeftStore], Held(scratch));
        Assert.Equal(before, Path.GetTempPath());
    }

    [Fact]
    public void A_link_to_a_directory_is_refused()
    {
        var real = AScratch();
        File.WriteAllText(Path.Combine(real, ALeftStore), "left");
        var link = Path.Combine(Directory.CreateDirectory(Path.Combine(_root, "linked")).FullName, ServingKeyScratch.DirectoryName);
        Directory.CreateSymbolicLink(link, real);

        Assert.Contains("is a link", Assert.Single(ServingKeyScratch.Violations(link)), StringComparison.Ordinal);
        Assert.Throws<InvalidOperationException>(() => ServingKeyScratch.Take(link));
        Assert.Equal([ALeftStore], Held(real));
    }

    [Theory]
    [InlineData("scratch")]
    [InlineData("./scratch")]
    [InlineData("")]
    public void A_path_that_is_not_full_is_refused(string path) =>
        Assert.Contains("not a full path", Assert.Single(ServingKeyScratch.Violations(path)), StringComparison.Ordinal);

    [Fact]
    public void A_directory_that_is_not_there_is_refused_and_a_file_is_no_directory()
    {
        var file = Path.Combine(_root, ServingKeyScratch.DirectoryName);
        File.WriteAllText(file, "x");

        Assert.Contains("not a directory that exists", Assert.Single(ServingKeyScratch.Violations(Path.Combine(_root, "missing", ServingKeyScratch.DirectoryName))), StringComparison.Ordinal);
        Assert.Contains("not a directory that exists", Assert.Single(ServingKeyScratch.Violations(file)), StringComparison.Ordinal);
    }

    [Fact]
    public void A_directory_of_the_programs_own_has_nothing_said_against_it() =>
        Assert.Empty(ServingKeyScratch.Violations(AScratch()));
}
