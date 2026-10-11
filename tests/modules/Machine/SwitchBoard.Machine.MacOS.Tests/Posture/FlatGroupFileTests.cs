using System.Text;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.MacOS.Posture;
using SwitchBoard.Machine.MacOS.Tests.Fakes;

namespace SwitchBoard.Machine.MacOS.Tests.Posture;

/// <summary>
/// The flat file of groups, read for whom it names as the members of one group, against files in a folder of
/// the test's own. What is read is held to never being less than the system's library would read: a name too
/// many refuses an answer, and a name too few would let a fallen-back answer through.
/// </summary>
public sealed class FlatGroupFileTests : IDisposable
{
    private readonly TemporaryFolder _folder = new();

    public void Dispose() => _folder.Dispose();

    private IReadOnlySet<string> Named(string text, string group = "admin") => FlatGroupFile.NamedIn(_folder.Write("group", text), group).Value;

    private SourceReadError Refused(byte[] bytes) => FlatGroupFile.NamedIn(_folder.Write("group", bytes), "admin").Error;

    [Fact]
    public void The_members_of_a_group_are_the_names_after_its_third_colon()
    {
        var file = Fixtures.FlatGroups("root,avery");

        Assert.Equal(["avery", "root"], Named(file).Order());
        Assert.Equal(["_calendar", "_cyrus", "_dovecot", "_jabber", "_postfix", "root"], Named(file, "certusers").Order(StringComparer.Ordinal));
        Assert.Equal(["root"], Named(file, "wheel"));
        Assert.Empty(Named(file, "nobody"));
        Assert.Empty(Named(file, "_lpadmin"));
    }

    // The library compares the name exactly, and so does this: another case, a longer name, or a name that only
    // begins the same is another group.
    [Theory]
    [InlineData("Admin")]
    [InlineData("admins")]
    [InlineData("adm")]
    [InlineData("80")]
    [InlineData("*")]
    [InlineData("")]
    public void A_group_the_file_has_no_line_for_has_nobody_named(string group)
    {
        Assert.Empty(Named(Fixtures.FlatGroups("root,avery"), group));
    }

    // A fixture in only one style proves little. The library passes over spaces and tabs around each part, takes
    // a name between two commas however many there are, and reads a file with no comments as it reads one with.
    [Theory]
    [InlineData("admin:*:80:root\n")]
    [InlineData("  admin\t:*:80: root \n")]
    [InlineData("wheel:*:0:root\nadmin::80:,root,,\n")]
    [InlineData("# admin:*:80:eve\n\nadmin:*:80:root\n#admin:*:80:mallory\n")]
    public void A_line_is_read_the_way_the_systems_library_reads_it(string file)
    {
        Assert.Equal(["root"], Named(file));
    }

    // Never less than the library would read. It takes the first line for a group and a line of exactly four
    // parts; every line for the group is taken here, and a line with more parts than four.
    [Fact]
    public void Every_line_for_the_group_is_taken_and_a_line_with_more_parts_than_four()
    {
        Assert.Equal(["avery", "blake", "root"], Named("admin:*:80:root\nwheel:*:0:eve\nadmin:*:80:avery,blake\n").Order());
        Assert.Equal(["avery", "root"], Named("admin:*:80:root:avery\n").Order());
        Assert.Empty(Named("admin:*:80\nadmin\nadmin:root\n"));
    }

    [Fact]
    public void A_name_is_taken_as_it_is_written_and_compared_exactly()
    {
        var named = Named("admin:*:80:root,Zoë,two words,ROOT\n");

        Assert.Equal(["ROOT", "Zoë", "root", "two words"], named.Order(StringComparer.Ordinal));
        Assert.DoesNotContain("zoë", named);
    }

    [Fact]
    public void A_file_with_nothing_in_it_names_nobody()
    {
        Assert.Empty(Named(string.Empty));
        Assert.Empty(Named("\n\n"));
    }

    // SECURITY INVARIANT: a file that is not lines of text as the library reads them is refused, and not read as
    // far as it goes. What the library would make of it is then not known.
    [Fact]
    public void A_file_that_is_not_lines_of_text_as_the_library_reads_them_is_refused()
    {
        var noEnd = Refused(Encoding.UTF8.GetBytes("wheel:*:0:root\nadmin:*:80:root"));
        var nothingAsText = Refused([.. "admin:*:80:root"u8, 0, .. "\n"u8]);
        var notText = Refused([.. "admin:*:80:ro"u8, 0xFF, 0xFE, .. "\n"u8]);
        var longLine = Refused(Encoding.UTF8.GetBytes("admin:*:80:" + new string('a', FlatGroupFile.LongestLine - 10) + "\n"));
        var asLongAsALineMayBe = FlatGroupFile.NamedIn(_folder.Write("long", "admin:*:80:" + new string('a', FlatGroupFile.LongestLine - 11) + "\n"), "admin");

        Assert.Equal("Its last line has no end, and a file written whole has one.", noEnd.Message);
        Assert.Equal("It holds a byte that is no text.", nothingAsText.Message);
        Assert.Equal("It holds a line that is not text.", notText.Message);
        Assert.Equal("It holds a line longer than the 4094 bytes that macOS reads as one line.", longLine.Message);
        Assert.All(new[] { noEnd, nothingAsText, notText, longLine }, refused =>
        {
            Assert.Equal(ReadFault.NotAPlainValue, refused.Fault);
            Assert.Equal(NotReadReason.NotUnderstood, refused.Why);
        });
        Assert.Equal(FlatGroupFile.LongestLine - 11, Assert.Single(asLongAsALineMayBe.Value).Length);
    }

    // A line that is not text is refused wherever it is: the file is taken whole or not at all.
    [Fact]
    public void A_line_that_is_not_text_is_passed_over_only_when_it_is_a_comment()
    {
        byte[] commented = [.. "# "u8, 0xFF, .. "\nadmin:*:80:root\n"u8];
        byte[] another = [.. "wheel:*:0:"u8, 0xFF, .. "\nadmin:*:80:root\n"u8];

        Assert.Equal(["root"], FlatGroupFile.NamedIn(_folder.Write("commented", commented), "admin").Value);
        Assert.Equal(ReadFault.NotAPlainValue, Refused(another).Fault);
    }

    // SECURITY INVARIANT: the file is read with a size limit and never through a link.
    [Fact]
    public void A_file_that_is_a_link_or_too_large_or_not_there_is_not_read()
    {
        var real = _folder.Write("real", Fixtures.FlatGroups());
        var link = _folder.File("link");
        File.CreateSymbolicLink(link, real);
        var atTheLimit = _folder.Write("at-the-limit", "admin:*:80:root\n" + string.Concat(Enumerable.Repeat(new string('#', 63) + "\n", (FlatGroupFile.MostBytes / 64) - 1)) + new string('#', 47) + "\n");
        var beyond = _folder.Write("beyond", File.ReadAllText(atTheLimit) + "\n");

        Assert.Equal(ReadFault.Link, FlatGroupFile.NamedIn(link, "admin").Error.Fault);
        Assert.Equal(ReadFault.Link, FlatGroupFile.NamedIn("/etc/group", "admin").Error.Fault);
        Assert.Equal(ReadFault.NotThere, FlatGroupFile.NamedIn(_folder.File("nothing-here"), "admin").Error.Fault);
        Assert.Equal(FlatGroupFile.MostBytes, new FileInfo(atTheLimit).Length);
        Assert.Equal(["root"], FlatGroupFile.NamedIn(atTheLimit, "admin").Value);
        Assert.Equal(ReadFault.TooLarge, FlatGroupFile.NamedIn(beyond, "admin").Error.Fault);
        Assert.Equal(64 * 1024, FlatGroupFile.MostBytes);
    }
}
