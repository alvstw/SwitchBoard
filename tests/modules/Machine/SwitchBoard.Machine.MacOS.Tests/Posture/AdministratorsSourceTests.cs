using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.MacOS.Posture;
using SwitchBoard.Machine.MacOS.Tests.Fakes;
using static SwitchBoard.Machine.MacOS.Tests.Posture.ReadingAssert;

namespace SwitchBoard.Machine.MacOS.Tests.Posture;

/// <summary>
/// Who administers, with the system's answer written by the test and the flat file of groups in a folder of
/// the test's own. As macOS ships that file, it names the system's own account for the group and nobody else.
/// </summary>
public sealed class AdministratorsSourceTests : IDisposable
{
    private const string NamesNobodyElse = "The answer names nobody the flat file of groups does not name, which is what the call answers when macOS's directory service does not. Whether it is the whole group cannot be told.";

    private readonly TemporaryFolder _folder = new();

    public void Dispose() => _folder.Dispose();

    private string FlatFile(string administrators = "root") => _folder.Write("group", Fixtures.FlatGroups(administrators));

    private AdministratorsSource Answering(IReadOnlyList<string>? members, int error = 0, string? flatFile = null) =>
        new(_ => new SystemAnswer<IReadOnlyList<string>?>(members, error), flatFile ?? FlatFile());

    [Fact]
    public void Who_administers_is_the_members_of_the_admin_group_in_order()
    {
        string? asked = null;
        var source = new AdministratorsSource(
            group =>
            {
                asked = group;
                return new SystemAnswer<IReadOnlyList<string>?>(["root", "blake", "avery"], 0);
            },
            FlatFile());

        var reading = Assert.Single(source.Read(At));

        Assert.Equal("admin", asked);
        Assert.Equal(Protection.Administrators, reading.Protection);
        Assert.Equal(ReadingState.Members, reading.State);
        Assert.Equal(ReadingStanding.NotJudged, reading.Standing);
        Assert.Equal(["avery", "blake", "root"], reading.Members.Select(member => member.Value));
        Assert.Equal("getgrnam(\"admin\")", reading.Source);
    }

    // SECURITY INVARIANT: the names are in the reading's list of members and nowhere else. The detail says how
    // many, so that what is answered to a caller that may only observe names nobody. It also says what the
    // count is of and what it leaves out, and ends on the count, so that a list of names put after it reads on.
    [Fact]
    public void The_detail_says_how_many_and_what_is_not_counted_and_never_who()
    {
        var several = Assert.Single(Answering(["root", "blake", "avery"]).Read(At));
        var one = Assert.Single(Answering(["avery"]).Read(At));

        Assert.Equal("Not counting members by nested group or by identifier alone, macOS's directory service names 3 accounts in the group.", several.Detail);
        Assert.Equal("Not counting members by nested group or by identifier alone, macOS's directory service names 1 account in the group.", one.Detail);
        Assert.All(new[] { "root", "blake", "avery" }, name =>
        {
            Assert.DoesNotContain(name, several.Detail, StringComparison.Ordinal);
            Assert.DoesNotContain(name, several.Source, StringComparison.Ordinal);
            Assert.DoesNotContain(name, several.ToString(), StringComparison.Ordinal);
        });
    }

    [Fact]
    public void A_member_named_twice_is_one_member()
    {
        var reading = Assert.Single(Answering(["avery", "root", "avery"]).Read(At));

        Assert.Equal(["avery", "root"], reading.Members.Select(member => member.Value));
        Assert.EndsWith(" names 2 accounts in the group.", reading.Detail, StringComparison.Ordinal);
    }

    [Fact]
    public void A_Mac_with_no_such_group_is_not_read()
    {
        IsNotRead(Assert.Single(Answering(members: null).Read(At)), NotReadReason.NotThere, "This Mac has no group of that name.");
    }

    [Theory]
    [InlineData(13, NotReadReason.Refused)]
    [InlineData(34, NotReadReason.NotUnderstood)]
    [InlineData(5, NotReadReason.Failed)]
    public void A_call_that_fails_is_not_read(int error, NotReadReason why)
    {
        IsNotRead(Assert.Single(Answering(["root", "avery"], error).Read(At)), why);
    }

    // SECURITY INVARIANT: what the system says is input. A name that is none, and the group is not read: it is
    // never read in part, because a list of administrators with one left out would be believed.
    [Theory]
    [InlineData("")]
    [InlineData("two words")]
    [InlineData("escape\u001b[2J")]
    [InlineData("line\nbreak")]
    public void A_group_with_a_member_whose_name_is_none_is_not_read_at_all(string name)
    {
        var reading = Assert.Single(Answering(["root", name, "avery"]).Read(At));

        IsNotRead(reading, NotReadReason.NotUnderstood, "A member's name is not one an account can have.");
        Assert.Empty(reading.Members);
    }

    [Fact]
    public void A_group_is_read_at_exactly_the_most_members_and_not_read_with_one_more()
    {
        List<string> Named(int count) => [.. Enumerable.Range(0, count).Select(number => $"account{number:D3}")];

        var full = Assert.Single(Answering(Named(PostureConsts.MostMembers)).Read(At));
        var beyond = Assert.Single(Answering(Named(PostureConsts.MostMembers + 1)).Read(At));

        Assert.Equal(PostureConsts.MostMembers, full.Members.Count);
        IsNotRead(beyond, NotReadReason.NotUnderstood, "The group has more than the 256 members that are read.");
    }

    // SECURITY INVARIANT: on a version of macOS nobody verified, the call may be gone, or its library. That is
    // not read, with the reason, and is not an exception that reaches whoever asked.
    [Fact]
    public void A_macOS_that_does_not_have_the_call_or_its_library_is_not_read()
    {
        const string said = "This version of macOS does not have a call, or the library of one, that it is read by.";
        AdministratorsSource Throwing(Exception notThere) => new(_ => throw notThere, FlatFile());

        IsNotRead(Assert.Single(Throwing(new EntryPointNotFoundException("getgrnam_r")).Read(At)), NotReadReason.NotThere, said);
        IsNotRead(Assert.Single(Throwing(new DllNotFoundException("/usr/lib/libSystem.B.dylib")).Read(At)), NotReadReason.NotThere, said);
    }

    // ---- whether the directory service answered ------------------------------------------------------------------

    // SECURITY INVARIANT: a failure of macOS's directory service must not read as a shorter list. The call does
    // not say when it fell back on the flat file of groups, which names the system's own account and nobody
    // else. So an answer that names nobody but whom that file names is not read: it is what a failure looks
    // like, and it cannot be told from one.
    [Theory]
    [InlineData("root", "root")]
    [InlineData("root", "root,avery")]
    [InlineData("avery,root", "root,avery")]
    [InlineData("root,root", "root")]
    [InlineData("avery", " avery ,\troot")]
    public void An_answer_that_names_nobody_but_whom_the_flat_file_names_is_not_read(string answered, string inTheFlatFile)
    {
        var reading = Assert.Single(Answering(answered.Split(','), flatFile: FlatFile(inTheFlatFile)).Read(At));

        IsNotRead(reading, NotReadReason.NotUnderstood, NamesNobodyElse);
        Assert.Empty(reading.Members);
        Assert.DoesNotContain("root", reading.Detail, StringComparison.Ordinal);
        Assert.DoesNotContain("avery", reading.Detail, StringComparison.Ordinal);
    }

    // The directory service may leave the members out of its answer, and the call then hands over a group with
    // nobody in it. A Mac is never administered by nobody: that is an answer that was not understood.
    [Fact]
    public void An_answer_that_names_nobody_at_all_is_not_read()
    {
        var withTheFlatFile = Assert.Single(Answering([]).Read(At));
        var withNoLineForTheGroup = Assert.Single(Answering([], flatFile: _folder.Write("other", "wheel:*:0:root\n")).Read(At));

        Assert.All(new[] { withTheFlatFile, withNoLineForTheGroup }, reading =>
        {
            IsNotRead(reading, NotReadReason.NotUnderstood, "The call answered with a group that has nobody in it, which is what it hands over when macOS's directory service leaves the members out. It is not taken for a Mac that nobody administers.");
            Assert.Empty(reading.Members);
        });
    }

    // One account that the flat file does not name is what that file cannot have said, and so the answer is not
    // the flat file's. Where the file has no line for the group at all, it cannot have answered for it.
    [Theory]
    [InlineData("root,avery", "root", 2)]
    [InlineData("avery", "root", 1)]
    [InlineData("root,avery", "", 2)]
    [InlineData("Root", "root", 1)]
    [InlineData("root,avery,blake", "root,avery", 3)]
    public void One_account_the_flat_file_does_not_name_tells_that_the_flat_file_did_not_answer(string answered, string inTheFlatFile, int members)
    {
        var reading = Assert.Single(Answering(answered.Split(','), flatFile: FlatFile(inTheFlatFile)).Read(At));

        Assert.Equal(ReadingState.Members, reading.State);
        Assert.Equal(members, reading.Members.Count);
    }

    [Fact]
    public void A_flat_file_with_no_line_for_the_group_cannot_have_answered_for_it()
    {
        var reading = Assert.Single(Answering(["root"], flatFile: _folder.Write("other", "##\n# admin:*:80:root\n##\nwheel:*:0:root\nadmins:*:81:root\n")).Read(At));

        Assert.Equal(ReadingState.Members, reading.State);
        Assert.Equal(["root"], reading.Members.Select(member => member.Value));
    }

    // SECURITY INVARIANT: when the flat file cannot be read, whether it answered cannot be told, and the group
    // is not read. A file that is missing is not taken for a file that names nobody.
    [Fact]
    public void A_flat_file_that_cannot_be_read_leaves_the_group_not_read()
    {
        const string couldNotBeTold = "Whether macOS's directory service gave the answer could not be told: the flat file of groups, which the call falls back on, was not read. ";
        var real = FlatFile();
        var link = _folder.File("link");
        File.CreateSymbolicLink(link, real);
        var refused = _folder.Write("refused", Fixtures.FlatGroups());
        File.SetUnixFileMode(refused, UnixFileMode.None);
        var large = _folder.Write("large", Fixtures.FlatGroups() + new string('#', FlatGroupFile.MostBytes) + "\n");
        Directory.CreateDirectory(_folder.File("a-folder"));

        IReadOnlyList<string> answered = ["root", "avery"];
        IsNotRead(Assert.Single(Answering(answered, flatFile: _folder.File("nothing-here")).Read(At)), NotReadReason.NotThere, couldNotBeTold + "It is not there.");
        IsNotRead(Assert.Single(Answering(answered, flatFile: link).Read(At)), NotReadReason.NotUnderstood, couldNotBeTold + "It is a link, or is reached through one, and links are not followed.");
        IsNotRead(Assert.Single(Answering(answered, flatFile: refused).Read(At)), NotReadReason.Refused, couldNotBeTold + "macOS refused to open it for the account SwitchBoard runs as.");
        IsNotRead(Assert.Single(Answering(answered, flatFile: large).Read(At)), NotReadReason.NotUnderstood, couldNotBeTold + $"It is larger than the {FlatGroupFile.MostBytes} bytes that are read.");
        IsNotRead(Assert.Single(Answering(answered, flatFile: _folder.File("a-folder")).Read(At)), NotReadReason.NotUnderstood, couldNotBeTold + "It is not a regular file.");
        IsNotRead(Assert.Single(Answering(answered, flatFile: _folder.Write("cut", "wheel:*:0:root\nadmin:*:80:root")).Read(At)), NotReadReason.NotUnderstood, couldNotBeTold + "Its last line has no end, and a file written whole has one.");
        Assert.Equal(ReadingState.Members, Assert.Single(Answering(answered, flatFile: real).Read(At)).State);
    }

    // A reading's detail is cut at its limit, and one that was cut would say half of what it has to.
    [Fact]
    public void Every_detail_is_said_whole()
    {
        var link = _folder.File("link");
        File.CreateSymbolicLink(link, FlatFile());

        var details = new[]
        {
            Assert.Single(Answering(["root"]).Read(At)).Detail,
            Assert.Single(Answering([]).Read(At)).Detail,
            Assert.Single(Answering(["root", "avery"], flatFile: link).Read(At)).Detail,
            Assert.Single(Answering([.. Enumerable.Range(0, PostureConsts.MostMembers).Select(number => $"account{number:D3}")]).Read(At)).Detail,
        };

        Assert.All(details, detail =>
        {
            Assert.True(detail.Length < PostureConsts.MaxDetailLength, $"A detail is {detail.Length} characters.");
            Assert.EndsWith(".", detail, StringComparison.Ordinal);
        });
    }

    // On a version of macOS nobody verified, a reading says that before anything else, and what the source said
    // has to fit after it: the longest thing this source says of a group it read, behind the longest thing a
    // reading can be told about where it was read, is still said whole.
    [Theory]
    [InlineData("9999.9999.9999")]
    [InlineData(null)]
    public void What_is_said_of_a_group_that_was_read_fits_behind_what_says_that_it_is_unverified(string? running)
    {
        var read = Assert.Single(Answering([.. Enumerable.Range(0, PostureConsts.MostMembers).Select(number => $"account{number:D3}")]).Read(At));

        var taken = read.TakenOn(
            running is null ? CSharpFunctionalExtensions.Maybe<Domain.Posture.MacOSVersion>.None : Domain.Posture.MacOSVersion.Create(running).Value,
            Domain.Posture.VerifiedVersions.Of("26.4", "27.0.1"));

        Assert.False(taken.Verified);
        Assert.StartsWith("Read on ", taken.Detail, StringComparison.Ordinal);
        Assert.EndsWith(" macOS's directory service names 256 accounts in the group.", taken.Detail, StringComparison.Ordinal);
        Assert.True(taken.Detail.Length < PostureConsts.MaxDetailLength, $"The detail is {taken.Detail.Length} characters.");
    }

    [Fact]
    public void The_flat_file_is_named_in_full_by_its_real_directories()
    {
        Assert.Equal("/private/etc/group", AdministratorsSource.FlatFile);
    }

    [Fact]
    public void The_real_call_takes_no_more_members_than_one_beyond_what_a_reading_holds()
    {
        Assert.Equal(PostureConsts.MostMembers + 1, MacSystem.MostMembersTaken);
        Assert.Equal(PostureConsts.MaxAccountNameLength, MacSystem.LongestMemberName);
        Assert.Equal(64 * 1024, MacSystem.MostGroupBytes);
    }

    // ---- the real call ------------------------------------------------------------------------------------------

    private static AdministratorsSource TheRealSource(Action called) => new(
        group =>
        {
            called();
            return MacSystem.GroupMembers(group);
        },
        AdministratorsSource.FlatFile);

    // The real call and the real flat file, on the Mac the tests run on, asked as the module asks them: once,
    // whichever macOS this is. On a version the source is verified on it reads the group. One thing is left to
    // the Mac: a group that names nobody the flat file does not is not read on any Mac, and then the test holds
    // the reading to exactly that, and to its being true of what the call answered. On any other version what
    // it answers is unverified, and whether it could read is that macOS's business.
    [Fact]
    public async Task The_real_call_is_asked_once_and_on_a_version_it_is_verified_on_it_reads_the_group()
    {
        var calls = 0;
        var source = TheRealSource(() => Interlocked.Increment(ref calls));

        var reading = Assert.Single(await RealSources.AskAsync(source));

        Assert.Equal(1, calls);
        Assert.Equal(RealSources.IsVerifiedHere(source), reading.Verified);
        if (!RealSources.IsVerifiedHere(source))
        {
            return;
        }

        if (reading.State == ReadingState.Members)
        {
            Assert.InRange(reading.Members.Count, 1, PostureConsts.MostMembers);
            return;
        }

        Assert.True(reading.Detail == NamesNobodyElse, "The group of administrators was not read on a version of macOS its source is verified on, and not because it names nobody the flat file does not.");
        var answered = RealSources.WithinTheDeadline(() => MacSystem.GroupMembers(AdministratorsSource.Group)).Value!;
        var inTheFlatFile = FlatGroupFile.NamedIn(AdministratorsSource.FlatFile, AdministratorsSource.Group).Value;
        Assert.True(answered.All(inTheFlatFile.Contains), "The reading says the answer names nobody the flat file does not, and it does.");
    }

    // SECURITY INVARIANT: the members are read from where grp.h puts them in what the system hands back. They are
    // held to what the system says of the same group when it is asked another way, by the plain form of the
    // call, read through a structure the runtime lays out: read from the wrong place, the list is a name that
    // is none, or another list. Nobody is named in a failure.
    [AsksTheRealCallFact(typeof(AdministratorsSource))]
    public void The_members_the_real_call_reads_are_the_ones_the_system_gives_when_asked_another_way()
    {
        var read = RealSources.WithinTheDeadline(() => MacSystem.GroupMembers(AdministratorsSource.Group));
        var plainly = RealSources.WithinTheDeadline(() => AnotherWayOfAsking.GroupMembers(AdministratorsSource.Group));

        Assert.False(read.Failed, "The call did not answer on a version of macOS it is verified on.");
        Assert.True(read.Value is { Count: > 0 }, "The call answered with no group, or with a group that has nobody in it.");
        Assert.True(read.Value.All(name => name.Length > 0), "The call's answer was read as a name that is none: the list of members is read from the wrong place.");
        Assert.True(plainly is not null && read.Value.SequenceEqual(plainly), "The members read from the system's answer are not the ones it gives when asked another way.");
    }

    [AsksTheRealCallFact(typeof(AdministratorsSource))]
    public void The_real_flat_file_is_read_and_is_lines_of_text_as_the_library_reads_them()
    {
        Assert.True(FlatGroupFile.NamedIn(AdministratorsSource.FlatFile, AdministratorsSource.Group).IsSuccess, "The flat file of groups was not read on a version of macOS the source is verified on.");
    }

    [AsksTheRealCallFact(typeof(AdministratorsSource))]
    public void The_real_call_says_that_a_group_nobody_has_is_not_there_and_does_not_fail()
    {
        var answer = RealSources.WithinTheDeadline(() => MacSystem.GroupMembers("switchboard-no-such-group-7f3a"));

        Assert.False(answer.Failed);
        Assert.Null(answer.Value);
        IsNotRead(Assert.Single(new AdministratorsSource(_ => answer, FlatFile()).Read(At)), NotReadReason.NotThere);
    }
}
