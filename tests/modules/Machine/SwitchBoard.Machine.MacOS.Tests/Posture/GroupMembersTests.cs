using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Text;

namespace SwitchBoard.Machine.MacOS.Tests.Posture;

/// <summary>
/// What the system hands back about a group, read as input: a list of pointers to names, all of it inside a
/// buffer the caller gave. Each test lays such a buffer out by hand, some of them wrongly.
/// </summary>
public sealed class GroupMembersTests
{
    private const int ListAt = 256;

    /// <summary>Lays out a buffer, hands it over held in place, and says what was read from it.</summary>
    private static List<string> Read(Action<byte[], long> layOut, int? listAt = ListAt)
    {
        var buffer = new byte[512];
        var held = GCHandle.Alloc(buffer, GCHandleType.Pinned);
        try
        {
            var address = held.AddrOfPinnedObject();
            layOut(buffer, address);
            return MacSystem.Members(listAt is { } at ? address + at : 0, address, buffer.Length);
        }
        finally
        {
            held.Free();
        }
    }

    private static void Name(byte[] buffer, int at, string name) => Encoding.UTF8.GetBytes(name + "\0").CopyTo(buffer, at);

    private static void Entry(byte[] buffer, int index, long pointsTo) => BinaryPrimitives.WriteInt64LittleEndian(buffer.AsSpan(ListAt + (index * 8)), pointsTo);

    [Fact]
    public void The_names_are_read_in_the_order_of_the_list_up_to_its_end()
    {
        var members = Read((buffer, address) =>
        {
            Name(buffer, 0, "root");
            Name(buffer, 16, "avery");
            Name(buffer, 32, "zoë");
            Entry(buffer, 0, address + 16);
            Entry(buffer, 1, address);
            Entry(buffer, 2, address + 32);
            Entry(buffer, 3, 0);
            Entry(buffer, 4, address + 16);
        });

        Assert.Equal(["avery", "root", "zoë"], members);
    }

    [Fact]
    public void A_list_that_ends_at_once_is_a_group_with_nobody_in_it()
    {
        Assert.Empty(Read((buffer, _) => Entry(buffer, 0, 0)));
    }

    // SECURITY INVARIANT: whatever is not exactly a list of names inside the buffer ends in a name that is
    // none, so that the group is not understood. The names up to there are never handed over as the whole list.
    [Fact]
    public void A_name_that_points_outside_the_buffer_ends_the_list_with_a_name_that_is_none()
    {
        var before = Read((buffer, address) =>
        {
            Name(buffer, 0, "root");
            Entry(buffer, 0, address);
            Entry(buffer, 1, address - 8);
            Entry(buffer, 2, 0);
        });
        var after = Read((buffer, address) =>
        {
            Name(buffer, 0, "root");
            Entry(buffer, 0, address);
            Entry(buffer, 1, address + buffer.Length);
            Entry(buffer, 2, 0);
        });

        Assert.Equal(["root", string.Empty], before);
        Assert.Equal(["root", string.Empty], after);
    }

    [Fact]
    public void A_list_that_is_not_in_the_buffer_is_a_name_that_is_none()
    {
        Assert.Equal([string.Empty], Read((_, _) => { }, listAt: null));
        Assert.Equal([string.Empty], Read((_, _) => { }, listAt: -64));
        Assert.Equal([string.Empty], Read((_, _) => { }, listAt: 512));
        Assert.Equal([string.Empty], Read((_, _) => { }, listAt: 508));
    }

    [Fact]
    public void A_list_that_runs_off_the_end_of_the_buffer_ends_with_a_name_that_is_none()
    {
        var members = Read((buffer, address) =>
        {
            Name(buffer, 0, "root");
            for (var index = 0; index < (buffer.Length - ListAt) / 8; index++)
            {
                Entry(buffer, index, address);
            }
        });

        Assert.Equal(32, members.Count(member => member == "root"));
        Assert.Equal(string.Empty, members[^1]);
        Assert.Equal(33, members.Count);
    }

    [Fact]
    public void A_name_with_no_end_in_the_buffer_or_longer_than_a_name_can_be_or_empty_is_a_name_that_is_none()
    {
        var noEnd = Read((buffer, address) =>
        {
            buffer.AsSpan(500).Fill((byte)'a');
            Entry(buffer, 0, address + 500);
            Entry(buffer, 1, 0);
        });
        var empty = Read((buffer, address) =>
        {
            Entry(buffer, 0, address + 8);
            Entry(buffer, 1, 0);
        });

        var large = new byte[2048];
        var held = GCHandle.Alloc(large, GCHandleType.Pinned);
        try
        {
            var address = held.AddrOfPinnedObject();
            large.AsSpan(0, MacSystem.LongestMemberName + 1).Fill((byte)'a');
            large.AsSpan(512, MacSystem.LongestMemberName).Fill((byte)'b');
            BinaryPrimitives.WriteInt64LittleEndian(large.AsSpan(1024), address);
            BinaryPrimitives.WriteInt64LittleEndian(large.AsSpan(1032), address + 512);
            var read = MacSystem.Members(address + 1024, address, large.Length);

            // One character more than a name can have is none; exactly as long as one can be is a name.
            Assert.Equal([string.Empty, new string('b', MacSystem.LongestMemberName)], read);
        }
        finally
        {
            held.Free();
        }

        Assert.Equal([string.Empty], noEnd);
        Assert.Equal([string.Empty], empty);
    }

    [Fact]
    public void A_name_that_is_not_text_is_a_name_that_is_none()
    {
        var members = Read((buffer, address) =>
        {
            buffer[0] = (byte)'a';
            buffer[1] = 0xFF;
            buffer[2] = 0xFE;
            buffer[3] = 0;
            Entry(buffer, 0, address);
            Entry(buffer, 1, 0);
        });

        Assert.Equal([string.Empty], members);
    }

    // ---- asking again with more room ------------------------------------------------------------------------------

    /// <summary>
    /// Answers in place of the system's call: "too small" for as long as it is given fewer bytes than it needs,
    /// and then a group laid out in what it was given, the way the system lays one out. It notes each size it
    /// was offered. The layout is written out here as grp.h has it: 32 bytes, the list of members at 24.
    /// </summary>
    private static unsafe GroupEntryCall Needing(long needs, List<int> offered, params string[] members) =>
        (string _, byte* group, byte* buffer, nuint length, out byte* found) =>
        {
            offered.Add((int)length);
            found = null;
            if ((long)length < needs)
            {
                return 34;
            }

            var list = (byte**)buffer;
            var at = buffer + ((members.Length + 1) * sizeof(byte*));
            for (var index = 0; index < members.Length; index++)
            {
                var name = Encoding.UTF8.GetBytes(members[index] + "\0");
                name.CopyTo(new Span<byte>(at, name.Length));
                list[index] = at;
                at += name.Length;
            }

            list[members.Length] = null;
            new Span<byte>(group, 32).Clear();
            *(byte***)(group + 24) = list;
            found = group;
            return 0;
        };

    // The call says when the room it was given is too small, and it is asked again with four times as much:
    // 4096 bytes, then 16384, then 65536, which is the most a group's names may take.
    [Theory]
    [InlineData(1, new[] { 4096 })]
    [InlineData(4096, new[] { 4096 })]
    [InlineData(4097, new[] { 4096, 16384 })]
    [InlineData(16384, new[] { 4096, 16384 })]
    [InlineData(16385, new[] { 4096, 16384, 65536 })]
    [InlineData(65536, new[] { 4096, 16384, 65536 })]
    public void A_group_whose_names_do_not_fit_is_asked_for_again_with_more_room_until_they_do(int needs, int[] asked)
    {
        var offered = new List<int>();

        var answer = MacSystem.GroupMembers("admin", Needing(needs, offered, "root", "avery", "zoë"));

        Assert.Equal(asked, offered);
        Assert.False(answer.Failed);
        Assert.Equal(["root", "avery", "zoë"], answer.Value);
    }

    // SECURITY INVARIANT: the room a group's names may take has a limit, and a group that needs more is not read.
    // It is never asked for with more than the limit, and what did not fit is not read as far as it went.
    [Theory]
    [InlineData(65537)]
    [InlineData(long.MaxValue)]
    public void A_group_whose_names_never_fit_is_given_up_on_at_the_limit_and_is_not_read(long needs)
    {
        var offered = new List<int>();

        var answer = MacSystem.GroupMembers("admin", Needing(needs, offered, "root", "avery"));

        Assert.Equal([4096, 16384, MacSystem.MostGroupBytes], offered);
        Assert.Equal(MacSystem.ResultTooLarge, answer.Error);
        Assert.Null(answer.Value);
        Assert.Equal(34, MacSystem.ResultTooLarge);
    }

    [Fact]
    public unsafe void A_call_that_fails_for_another_reason_or_finds_no_group_is_not_asked_again()
    {
        var failing = 0;
        var finding = 0;

        var failed = MacSystem.GroupMembers("admin", (string _, byte* _, byte* _, nuint _, out byte* found) =>
        {
            failing++;
            found = null;
            return 5;
        });
        var none = MacSystem.GroupMembers("admin", (string _, byte* _, byte* _, nuint _, out byte* found) =>
        {
            finding++;
            found = null;
            return 0;
        });

        Assert.Equal((1, 1), (failing, finding));
        Assert.Equal(5, failed.Error);
        Assert.Null(failed.Value);
        Assert.False(none.Failed);
        Assert.Null(none.Value);
    }

    // What the call is given: the group's name, and each time room that nothing was written in before.
    [Fact]
    public unsafe void The_call_is_asked_by_the_groups_name_and_given_empty_room_each_time()
    {
        var names = new List<string>();
        var empty = new List<bool>();

        MacSystem.GroupMembers("made-up-group", (string name, byte* _, byte* buffer, nuint length, out byte* found) =>
        {
            names.Add(name);
            empty.Add(new ReadOnlySpan<byte>(buffer, (int)length).IndexOfAnyExcept((byte)0) < 0);
            new Span<byte>(buffer, (int)length).Fill(0x41);
            found = null;
            return 34;
        });

        Assert.Equal(["made-up-group", "made-up-group", "made-up-group"], names);
        Assert.Equal([true, true, true], empty);
    }

    [Fact]
    public void No_more_members_are_taken_than_one_beyond_what_a_reading_holds()
    {
        var large = new byte[8 * 1024];
        var held = GCHandle.Alloc(large, GCHandleType.Pinned);
        try
        {
            var address = held.AddrOfPinnedObject();
            Encoding.UTF8.GetBytes("root\0").CopyTo(large, 0);
            for (var index = 0; index < 1000; index++)
            {
                BinaryPrimitives.WriteInt64LittleEndian(large.AsSpan(16 + (index * 8)), address);
            }

            Assert.Equal(MacSystem.MostMembersTaken, MacSystem.Members(address + 16, address, large.Length).Count);
        }
        finally
        {
            held.Free();
        }
    }
}
