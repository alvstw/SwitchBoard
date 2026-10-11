using System.Text;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.MacOS.PropertyLists;
using SwitchBoard.Machine.MacOS.Tests.Fakes;
using static SwitchBoard.Machine.MacOS.Tests.Fakes.BinaryPropertyList;

namespace SwitchBoard.Machine.MacOS.Tests.PropertyLists;

/// <summary>
/// The reader of property lists against the system's own library: both formats, every kind of value, each
/// limit at its edge, and input that is not what it should be. After every reading the reader has given back,
/// by its own count, everything it took of the library's. That the library was told to release it is another
/// matter, which the count cannot see: <see cref="PropertyListLeakTests"/> measures the process for that.
/// </summary>
public sealed class PropertyListReaderTests : IDisposable
{
    private static readonly PropertyListLimits Small = new(MostBytes: 64 * 1024, MostDepth: 6, MostValues: 100, MostContent: 1000);

    private readonly List<PropertyListReader> _readers = [];

    private PropertyListReader Reader(PropertyListLimits? limits = null)
    {
        var reader = new PropertyListReader(limits ?? PropertyListLimits.Default);
        _readers.Add(reader);
        return reader;
    }

    // Every reference the library hands over is taken into a holder, and every holder is let go of on every
    // path: whatever a test made a reader do, well-formed or refused, its count is zero afterwards. The count is
    // kept by the lines that release, so it holds the pairing and not the release itself.
    public void Dispose() => Assert.All(_readers, reader => Assert.Equal(0, reader.Outstanding));

    private static byte[] Xml(string body) => Encoding.UTF8.GetBytes($"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\">{body}</plist>");

    private static string Nested(string open, string close, int depth, string innermost) =>
        string.Concat(Enumerable.Repeat(open, depth)) + innermost + string.Concat(Enumerable.Repeat(close, depth));

    private static Node NestedBinary(int depth)
    {
        Node node = new Text("innermost");
        for (var level = 0; level < depth; level++)
        {
            node = new List(node);
        }

        return node;
    }

    private static void AssertEveryKind(PropertyListValue list)
    {
        var dictionary = Assert.IsType<PropertyListDictionary>(list);
        Assert.Equal("café 🔒 & more", Assert.IsType<PropertyListText>(dictionary["text"]).Value);
        Assert.Equal(-42, Assert.IsType<PropertyListInteger>(dictionary["whole"]).Value);
        Assert.Equal(2.5, Assert.IsType<PropertyListReal>(dictionary["real"]).Value);
        Assert.True(Assert.IsType<PropertyListBoolean>(dictionary["yes"]).Value);
        Assert.False(Assert.IsType<PropertyListBoolean>(dictionary["no"]).Value);
        Assert.Equal(new DateTimeOffset(2026, 9, 30, 4, 12, 9, TimeSpan.Zero), Assert.IsType<PropertyListDate>(dictionary["when"]).Value);
        Assert.Equal(new byte[] { 0, 1, 2, 255 }, Assert.IsType<PropertyListData>(dictionary["bytes"]).Bytes.ToArray());

        var items = Assert.IsType<PropertyListArray>(dictionary["list"]).Items;
        Assert.Equal("one", Assert.IsType<PropertyListText>(items[0]).Value);
        Assert.Equal(2, Assert.IsType<PropertyListInteger>(items[1]).Value);
        Assert.Empty(Assert.IsType<PropertyListArray>(items[2]).Items);
        Assert.Empty(Assert.IsType<PropertyListDictionary>(dictionary["nothing in it"]).Entries);
        Assert.Equal(string.Empty, Assert.IsType<PropertyListText>(dictionary["empty text"]).Value);
        Assert.Equal(10, dictionary.Entries.Count);
        Assert.Null(dictionary["not there"]);
        Assert.Null(dictionary["Text"]);
    }

    // ---- both formats, every kind of value ---------------------------------------------------------------------

    [Fact]
    public void A_list_in_XML_is_read_with_every_kind_of_value()
    {
        var read = Reader().Read(Encoding.UTF8.GetBytes(Fixtures.EveryKindOnOneLine));

        AssertEveryKind(read.Value);
    }

    [Fact]
    public void A_binary_list_is_read_with_every_kind_of_value()
    {
        var seconds = (new DateTimeOffset(2026, 9, 30, 4, 12, 9, TimeSpan.Zero) - new DateTimeOffset(2001, 1, 1, 0, 0, 0, TimeSpan.Zero)).TotalSeconds;
        var bytes = Write(new Dict(
            (new Text("text"), new Text("café 🔒 & more")),
            (new Text("whole"), new Integer(-42)),
            (new Text("real"), new Real(2.5)),
            (new Text("yes"), new Bool(true)),
            (new Text("no"), new Bool(false)),
            (new Text("when"), new Date(seconds)),
            (new Text("bytes"), new Data([0, 1, 2, 255])),
            (new Text("list"), new List(new Text("one"), new Integer(2), new List())),
            (new Text("nothing in it"), new Dict()),
            (new Text("empty text"), new Text(string.Empty))));

        var read = Reader().Read(bytes);

        AssertEveryKind(read.Value);
    }

    // A fixture in only its author's style proves little. These two are one made-up list: once as the system's
    // tools write XML, and once as the system's own converter wrote it in binary.
    [Fact]
    public void A_list_as_the_system_writes_it_is_read_the_same_from_XML_and_from_binary()
    {
        var fromXml = Assert.IsType<PropertyListDictionary>(Reader().Read(Encoding.UTF8.GetBytes(Fixtures.LoginWindowXml)).Value);
        var fromBinary = Assert.IsType<PropertyListDictionary>(Reader().Read(Fixtures.LoginWindowBinary).Value);

        Assert.All(new[] { fromXml, fromBinary }, list =>
        {
            Assert.False(Assert.IsType<PropertyListBoolean>(list["GuestEnabled"]).Value);
            Assert.True(Assert.IsType<PropertyListBoolean>(list["UseVoiceOverLegacyMigrated"]).Value);
            Assert.Equal(48700352, Assert.IsType<PropertyListInteger>(list["OptimizerLastRunForBuild"]).Value);
            Assert.Equal("avery", Assert.IsType<PropertyListText>(list["lastUserName"]).Value);
            Assert.Equal(["avery", "blake"], Assert.IsType<PropertyListArray>(list["RecentUsers"]).Items.Select(item => Assert.IsType<PropertyListText>(item).Value));
            Assert.Equal(1, Assert.IsType<PropertyListInteger>(list["AccountInfo"]?["FirstLogins"]?["avery"]).Value);
            Assert.Empty(Assert.IsType<PropertyListDictionary>(list["AccountInfo"]?["OnConsole"]).Entries);
            Assert.Null(list["autoLoginUser"]);
            Assert.Equal(7, list.Entries.Count);
        });
    }

    [Fact]
    public void A_date_and_numbers_and_lists_are_read_from_what_the_systems_own_converter_wrote()
    {
        var list = Assert.IsType<PropertyListDictionary>(Reader().Read(Fixtures.SoftwareUpdateBinary).Value);

        Assert.True(Assert.IsType<PropertyListBoolean>(list["AutomaticCheckEnabled"]).Value);
        Assert.False(Assert.IsType<PropertyListBoolean>(list["AutomaticallyInstallMacOSUpdates"]).Value);
        Assert.Equal(new DateTimeOffset(2026, 9, 30, 4, 12, 9, TimeSpan.Zero), Assert.IsType<PropertyListDate>(list["LastFullSuccessfulDate"]).Value);
        Assert.Equal(2, Assert.IsType<PropertyListInteger>(list["LastResultCode"]).Value);
        Assert.Equal(["en-GB", "en"], Assert.IsType<PropertyListArray>(list["PrimaryLanguages"]).Items.Select(item => Assert.IsType<PropertyListText>(item).Value));
        Assert.Empty(Assert.IsType<PropertyListArray>(list["RecommendedUpdates"]).Items);
    }

    [Theory]
    [InlineData("<string>alone</string>")]
    [InlineData("<array><string>alone</string></array>")]
    public void The_outermost_value_may_be_of_any_kind(string body)
    {
        var read = Reader().Read(Xml(body)).Value;

        Assert.Equal("alone", Assert.IsType<PropertyListText>(read is PropertyListArray array ? array.Items[0] : read).Value);
    }

    [Fact]
    public void Whole_numbers_are_read_across_all_of_64_bits()
    {
        var read = Reader().Read(Xml($"<array><integer>{long.MaxValue}</integer><integer>{long.MinValue}</integer><integer>0</integer></array>"));

        Assert.Equal([long.MaxValue, long.MinValue, 0], Assert.IsType<PropertyListArray>(read.Value).Items.Select(item => Assert.IsType<PropertyListInteger>(item).Value));
        Assert.Equal(long.MinValue, Assert.IsType<PropertyListInteger>(Reader().Read(Write(new Integer(long.MinValue))).Value).Value);
    }

    // The parsing is the library's, and so is what it makes of a whole number wider than 64 bits. On macOS
    // 27.0.1 it cuts one down to 64 bits as it parses, in either format, and hands over a number like any
    // other; a number it will not have at all makes the list no property list. Either way what comes out is
    // what macOS's own programs read from the same file, and never anything but a whole number or a refusal.
    [Fact]
    public void A_whole_number_wider_than_64_bits_is_a_whole_number_as_the_library_reads_it_or_a_refusal()
    {
        var wide = new[]
        {
            Reader().Read(Write(new Huge(((UInt128)1 << 126) + 5))),
            Reader().Read(Xml("<integer>18446744073709551615</integer>")),
        };

        Assert.All(wide, read => Assert.True(read.IsFailure || read.Value is PropertyListInteger));
        Assert.Equal(ReadFault.NotAPropertyList, Reader().Read(Xml("<integer>340282366920938463463374607431768211455</integer>")).Error.Fault);
        Assert.Equal(ReadFault.NotAPropertyList, Reader().Read(Xml("<integer>-9223372036854775809</integer>")).Error.Fault);
    }

    [Fact]
    public void A_real_number_is_taken_as_it_is_even_when_it_is_no_number()
    {
        var read = Reader().Read(Write(new List(new Real(double.NaN), new Real(double.PositiveInfinity), new Real(-0.5e-300))));

        var items = Assert.IsType<PropertyListArray>(read.Value).Items.Select(item => Assert.IsType<PropertyListReal>(item).Value).ToList();
        Assert.True(double.IsNaN(items[0]));
        Assert.Equal(double.PositiveInfinity, items[1]);
        Assert.Equal(-0.5e-300, items[2]);
    }

    [Theory]
    [InlineData(double.NaN)]
    [InlineData(double.PositiveInfinity)]
    [InlineData(1e300)]
    [InlineData(-1e300)]
    public void A_date_that_cannot_be_held_as_one_is_refused(double seconds)
    {
        var read = Reader().Read(Write(new Dict((new Text("when"), new Date(seconds)))));

        Assert.Equal(ReadFault.NotAPlainValue, read.Error.Fault);
    }

    // SECURITY INVARIANT: a date that cannot be held is refused, and the reader does not throw for it. The latest
    // instant that can be held and the first that cannot are one tick apart, which is nearer than a number of
    // seconds this large can tell: both are written as the same number, the first instant of the year 10000,
    // and that number is refused. Each end is tried at the exact value, the one below, and the one above.
    [Fact]
    public void A_date_is_read_up_to_the_last_that_can_be_held_and_refused_from_the_first_that_cannot()
    {
        const double pastTheLatest = 252_423_993_600.0;
        const double earliest = -63_113_904_000.0;
        var origin = new DateTimeOffset(2001, 1, 1, 0, 0, 0, TimeSpan.Zero);
        Assert.Equal(pastTheLatest, (DateTimeOffset.MaxValue - origin).TotalSeconds);
        Assert.Equal(earliest, (DateTimeOffset.MinValue - origin).TotalSeconds);

        var reader = Reader();
        var belowTheLatest = reader.Read(Write(new Date(Math.BitDecrement(pastTheLatest))));
        var atTheLatest = reader.Read(Write(new Date(pastTheLatest)));
        var aboveTheLatest = reader.Read(Write(new Date(Math.BitIncrement(pastTheLatest))));
        var belowTheEarliest = reader.Read(Write(new Date(Math.BitDecrement(earliest))));
        var atTheEarliest = reader.Read(Write(new Date(earliest)));
        var aboveTheEarliest = reader.Read(Write(new Date(Math.BitIncrement(earliest))));

        Assert.Equal(9999, Assert.IsType<PropertyListDate>(belowTheLatest.Value).Value.Year);
        Assert.Equal(ReadFault.NotAPlainValue, atTheLatest.Error.Fault);
        Assert.Equal("It holds a date that cannot be held as one.", atTheLatest.Error.Message);
        Assert.Equal(ReadFault.NotAPlainValue, aboveTheLatest.Error.Fault);
        Assert.Equal(ReadFault.NotAPlainValue, belowTheEarliest.Error.Fault);
        Assert.Equal(DateTimeOffset.MinValue, Assert.IsType<PropertyListDate>(atTheEarliest.Value).Value);
        Assert.Equal(1, Assert.IsType<PropertyListDate>(aboveTheEarliest.Value).Value.Year);
    }

    // ---- what is not a property list ---------------------------------------------------------------------------

    public static TheoryData<byte[]> NotLists =>
    [
        [],
        [0, 1, 2, 3],
        Encoding.UTF8.GetBytes("<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>cut"),
        Encoding.UTF8.GetBytes("<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>no value</key></dict></plist>"),
        Encoding.UTF8.GetBytes("<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><string>no key</string></dict></plist>"),
        Encoding.UTF8.GetBytes("<?xml version=\"1.0\"?><plist version=\"1.0\"><unknown/></plist>"),
        Encoding.UTF8.GetBytes("<?xml version=\"1.0\"?><plist version=\"1.0\"><integer>twelve</integer></plist>"),
        Encoding.UTF8.GetBytes("<?xml version=\"1.0\"?><plist version=\"1.0\"><date>yesterday</date></plist>"),
        Fixtures.LoginWindowBinary[..^40],
        [.. Fixtures.LoginWindowBinary[..^1], 0xFF],
        [.. "bplist00"u8, .. new byte[40]],
    ];

    [Theory]
    [MemberData(nameof(NotLists))]
    public void What_is_no_property_list_is_refused_and_not_guessed_at(byte[] bytes)
    {
        var read = Reader().Read(bytes);

        Assert.True(read.IsFailure);
        Assert.Contains(read.Error.Fault, new[] { ReadFault.NotAPropertyList, ReadFault.OldStyle });
        Assert.Equal(NotReadReason.NotUnderstood, read.Error.Why);
    }

    // SECURITY INVARIANT: the library also reads the old text format, in which nearly any text is a property
    // list: a word is one, and so is the header of a binary list with nothing after it. That format is refused.
    [Theory]
    [InlineData("hello")]
    [InlineData("{ GuestEnabled = 1; }")]
    [InlineData("(one, two)")]
    [InlineData("\"quoted text\"")]
    [InlineData("bplist00")]
    public void The_old_text_format_is_refused(string text)
    {
        var read = Reader().Read(Encoding.UTF8.GetBytes(text));

        Assert.Equal(ReadFault.OldStyle, read.Error.Fault);
        Assert.Equal("It is a property list in the old text format, which is not read.", read.Error.Message);
    }

    // The format has kinds of value a plain property list does not: nothing at all, an identifier, a set.
    // Whichever of them the library lets through is refused here.
    [Theory]
    [InlineData(new byte[] { 0x00 })]
    [InlineData(new byte[] { 0x80, 0x07 })]
    [InlineData(new byte[] { 0xC0 })]
    [InlineData(new byte[] { 0x0F })]
    public void A_value_of_a_kind_a_plain_list_does_not_have_is_refused(byte[] written)
    {
        var read = Reader().Read(Write(new List(new Text("before"), new Raw(written))));

        Assert.True(read.IsFailure);
        Assert.Contains(read.Error.Fault, new[] { ReadFault.NotAPlainValue, ReadFault.NotAPropertyList });
    }

    [Fact]
    public void A_dictionary_with_a_key_that_is_not_text_is_refused()
    {
        var read = Reader().Read(Write(new Dict((new Integer(7), new Text("under a number")))));

        Assert.True(read.IsFailure);
        Assert.Contains(read.Error.Fault, new[] { ReadFault.NotAPlainValue, ReadFault.NotAPropertyList });
    }

    // ---- the limits --------------------------------------------------------------------------------------------

    // SECURITY INVARIANT: the library is handed no more than the limit, and a list beyond a limit is refused
    // whole, never cut to fit.
    [Fact]
    public void A_list_is_read_at_exactly_the_most_bytes_and_refused_one_byte_beyond()
    {
        var limits = Small with { MostBytes = 512, MostContent = 100_000 };
        var frame = Xml("<string></string>").Length;
        byte[] OfSize(int size) => Xml($"<string>{new string('a', size - frame)}</string>");

        var atTheLimit = Reader(limits).Read(OfSize(512));
        var beyond = Reader(limits).Read(OfSize(513));

        Assert.Equal(512 - frame, Assert.IsType<PropertyListText>(atTheLimit.Value).Value.Length);
        Assert.Equal(ReadFault.TooLarge, beyond.Error.Fault);
        Assert.Equal("It is larger than the 512 bytes that are read.", beyond.Error.Message);
        Assert.Equal(NotReadReason.NotUnderstood, beyond.Error.Why);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void A_list_is_read_at_exactly_the_most_depth_and_refused_one_level_deeper(bool binary)
    {
        // The outermost value is at depth one, so five arrays around a text put the text at depth six.
        byte[] Deep(int arrays) => binary ? Write(NestedBinary(arrays)) : Xml(Nested("<array>", "</array>", arrays, "<string>innermost</string>"));

        var atTheLimit = Reader(Small).Read(Deep(Small.MostDepth - 1));
        var beyond = Reader(Small).Read(Deep(Small.MostDepth));

        PropertyListValue innermost = atTheLimit.Value;
        for (var level = 0; level < Small.MostDepth - 1; level++)
        {
            innermost = Assert.Single(Assert.IsType<PropertyListArray>(innermost).Items);
        }

        Assert.Equal("innermost", Assert.IsType<PropertyListText>(innermost).Value);
        Assert.Equal(ReadFault.TooDeep, beyond.Error.Fault);
        Assert.Equal("It is nested deeper than the 6 levels that are read.", beyond.Error.Message);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void A_list_is_read_at_exactly_the_most_values_and_refused_one_value_beyond(bool binary)
    {
        // An array counts as one value, and each thing in it as one more.
        byte[] Holding(int items) => binary
            ? Write(new List([.. Enumerable.Range(0, items).Select(Node (number) => new Integer(number))]))
            : Xml($"<array>{string.Concat(Enumerable.Range(0, items).Select(number => $"<integer>{number}</integer>"))}</array>");

        var atTheLimit = Reader(Small).Read(Holding(Small.MostValues - 1));
        var beyond = Reader(Small).Read(Holding(Small.MostValues));

        Assert.Equal(Small.MostValues - 1, Assert.IsType<PropertyListArray>(atTheLimit.Value).Items.Count);
        Assert.Equal(ReadFault.TooManyValues, beyond.Error.Fault);
        Assert.Equal("It holds more than the 100 values that are read.", beyond.Error.Message);
    }

    [Fact]
    public void The_values_of_a_dictionary_are_counted_as_those_of_an_array_are()
    {
        byte[] Holding(int entries) => Xml($"<dict>{string.Concat(Enumerable.Range(0, entries).Select(number => $"<key>k{number}</key><true/>"))}</dict>");
        var limits = Small with { MostContent = 100_000 };

        Assert.Equal(Small.MostValues - 1, Assert.IsType<PropertyListDictionary>(Reader(limits).Read(Holding(Small.MostValues - 1)).Value).Entries.Count);
        Assert.Equal(ReadFault.TooManyValues, Reader(limits).Read(Holding(Small.MostValues)).Error.Fault);
    }

    [Fact]
    public void Text_is_read_at_exactly_the_most_content_and_refused_one_character_beyond()
    {
        byte[] Holding(int characters) => Xml($"<array><string>{new string('a', characters - 10)}</string><string>0123456789</string></array>");

        var atTheLimit = Reader(Small).Read(Holding(Small.MostContent));
        var beyond = Reader(Small).Read(Holding(Small.MostContent + 1));

        Assert.Equal(Small.MostContent, Assert.IsType<PropertyListArray>(atTheLimit.Value).Items.Sum(item => Assert.IsType<PropertyListText>(item).Value.Length));
        Assert.Equal(ReadFault.TooMuchContent, beyond.Error.Fault);
        Assert.Equal("It holds more than the 1000 characters and bytes of text and data that are read.", beyond.Error.Message);
    }

    [Fact]
    public void Data_and_the_keys_of_a_dictionary_count_towards_the_most_content()
    {
        byte[] Holding(int bytes) => Write(new Dict((new Text("twelve chars"), new Data(new byte[bytes]))));

        Assert.Equal(Small.MostContent - 12, Assert.IsType<PropertyListData>(Reader(Small).Read(Holding(Small.MostContent - 12)).Value["twelve chars"]).Bytes.Length);
        Assert.Equal(ReadFault.TooMuchContent, Reader(Small).Read(Holding(Small.MostContent - 11)).Error.Fault);
    }

    // SECURITY INVARIANT: a binary list may name one value in many places, so a file of a few hundred bytes can
    // stand for a tree of billions. What is counted is what is met, so such a file is refused at the limit
    // however small it is, and at once.
    [Fact]
    public void A_small_file_that_stands_for_a_tree_of_billions_is_refused_at_the_limit()
    {
        Node node = new Text("leaf");
        for (var level = 0; level < 12; level++)
        {
            node = new List([.. Enumerable.Repeat(node, 10)]);
        }

        var bytes = Write(node);
        var started = System.Diagnostics.Stopwatch.GetTimestamp();

        var read = Reader().Read(bytes);

        Assert.True(bytes.Length < 400, $"The file is {bytes.Length} bytes.");
        Assert.Equal(ReadFault.TooManyValues, read.Error.Fault);
        Assert.True(System.Diagnostics.Stopwatch.GetElapsedTime(started) < TimeSpan.FromSeconds(5));
    }

    [Fact]
    public void A_small_file_that_names_one_long_text_in_many_places_is_refused_at_the_limit()
    {
        var text = new Text(new string('a', 60_000));
        var bytes = Write(new List([.. Enumerable.Repeat<Node>(text, 5_000)]));

        var read = Reader().Read(bytes);

        // Three hundred million characters, in a file of under a hundred kilobytes.
        Assert.True(bytes.Length < 100_000, $"The file is {bytes.Length} bytes.");
        Assert.Equal(ReadFault.TooMuchContent, read.Error.Fault);
    }

    // The library has limits of its own, and it holds them without falling over: a list nested beyond what it
    // reads is no property list to it, however deep, and so is a list that contains itself.
    [Theory]
    [InlineData(600)]
    [InlineData(40_000)]
    public void A_list_nested_deeper_than_the_library_itself_reads_is_refused(int depth)
    {
        var generous = new PropertyListLimits(MostBytes: 1024 * 1024, MostDepth: 100_000, MostValues: 1_000_000, MostContent: 1_000_000);

        Assert.Equal(ReadFault.NotAPropertyList, Reader(generous).Read(Xml(Nested("<array>", "</array>", depth, "<true/>"))).Error.Fault);
        Assert.Equal(ReadFault.NotAPropertyList, Reader(generous).Read(Write(NestedBinary(depth))).Error.Fault);
    }

    [Fact]
    public void A_binary_list_that_contains_itself_is_refused()
    {
        // One array, whose one item is the array itself.
        byte[] bytes = [.. "bplist00"u8, 0xA1, 0x00, 0x08, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 10];

        Assert.Equal(ReadFault.NotAPropertyList, Reader().Read(bytes).Error.Fault);
    }

    // ---- what a reader holds -----------------------------------------------------------------------------------

    [Fact]
    public void The_default_limits_are_these()
    {
        Assert.Equal(new PropertyListLimits(MostBytes: 1024 * 1024, MostDepth: 32, MostValues: 20_000, MostContent: 4 * 1024 * 1024), PropertyListLimits.Default);
    }

    // One reader serves every source, and the sources are asked together.
    [Fact]
    public async Task One_reader_reads_many_lists_at_once_and_holds_nothing_afterwards()
    {
        var reader = Reader();
        var good = Encoding.UTF8.GetBytes(Fixtures.LoginWindowXml);
        var bad = Encoding.UTF8.GetBytes("<plist><dict><key>cut");

        var readings = await Task.WhenAll(Enumerable.Range(0, 64).Select(number => Task.Run(() =>
        {
            for (var turn = 0; turn < 50; turn++)
            {
                var read = reader.Read(number % 2 == 0 ? good : bad);
                if (read.IsSuccess != (number % 2 == 0))
                {
                    return false;
                }
            }

            return true;
        })));

        Assert.All(readings, Assert.True);
        Assert.Equal(0, reader.Outstanding);
    }
}
