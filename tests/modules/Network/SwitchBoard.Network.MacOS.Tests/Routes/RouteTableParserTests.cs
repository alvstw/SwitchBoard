using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.MacOS.Routes;
using static SwitchBoard.Network.MacOS.Tests.Routes.RouteMessages;

namespace SwitchBoard.Network.MacOS.Tests.Routes;

/// <summary>
/// The reading of the kernel's route table, over tables a test writes byte by byte: what a Mac's table comes to
/// in the model's values, and what a table that is not what the kernel hands over comes to, which is never a
/// table.
/// </summary>
public sealed class RouteTableParserTests
{
    private const RouteTraits Up = RouteTraits.Up;

    private static Observed<RouteTable> Parse(params byte[][] records) => RouteTableParser.Parse(Table(records), NameOf);

    private static RouteTable Read(params byte[][] records)
    {
        var parsed = Parse(records);
        Assert.True(parsed.TryGet(out var table), $"The table was not read: {parsed.Because}");
        return table;
    }

    private static Route One(byte[] record) => Assert.Single(Read(record).Routes);

    // SECURITY INVARIANT: a table that cannot be understood is not read. It is never a table with nothing in
    // it, or with only what came before the part that was not understood.
    private static void IsNotRead(Observed<RouteTable> parsed, string because)
    {
        Assert.False(parsed.IsRead);
        Assert.False(parsed.TryGet(out var table));
        Assert.Null(table);
        Assert.Equal(RouteNotToldReason.NotUnderstood, parsed.Why);
        Assert.Equal($"The kernel's route table is not what it was when this was verified. {because}", parsed.Because);
    }

    private static readonly byte[] Loopback = Through("127.0.0.0/8", "127.0.0.1", "lo0");

    // ---- a Mac's own table -----------------------------------------------------------------------------------

    [Fact]
    public void A_table_as_a_mac_hands_it_over_comes_to_the_models_routes()
    {
        var table = Read(
            Through("0.0.0.0/0", "192.168.20.1", "en0", Static | ProtocolCloning | Global),
            Through("1.0.0.0/8", "198.18.0.1", "utun8", Static | ProtocolCloning),
            Through("128.0.0.0/1", "198.18.0.1", "utun8", Static | ProtocolCloning),
            Through("127.0.0.0/8", "127.0.0.1", "lo0", Static),
            Record(1, RouteMessages.Up | Host | Local, Address("127.0.0.1"), Address("127.0.0.1")),
            DirectlyOn("192.168.20.0/24", "en0", Static),
            DirectlyOn("192.168.20.1", "en0", Static),
            Neighbour("192.168.20.1", "en0", "02:11:22:33:44:01", Scoped),
            Neighbour("192.168.20.255", "en0", "ff:ff:ff:ff:ff:ff", Broadcast | Scoped),
            DirectlyOn("224.0.0.0/4", "en0", Multicast | Static),
            Through("203.0.113.0/24", "192.168.20.1", "en0", Static),
            Through("::/0", "fe80::1", "en0", ProtocolCloning | Global),
            DirectlyOn("fe80::/64", "en0", Scoped),
            DirectlyOn("2001:db8:20:37::/64", "en0"),
            Neighbour("fe80::1", "en0", "02:11:22:33:44:01", Scoped));

        Assert.False(table.CutShort);
        Assert.Equal(
            [
                new Route(Range("0.0.0.0/0"), Interface("en0"), Host4Or6("192.168.20.1"), null, Up | RouteTraits.ThroughGateway),
                new Route(Range("1.0.0.0/8"), Interface("utun8"), Host4Or6("198.18.0.1"), null, Up | RouteTraits.ThroughGateway),
                new Route(Range("128.0.0.0/1"), Interface("utun8"), Host4Or6("198.18.0.1"), null, Up | RouteTraits.ThroughGateway),
                new Route(Range("127.0.0.0/8"), Interface("lo0"), Host4Or6("127.0.0.1"), null, Up | RouteTraits.ThroughGateway),
                new Route(Range("127.0.0.1/32"), Interface("lo0"), Host4Or6("127.0.0.1"), null, Up | RouteTraits.ThisMacsOwn),
                new Route(Range("192.168.20.0/24"), Interface("en0"), null, null, Up),
                new Route(Range("192.168.20.1/32"), Interface("en0"), null, null, Up),
                new Route(Range("192.168.20.1/32"), Interface("en0"), null, Hardware("02:11:22:33:44:01"), Up | RouteTraits.Neighbour | RouteTraits.Cloned | RouteTraits.Scoped),
                new Route(Range("192.168.20.255/32"), Interface("en0"), null, Hardware("ff:ff:ff:ff:ff:ff"), Up | RouteTraits.Neighbour | RouteTraits.Cloned | RouteTraits.Scoped | RouteTraits.Broadcast),
                new Route(Range("224.0.0.0/4"), Interface("en0"), null, null, Up | RouteTraits.Multicast),
                new Route(Range("203.0.113.0/24"), Interface("en0"), Host4Or6("192.168.20.1"), null, Up | RouteTraits.ThroughGateway),
                new Route(Range("::/0"), Interface("en0"), Host4Or6("fe80::1"), null, Up | RouteTraits.ThroughGateway),
                new Route(Range("fe80::/64"), Interface("en0"), null, null, Up | RouteTraits.Scoped),
                new Route(Range("2001:db8:20:37::/64"), Interface("en0"), null, null, Up),
                new Route(Range("fe80::1/128"), Interface("en0"), null, Hardware("02:11:22:33:44:01"), Up | RouteTraits.Neighbour | RouteTraits.Cloned | RouteTraits.Scoped),
            ],
            table.Routes);
    }

    // The kernel cuts a mask short of its trailing zeroes, and its family byte is no family. What it leaves off
    // is zero, and a route for one address has no mask at all.
    [Theory]
    [InlineData("0.0.0.0/0", 0)]
    [InlineData("128.0.0.0/1", 5)]
    [InlineData("10.0.0.0/8", 5)]
    [InlineData("172.16.0.0/12", 6)]
    [InlineData("192.168.0.0/16", 6)]
    [InlineData("192.168.20.0/23", 7)]
    [InlineData("192.168.20.0/24", 7)]
    [InlineData("203.0.113.128/25", 8)]
    [InlineData("203.0.113.7/32", 8)]
    [InlineData("::/0", 0)]
    [InlineData("8000::/1", 9)]
    [InlineData("2000::/3", 9)]
    [InlineData("fe80::/10", 10)]
    [InlineData("2001:db8::/32", 12)]
    [InlineData("2001:db8:20:37::/64", 16)]
    [InlineData("2001:db8:20:37::/65", 17)]
    [InlineData("2001:db8::1/128", 24)]
    public void A_mask_is_read_as_long_as_the_kernel_left_it(string range, int maskLength)
    {
        var address = range.Split('/')[0];
        var prefixLength = int.Parse(range.Split('/')[1], System.Globalization.CultureInfo.InvariantCulture);
        var mask = Mask(address, prefixLength);

        Assert.Equal(maskLength, mask.Length);
        Assert.Equal(Range(range), One(Record(12, RouteMessages.Up, Address(address), Link(12), mask)).Destination);

        // Written out in full, with the zeroes the kernel would have cut, it is the same range.
        var whole = address.Contains(':', StringComparison.Ordinal) ? 24 : 8;
        var full = new byte[whole];
        mask.CopyTo(full, 0);
        full[0] = (byte)whole;
        Assert.Equal(Range(range), One(Record(12, RouteMessages.Up, Address(address), Link(12), full)).Destination);
    }

    [Fact]
    public void A_route_for_one_address_has_all_its_bits_fixed_and_whatever_its_address_has_after_a_mask_is_dropped()
    {
        Assert.Equal(Range("203.0.113.7/32"), One(Record(12, RouteMessages.Up | Host, Address("203.0.113.7"), Address("192.168.20.1"))).Destination);
        Assert.Equal(Range("2001:db8::7/128"), One(Record(12, RouteMessages.Up | Host, Address("2001:db8::7"), Address("fe80::1"))).Destination);

        // A route for one address that is handed a mask all the same is still for one address.
        Assert.Equal(Range("203.0.113.7/32"), One(Record(12, RouteMessages.Up | Host, Address("203.0.113.7"), Address("192.168.20.1"), Mask("203.0.113.7", 8))).Destination);
        Assert.Equal(Range("203.0.113.0/24"), One(Record(12, RouteMessages.Up, Address("203.0.113.99"), Address("192.168.20.1"), Mask("203.0.113.99", 24))).Destination);
    }

    // After its destination, gateway, and mask a record can have five more addresses. They are stepped over,
    // each by its own length, and one of no length still takes four bytes.
    [Fact]
    public void The_addresses_a_record_has_beside_the_three_that_are_read_are_stepped_over()
    {
        var withAll = Record(
            12,
            RouteMessages.Up | ThroughGateway,
            Address("203.0.113.0"),
            Address("192.168.20.1"),
            Mask("203.0.113.0", 24),
            [],
            Link(12, name: "en0"),
            Address("192.168.20.37"),
            Address("192.168.20.1"),
            Address("192.168.20.255"));
        var withTheInterfacesAddress = Record(12, RouteMessages.Up | ThroughGateway, Address("203.0.113.0"), Address("192.168.20.1"), Mask("203.0.113.0", 24), null, null, Address("192.168.20.37"));
        var withoutAGateway = Record(12, RouteMessages.Up, Address("203.0.113.0"), null, Mask("203.0.113.0", 24), null, null, Address("192.168.20.37"));

        var expected = new Route(Range("203.0.113.0/24"), Interface("en0"), Host4Or6("192.168.20.1"), null, Up | RouteTraits.ThroughGateway);
        Assert.Equal(expected, One(withAll));
        Assert.Equal(expected, One(withTheInterfacesAddress));
        Assert.Equal(new Route(Range("203.0.113.0/24"), Interface("en0"), null, null, Up), One(withoutAGateway));
    }

    // The kernel keeps the number of an interface inside a link-local address. It is not part of the address.
    [Fact]
    public void The_interfaces_number_the_kernel_keeps_inside_a_link_local_address_is_taken_out()
    {
        var linkLocal = One(Record(12, RouteMessages.Up | ThroughGateway, Address("fe80::", embeddedScope: 12), Address("fe80::1", embeddedScope: 12, scope: 12), Mask("fe80::", 64)));
        var neighbour = One(Record(12, RouteMessages.Up | Host | LinkLayer, Address("fe80::1c2e:4bff:fe5d:7e21", embeddedScope: 12), Link(12, hardware: "02:11:22:33:44:21")));
        var multicast = One(Record(12, RouteMessages.Up, Address("ff02::", embeddedScope: 12), Link(12), Mask("ff02::", 32)));
        var nodeLocal = One(Record(1, RouteMessages.Up, Address("ff01::", embeddedScope: 1), Link(1), Mask("ff01::", 32)));

        Assert.Equal((Range("fe80::/64"), Host4Or6("fe80::1")), (linkLocal.Destination, linkLocal.Gateway));
        Assert.Equal(Range("fe80::1c2e:4bff:fe5d:7e21/128"), neighbour.Destination);
        Assert.Equal(Range("ff02::/32"), multicast.Destination);
        Assert.Equal(Range("ff01::/32"), nodeLocal.Destination);

        // An address that is routed is taken whole: those two bytes are part of it.
        var global = One(Record(12, RouteMessages.Up | ThroughGateway, Address("2001:db8:20:37::"), Address("2001:db8:20:37::1"), Mask("2001:db8::", 64)));
        var wider = One(Record(12, RouteMessages.Up, Address("ff0e:12::"), Link(12), Mask("ff0e::", 32)));
        Assert.Equal((Range("2001:db8:20:37::/64"), Host4Or6("2001:db8:20:37::1")), (global.Destination, global.Gateway));
        Assert.Equal(Range("ff0e:12::/32"), wider.Destination);
    }

    [Fact]
    public void A_neighbours_hardware_address_is_taken_when_it_is_six_bytes_and_stands_after_the_interfaces_name()
    {
        var plain = One(Neighbour("192.168.20.9", "en0", "02:11:22:33:44:09"));
        var afterAName = One(Record(12, RouteMessages.Up | Host | LinkLayer, Address("192.168.20.9"), Link(12, hardware: "02:11:22:33:44:09", name: "en0")));
        var unresolved = One(Neighbour("192.168.20.9", "en0", hardware: null));
        var eightBytes = One(Record(12, RouteMessages.Up | Host | LinkLayer, Address("192.168.20.9"), Link(12, type: 0x90, hardware: "02:11:22:33:44:55:66:77")));
        var withheld = One(Neighbour("192.168.20.9", "en0", "02:00:00:00:00:00"));

        Assert.Equal(Hardware("02:11:22:33:44:09"), plain.HardwareAddress);
        Assert.Equal(Hardware("02:11:22:33:44:09"), afterAName.HardwareAddress);
        Assert.Null(unresolved.HardwareAddress);
        Assert.Null(eightBytes.HardwareAddress);
        Assert.True(withheld.HardwareAddress!.Value.IsWithheld);
        Assert.All(new[] { plain, afterAName, unresolved, eightBytes, withheld }, entry =>
        {
            Assert.Null(entry.Gateway);
            Assert.True(entry.Is(RouteTraits.Neighbour));
        });
    }

    [Theory]
    [InlineData(RouteMessages.Up, Up)]
    [InlineData(0, RouteTraits.None)]
    [InlineData(RouteMessages.Up | ThroughGateway, Up | RouteTraits.ThroughGateway)]
    [InlineData(RouteMessages.Up | LinkLayer, Up | RouteTraits.Neighbour)]
    [InlineData(RouteMessages.Up | Scoped, Up | RouteTraits.Scoped)]
    [InlineData(RouteMessages.Up | Local, Up | RouteTraits.ThisMacsOwn)]
    [InlineData(RouteMessages.Up | Broadcast, Up | RouteTraits.Broadcast)]
    [InlineData(RouteMessages.Up | Multicast, Up | RouteTraits.Multicast)]
    [InlineData(RouteMessages.Up | WasCloned, Up | RouteTraits.Cloned)]
    [InlineData(RouteMessages.Up | Rejects, Up | RouteTraits.Refusing)]
    [InlineData(RouteMessages.Up | Drops, Up | RouteTraits.Refusing)]
    [InlineData(RouteMessages.Up | Condemned, RouteTraits.None)]
    [InlineData(RouteMessages.Up | Dead, RouteTraits.None)]
    [InlineData(RouteMessages.Up | Static | Cloning | ProtocolCloning | Global | 0x10 | 0x20 | 0x40 | 0x4000 | 0x8000, Up)]
    public void What_the_kernel_flags_a_route_with_comes_to_the_models_words(int flags, RouteTraits traits)
    {
        Assert.Equal(traits, One(Record(12, flags, Address("203.0.113.0"), Link(12), Mask("203.0.113.0", 24))).Traits);
    }

    // What the model cannot hold of what the kernel hands over is left out, never fatal: a route of a family
    // other than the two there are.
    [Fact]
    public void A_route_of_another_family_is_left_out()
    {
        byte[] ofAnotherFamily = [8, 16, 0, 0, 1, 2, 3, 4];

        var table = Read(Loopback, Record(12, RouteMessages.Up, ofAnotherFamily, Link(12)), Record(12, RouteMessages.Up, Link(12), Link(12)));

        Assert.Equal(Range("127.0.0.0/8"), Assert.Single(table.Routes).Destination);
    }

    // An interface is asked for its name once, however many routes leave by it.
    [Fact]
    public void An_interface_is_asked_for_its_name_once()
    {
        var asked = new List<int>();
        var records = Enumerable.Range(0, 40).Select(index => Through($"203.0.{index}.0/24", "192.168.20.1", index % 2 == 0 ? "en0" : "utun8")).ToArray();

        var parsed = RouteTableParser.Parse(Table(records), index =>
        {
            asked.Add(index);
            return NameOf(index);
        });

        Assert.True(parsed.TryGet(out var table));
        Assert.Equal(40, table.Routes.Count);
        Assert.Equal([12, 22], asked);
    }

    // ---- what is not a table ---------------------------------------------------------------------------------

    // SECURITY INVARIANT: no Mac's table has nothing in it. A caller that is handed one was not told, and that
    // is never the same as no route leaving this Mac.
    [Fact]
    public void A_table_with_nothing_in_it_is_not_read()
    {
        IsNotRead(RouteTableParser.Parse([], NameOf), "It holds no route at all, which no Mac's table does.");
        IsNotRead(Parse(Record(12, RouteMessages.Up, Link(12), Link(12))), "It holds no route at all, which no Mac's table does.");
    }

    [Fact]
    public void A_table_that_ends_in_the_middle_of_a_record_is_not_read()
    {
        var table = Table(Loopback, Through("203.0.113.0/24", "192.168.20.1", "en0"));

        // Cut anywhere but between two records, it is not a table. Nothing that was read until then is kept.
        for (var length = 1; length < table.Length; length++)
        {
            if (length == Loopback.Length)
            {
                continue;
            }

            var cut = RouteTableParser.Parse(table.AsSpan(0, length), NameOf);
            Assert.False(cut.IsRead, $"A table cut to {length} bytes was read.");
            Assert.Equal(RouteNotToldReason.NotUnderstood, cut.Why);
        }

        IsNotRead(RouteTableParser.Parse(table.AsSpan(0, Loopback.Length + 91), NameOf), "It ends in the middle of a record.");
        IsNotRead(RouteTableParser.Parse(table.AsSpan(0, Loopback.Length + 92), NameOf), "It holds a record that is longer than what is left of the table.");
        Assert.Single(Read(Loopback).Routes);
    }

    // SECURITY INVARIANT: every record's own length is honoured and bounded. One of no length would be read for
    // ever, one shorter than its header has no header, and one longer than what is left runs off the table.
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(4)]
    [InlineData(91)]
    public void A_record_shorter_than_its_header_ends_the_reading(int length)
    {
        var record = Through("203.0.113.0/24", "192.168.20.1", "en0");

        IsNotRead(Parse(Loopback, Record(12, RouteMessages.Up, 0, record[92..], length: length)), "It holds a record that is shorter than its own header.");
    }

    [Theory]
    [InlineData(1)]
    [InlineData(4)]
    [InlineData(1000)]
    [InlineData(65535)]
    public void A_record_longer_than_what_is_left_of_the_table_ends_the_reading(int more)
    {
        var record = Through("203.0.113.0/24", "192.168.20.1", "en0");
        var longer = Record(12, RouteMessages.Up | ThroughGateway, 0x7, record[92..], length: Math.Min(record.Length + more, 65535));

        IsNotRead(Parse(Loopback, longer), "It holds a record that is longer than what is left of the table.");

        // Even when the table goes on after it: its addresses then do not end where it says it ends.
        if (record.Length + more <= longer.Length + Loopback.Length)
        {
            IsNotRead(Parse(Loopback, longer, Loopback), "It holds a record whose addresses do not end where the record ends.");
        }
    }

    [Theory]
    [InlineData(0)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(6)]
    [InlineData(255)]
    public void A_record_of_another_version_ends_the_reading(int version)
    {
        var record = Through("203.0.113.0/24", "192.168.20.1", "en0");

        IsNotRead(Parse(Loopback, Record(12, RouteMessages.Up | ThroughGateway, 0x7, record[92..], version: (byte)version)), "It holds a record of another version than the one that is read.");
    }

    // The older kind of record is as long as this one and laid out otherwise after its first fields. It is told
    // apart by its kind, and is not read as if it were this one.
    [Theory]
    [InlineData(0x0)]
    [InlineData(0x1)]
    [InlineData(0x4)]
    [InlineData(0xc)]
    [InlineData(0xe)]
    [InlineData(0x12)]
    [InlineData(0x15)]
    [InlineData(0xff)]
    public void A_record_of_another_kind_ends_the_reading(int kind)
    {
        var record = Through("203.0.113.0/24", "192.168.20.1", "en0");

        IsNotRead(Parse(Loopback, Record(12, RouteMessages.Up | ThroughGateway, 0x7, record[92..], kind: (byte)kind)), "It holds a record of another kind than a route.");
    }

    [Theory]
    [InlineData(0x100)]
    [InlineData(0x107)]
    [InlineData(unchecked((int)0x8000_0007))]
    [InlineData(-1)]
    public void A_record_with_a_kind_of_address_that_is_not_known_ends_the_reading(int present)
    {
        var record = Through("203.0.113.0/24", "192.168.20.1", "en0");

        IsNotRead(Parse(Loopback, Record(12, RouteMessages.Up | ThroughGateway, present, record[92..])), "It holds a record with a kind of address that is not known.");
    }

    // SECURITY INVARIANT: the rule that addresses are rounded up to four bytes is in no header. It is held by
    // every record: the addresses it says it has must end exactly where it ends.
    [Fact]
    public void A_record_whose_addresses_do_not_end_where_it_ends_ends_the_reading()
    {
        var body = Through("203.0.113.0/24", "192.168.20.1", "en0")[92..];

        // More bytes than its addresses take, fewer addresses than its bytes hold, and more than they hold.
        IsNotRead(Parse(Loopback, Record(12, RouteMessages.Up, 0x7, [.. body, 0, 0, 0, 0])), "It holds a record whose addresses do not end where the record ends.");
        IsNotRead(Parse(Loopback, Record(12, RouteMessages.Up, 0x3, body)), "It holds a record whose addresses do not end where the record ends.");
        IsNotRead(Parse(Loopback, Record(12, RouteMessages.Up, 0x27, body)), "It holds a record that ends before the addresses it says it has.");
        IsNotRead(Parse(Loopback, Record(12, RouteMessages.Up, 0x1, [])), "It holds a record that ends before the addresses it says it has.");

        // An address whose own length runs past the record's end.
        byte[] runsOff = [.. Address("203.0.113.0"), 200, 2, 0, 0];
        IsNotRead(Parse(Loopback, Record(12, RouteMessages.Up, 0x3, runsOff)), "It holds a record with an address that runs past the record's end.");

        // An address that is not rounded up, so that the next one is read from the wrong place.
        byte[] notRounded = [.. Address("203.0.113.0"), .. Address("192.168.20.1"), 7, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        IsNotRead(Parse(Loopback, Record(12, RouteMessages.Up, 0x7, notRounded)), "It holds a record with an address that runs past the record's end.");
    }

    [Fact]
    public void A_route_without_a_destination_or_with_one_shorter_than_an_address_ends_the_reading()
    {
        IsNotRead(Parse(Loopback, Record(12, RouteMessages.Up, null, Address("192.168.20.1"), Mask("203.0.113.0", 24))), "It holds a route without a destination.");
        IsNotRead(Parse(Loopback, Record(12, RouteMessages.Up, [], Address("192.168.20.1"))), "It holds a route without a destination.");
        IsNotRead(Parse(Loopback, Record(12, RouteMessages.Up, [1], Address("192.168.20.1"))), "It holds a route without a destination.");
        IsNotRead(Parse(Loopback, Record(12, RouteMessages.Up | Host, [6, 2, 0, 0, 203, 0], Address("192.168.20.1"))), "It holds a route whose destination is shorter than an address.");
        byte[] cutShort = [23, .. Address("2001:db8::1")[1..23]];
        IsNotRead(Parse(Loopback, Record(12, RouteMessages.Up | Host, cutShort, Address("fe80::1"))), "It holds a route whose destination is shorter than an address.");
    }

    [Fact]
    public void A_route_that_is_no_single_address_and_has_no_mask_or_a_mask_with_gaps_ends_the_reading()
    {
        IsNotRead(Parse(Loopback, Record(12, RouteMessages.Up, Address("203.0.113.0"), Address("192.168.20.1"))), "It holds a route that is no single address and has no mask.");

        Assert.All(new byte[][] { [0xff, 0x00, 0xff], [0xfe, 0x01], [0x7f], [0xff, 0xff, 0xff, 0x01], [0x00, 0x80] }, bits =>
            IsNotRead(Parse(Loopback, Record(12, RouteMessages.Up, Address("203.0.113.0"), Address("192.168.20.1"), MaskOf(six: false, bits))), "It holds a route whose mask is not a run of leading bits."));
        IsNotRead(
            Parse(Loopback, Record(12, RouteMessages.Up, Address("2001:db8::"), Address("fe80::1"), MaskOf(six: true, 0xff, 0xff, 0x00, 0x00, 0xff))),
            "It holds a route whose mask is not a run of leading bits.");
    }

    [Fact]
    public void A_gateway_or_a_link_level_address_that_is_shorter_than_it_says_ends_the_reading()
    {
        IsNotRead(Parse(Loopback, Record(12, RouteMessages.Up | Host, Address("203.0.113.7"), [6, 2, 0, 0, 192, 168])), "It holds a route whose gateway is shorter than an address.");
        IsNotRead(Parse(Loopback, Record(12, RouteMessages.Up | Host, Address("2001:db8::7"), [12, 30, 0, 0, 0, 0, 0, 0, 0xfe, 0x80, 0, 0])), "It holds a route whose gateway is shorter than an address.");

        // A link-level address that says it holds more bytes of name and address than it has.
        byte[] tooShort = [6, 18, 12, 0, 6, 0];
        var overrun = Link(12, hardware: "02:11:22:33:44:09");
        overrun[5] = 10;
        var longName = Link(12);
        longName[5] = 200;
        Assert.All(new[] { tooShort, overrun, longName }, link =>
            IsNotRead(Parse(Loopback, Record(12, RouteMessages.Up | Host | LinkLayer, Address("192.168.20.9"), link)), "It holds a route whose link-level address runs past its own end."));
    }

    // SECURITY INVARIANT: a route is judged by the interface it leaves by. One whose interface has no name, or
    // a name that is none, cannot be told from the tunnel's, so the table is not read.
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("en0\n")]
    [InlineData("a name that is no name")]
    [InlineData("9lives")]
    public void A_route_by_an_interface_without_a_name_ends_the_reading(string? name)
    {
        var parsed = RouteTableParser.Parse(Table(Loopback, Through("203.0.113.0/24", "192.168.20.1", "en0")), index => index == 12 ? name : NameOf(index));

        IsNotRead(parsed, "It holds a route by an interface that macOS gives no name for.");
    }

    // SECURITY INVARIANT: the number of routes taken has a cap, and a table that was cut says so.
    [Fact]
    public void No_more_routes_are_taken_than_the_cap_and_a_table_that_was_cut_says_so()
    {
        Assert.Equal(4096, RouteTableParser.MostRoutes);
        Assert.Equal(RouteConsts.MostRoutes, RouteTableParser.MostRoutes);
        var record = Through("203.0.113.0/24", "192.168.20.1", "en0");

        var atTheCap = RouteTableParser.Parse(Table([.. Enumerable.Repeat(record, RouteTableParser.MostRoutes)]), NameOf);
        var beyond = RouteTableParser.Parse(Table([.. Enumerable.Repeat(record, RouteTableParser.MostRoutes + 300)]), NameOf);

        Assert.True(atTheCap.TryGet(out var whole));
        Assert.True(beyond.TryGet(out var cut));
        Assert.Equal((RouteTableParser.MostRoutes, false), (whole.Routes.Count, whole.CutShort));
        Assert.Equal((RouteTableParser.MostRoutes, true), (cut.Routes.Count, cut.CutShort));
    }

    // What it may cost: the table is read every thirty seconds for as long as the daemon is up. At the cap on
    // the routes that are taken it is read in a small part of a second, and the largest table that is asked for
    // at all is one a Mac's is far below.
    [Fact]
    public void A_table_at_the_cap_is_read_in_a_small_part_of_the_time_between_two_readings()
    {
        var mostTime = TimeSpan.FromSeconds(1);
        var table = Table([.. Enumerable.Range(0, RouteTableParser.MostRoutes).Select(index => Through($"203.{index / 250}.{index % 250}.0/24", "192.168.20.1", index % 3 == 0 ? "utun8" : "en0"))]);
        Assert.True(table.Length < RouteSource.MostTableBytes);
        _ = RouteTableParser.Parse(table, NameOf);

        var watch = System.Diagnostics.Stopwatch.StartNew();
        var parsed = RouteTableParser.Parse(table, NameOf);
        watch.Stop();

        Assert.True(parsed.TryGet(out var read));
        Assert.Equal(RouteTableParser.MostRoutes, read.Routes.Count);
        Assert.True(watch.Elapsed < mostTime, $"Reading a table at the cap took {watch.Elapsed.TotalMilliseconds:0} ms.");
    }

    // Whatever bytes it is handed, it answers, and never with anything but a table or that it was not read.
    [Fact]
    public void Whatever_bytes_it_is_handed_it_answers_and_does_not_fail()
    {
        var random = new Random(20261011);
        var real = Table(
            Through("0.0.0.0/0", "192.168.20.1", "en0"),
            DirectlyOn("192.168.20.0/24", "en0"),
            Neighbour("192.168.20.1", "en0", "02:11:22:33:44:01"),
            Through("::/0", "fe80::1", "en0"),
            DirectlyOn("fe80::/64", "en0", Scoped));

        for (var round = 0; round < 4000; round++)
        {
            // Noise, and a real table with a few bytes of it changed: the second gets much further in.
            var bytes = round % 2 == 0 ? new byte[random.Next(0, 600)] : [.. real];
            if (round % 2 == 0)
            {
                random.NextBytes(bytes);
            }
            else
            {
                for (var changes = random.Next(1, 4); changes > 0; changes--)
                {
                    bytes[random.Next(bytes.Length)] = (byte)random.Next(256);
                }
            }

            var parsed = RouteTableParser.Parse(bytes, NameOf);

            Assert.True(parsed.IsRead ? parsed.TryGet(out var table) && table.Routes.Count is > 0 and <= 5 : parsed.Why == RouteNotToldReason.NotUnderstood);
        }
    }
}
