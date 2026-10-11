using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;
using static SwitchBoard.Network.Tests.Connectivity.MadeUpMac;

namespace SwitchBoard.Network.Tests.Connectivity;

/// <summary>The values the rules are written in: an address, a range, a hardware address, and an interface's name.</summary>
public sealed class RouteValuesTests
{
    [Theory]
    [InlineData("0.0.0.0")]
    [InlineData("192.0.2.1")]
    [InlineData("255.255.255.255")]
    [InlineData("::")]
    [InlineData("::1")]
    [InlineData("fe80::1")]
    [InlineData("2001:db8::")]
    [InlineData("2001:db8::1")]
    [InlineData("2001:db8:0:1::")]
    [InlineData("2001:db8:20:37:1c2e:4bff:fe5d:7e21")]
    [InlineData("2001:0:0:1::1")]
    [InlineData("1:0:0:2:0:0:0:3", "1:0:0:2::3")]
    [InlineData("2001:db8:0:1:1:1:1:1")]
    [InlineData("64:ff9b::c000:201")]
    [InlineData("ff02::1:ff00:1")]
    [InlineData("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")]
    public void An_address_is_written_as_it_is_read(string text, string? written = null)
    {
        Assert.Equal(written ?? text, Address(text).ToString());
    }

    [Fact]
    public void An_address_is_its_family_and_its_bits_and_nothing_else()
    {
        Assert.Equal((IpFamily.IPv4, 32), (Address("192.0.2.1").Family, Address("192.0.2.1").Width));
        Assert.Equal((IpFamily.IPv6, 128), (Address("2001:db8::1").Family, Address("2001:db8::1").Width));
        Assert.Equal(HostAddress.IPv4(192, 0, 2, 1), Address("192.0.2.1"));
        Assert.Equal((UInt128)0xC0000201, Address("192.0.2.1").Bits);
        Assert.Equal(HostAddress.IPv6(UInt128.One), Address("::1"));

        // The same number in the two families is two addresses.
        Assert.NotEqual(HostAddress.IPv4(1), HostAddress.IPv6(1));
        Assert.True(Address("255.255.255.255").CompareTo(Address("::")) < 0);
        Assert.True(Address("192.0.2.1").CompareTo(Address("192.0.2.2")) < 0);

        Assert.All(new[] { 0, 1, 3, 5, 6, 15, 17, 32 }, length => Assert.False(HostAddress.TryFromBytes(new byte[length], out _)));
    }

    [Theory]
    [InlineData("192.0.2.77/24", "192.0.2.0/24")]
    [InlineData("192.0.2.77/32", "192.0.2.77/32")]
    [InlineData("192.0.2.77/0", "0.0.0.0/0")]
    [InlineData("203.0.113.200/25", "203.0.113.128/25")]
    [InlineData("2001:db8:1:2:3:4:5:6/64", "2001:db8:1:2::/64")]
    [InlineData("2001:db8::1/128", "2001:db8::1/128")]
    [InlineData("ffff::/0", "::/0")]
    [InlineData("ffff::/1", "8000::/1")]
    public void A_range_drops_whatever_its_address_has_after_the_bits_it_fixes(string given, string range)
    {
        Assert.Equal(range, Range(given).ToString());
        Assert.Equal(Range(range), Range(given));
    }

    [Fact]
    public void A_range_fixes_no_more_bits_than_its_family_has()
    {
        Assert.All(new[] { -1, 33, 128 }, bits => Assert.False(AddressRange.TryCreate(Address("192.0.2.0"), bits, out _)));
        Assert.All(new[] { -1, 129, 4096 }, bits => Assert.False(AddressRange.TryCreate(Address("2001:db8::"), bits, out _)));
        Assert.True(AddressRange.Create(Address("192.0.2.0"), 33).IsFailure);
        Assert.Equal(Range("192.0.2.0/24"), AddressRange.Create(Address("192.0.2.9"), 24).Value);
        Assert.Equal(Range("192.0.2.9/32"), AddressRange.Of(Address("192.0.2.9")));
    }

    [Fact]
    public void A_range_holds_an_address_or_another_range_only_of_its_own_family_and_within_it()
    {
        var range = Range("192.0.2.0/24");

        Assert.True(range.Contains(Address("192.0.2.0")));
        Assert.True(range.Contains(Address("192.0.2.255")));
        Assert.False(range.Contains(Address("192.0.3.0")));
        Assert.False(range.Contains(Address("192.0.1.255")));
        Assert.False(range.Contains(Address("::c000:200")));

        Assert.True(range.Contains(range));
        Assert.True(range.Contains(Range("192.0.2.128/25")));
        Assert.True(range.Contains(Range("192.0.2.7/32")));
        Assert.False(range.Contains(Range("192.0.2.0/23")));
        Assert.False(range.Contains(Range("192.0.3.0/25")));
        Assert.False(Range("::/0").Contains(range));
        Assert.True(Range("0.0.0.0/0").Contains(range));
        Assert.True(Range("::/0").Contains(Range("2001:db8::/32")));

        Assert.Equal((Address("192.0.2.0").Bits, Address("192.0.2.255").Bits), (range.First, range.Last));
        Assert.Equal((UInt128.Zero, UInt128.MaxValue), (Range("::/0").First, Range("::/0").Last));
        Assert.True(Range("0.0.0.0/0").IsEverything && Range("192.0.2.1/32").IsHost && !range.IsHost && !range.IsEverything);
    }

    [Fact]
    public void The_ranges_whose_meaning_is_fixed_are_the_ones_the_standards_name()
    {
        Assert.Equal(["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"], KnownRanges.Private.Select(range => range.ToString()));
        Assert.Equal(
            ["100.64.0.0/10", "169.254.0.0/16", "127.0.0.0/8", "224.0.0.0/4", "255.255.255.255/32", "0.0.0.0/8", "fc00::/7", "fe80::/10", "ff00::/8", "2000::/3", "::1/128", "::/8"],
            new[]
            {
                KnownRanges.Shared, KnownRanges.LinkLocal4, KnownRanges.Loopback4, KnownRanges.Multicast4, KnownRanges.LimitedBroadcast, KnownRanges.ThisNetwork4,
                KnownRanges.UniqueLocal6, KnownRanges.LinkLocal6, KnownRanges.Multicast6, KnownRanges.GlobalUnicast6, KnownRanges.Loopback6, KnownRanges.Reserved6,
            }.Select(range => range.ToString()));

        // The prefix a NAT64 translates from is in the range the engine's eight IPv6 routes leave out.
        Assert.True(KnownRanges.Reserved6.Contains(Range("64:ff9b::/96")));
    }

    [Fact]
    public void A_hardware_address_is_six_bytes_written_in_small_letters_with_colons()
    {
        Assert.True(HardwareAddress.TryFromBytes([0x02, 0x1B, 0x2C, 0x0D, 0xEE, 0xFF], out var address));

        Assert.Equal("02:1b:2c:0d:ee:ff", address.ToString());
        Assert.Equal(Hardware("02:1B:2c:0d:EE:ff"), address);
        Assert.All(new[] { 0, 1, 5, 7, 8, 20 }, length => Assert.False(HardwareAddress.TryFromBytes(new byte[length], out _)));
    }

    // SECURITY INVARIANT: what the kernel puts where it holds a hardware address back is known for what it is.
    [Fact]
    public void The_kernels_stand_in_for_an_address_it_held_back_is_known_for_what_it_is()
    {
        Assert.Equal("02:00:00:00:00:00", HardwareAddress.Withheld.ToString());
        Assert.True(Hardware("02:00:00:00:00:00").IsWithheld);
        Assert.False(Hardware("02:00:00:00:00:01").IsWithheld);
        Assert.False(Hardware("00:00:00:00:00:00").IsWithheld);
    }

    [Theory]
    [InlineData("en0", "en", false)]
    [InlineData("utun8", "utun", false)]
    [InlineData("bridge100", "bridge", false)]
    [InlineData("lo0", "lo", true)]
    [InlineData("lo", "lo", true)]
    [InlineData("llw0", "llw", false)]
    [InlineData("vlan0.12", "vlan0.", false)]
    [InlineData("XHC20", "XHC", false)]
    [InlineData("a23456789012345", "a", false)]
    public void An_interfaces_name_is_a_driver_and_a_number(string name, string driver, bool loopback)
    {
        var made = InterfaceName.Create(name).Value;

        Assert.Equal((name, driver, loopback), (made.Value, made.Driver, made.IsLoopback));
        Assert.Equal(name, made.ToString());
        Assert.Equal(made, Interface(name));
    }

    // What macOS and the engine say is input: nothing that could break a line of an answer, or be taken for
    // something else, ever becomes a name.
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("en0 ")]
    [InlineData(" en0")]
    [InlineData("en 0")]
    [InlineData("en0\n")]
    [InlineData("en0\0")]
    [InlineData("en0\u001b[31m")]
    [InlineData("0en")]
    [InlineData(".en0")]
    [InlineData("-en0")]
    [InlineData("én0")]
    [InlineData("en0/../x")]
    [InlineData("en0;rm")]
    [InlineData("a234567890123456")]
    [InlineData("utun8, and nothing else")]
    public void What_is_no_name_of_an_interface_is_refused(string? text)
    {
        Assert.False(InterfaceName.TryCreate(text, out var name));
        Assert.Null(name);
        Assert.True(InterfaceName.Create(text).IsFailure);
        Assert.Contains($"1 to {RouteConsts.MaxInterfaceNameLength} letters", InterfaceName.Create(text).Error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void What_the_engine_says_of_its_tunnel_comes_to_one_of_four()
    {
        Assert.Equal((false, false, null), (TunnelSaid.NotSaid.WasAsked, TunnelSaid.NotSaid.IsOn, TunnelSaid.NotSaid.Device));
        Assert.Equal((true, false, null), (TunnelSaid.Off.WasAsked, TunnelSaid.Off.IsOn, TunnelSaid.Off.Device));
        Assert.Same(TunnelSaid.Off, TunnelSaid.From(enabled: false, "utun8"));
        Assert.Equal(TunnelSaid.On(Interface("utun8")), TunnelSaid.From(enabled: true, "utun8"));

        var unnamed = TunnelSaid.From(enabled: true, "not a name");
        Assert.Equal((true, true, null), (unnamed.WasAsked, unnamed.IsOn, unnamed.Device));
    }

    // SECURITY INVARIANT: what was not read can never be taken for a value: it has none.
    [Fact]
    public void What_was_not_read_has_no_value_and_says_why()
    {
        var notRead = Observed<RouteTable>.Not(RouteNotToldReason.Refused, "macOS refused the account SwitchBoard runs as.");
        var read = Observed<RouteTable>.Of(new RouteTable([], CutShort: false));

        Assert.False(notRead.IsRead);
        Assert.False(notRead.TryGet(out var nothing));
        Assert.Null(nothing);
        Assert.Equal((RouteNotToldReason.Refused, "macOS refused the account SwitchBoard runs as."), (notRead.Why, notRead.Because));

        Assert.True(read.IsRead && read.TryGet(out var table) && table.Routes.Count == 0);
        Assert.Equal((null, string.Empty), (read.Why, read.Because));
        Assert.Throws<ArgumentNullException>(() => Observed<RouteTable>.Of(null!));

        var neither = RouteReading.NotRead(RouteNotToldReason.NoAnswerInTime, "It did not answer within 5 seconds.");
        Assert.Equal((RouteNotToldReason.NoAnswerInTime, RouteNotToldReason.NoAnswerInTime, RouteNotToldReason.NoAnswerInTime), (neither.Table.Why, neither.Lease.Why, neither.Router.Why));
        Assert.Equal("It did not answer within 5 seconds.", neither.Router.Because);

        // What the system resolved for the router: one, or that it holds none. Not read is neither of them.
        Assert.Null(RouterSaid.Nothing.Router);
        Assert.True(Observed<RouterSaid>.Of(RouterSaid.Nothing).IsRead);
        Assert.False(neither.Router.IsRead);
    }
}
