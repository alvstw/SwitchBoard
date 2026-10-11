using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;

namespace SwitchBoard.Network.MacOS.Tests;

/// <summary>
/// What counts as a physical link. The tables are laid out by the tests in the shape a Mac reports its own, with
/// the names, kinds, and states it gives them; every address is made up.
/// </summary>
public sealed class LinkPrimaryProbeTests
{
    private const NetworkInterfaceType Ethernet = NetworkInterfaceType.Ethernet;
    private const NetworkInterfaceType WiFi = NetworkInterfaceType.Wireless80211;
    private const NetworkInterfaceType Tunnel = NetworkInterfaceType.Tunnel;
    private const NetworkInterfaceType NoKind = NetworkInterfaceType.Unknown;

    /// <summary>An interface with everything a link has. A test takes one thing away from it, or changes one.</summary>
    private static readonly MachineInterface Complete = Up("en0", WiFi, ["192.168.20.37"], ["192.168.20.1"]);

    private static MachineInterface Up(string name, NetworkInterfaceType kind, string[]? addresses = null, string[]? gateways = null) =>
        new(name, kind, OperationalStatus.Up, Addresses(addresses), Addresses(gateways));

    private static MachineInterface Down(string name, NetworkInterfaceType kind, string[]? addresses = null) =>
        new(name, kind, OperationalStatus.Down, Addresses(addresses), []);

    private static IPAddress[] Addresses(string[]? written) => [.. (written ?? []).Select(IPAddress.Parse)];

    /// <summary>
    /// A Mac whose default route goes through a VPN's tunnel: the engine's own tunnel with the address it hands
    /// out from, a second VPN with an address and a gateway of its own, and the system's tunnels, each with a
    /// link-local address and gateway. Around them, everything else a Mac lists.
    /// </summary>
    private static MachineInterface[] MacBehindATunnel(MachineInterface wifi) =>
    [
        Up("lo0", NetworkInterfaceType.Loopback, ["127.0.0.1", "::1", "fe80::1"]),
        Down("gif0", Tunnel),
        Down("stf0", Tunnel),
        Down("anpi0", Ethernet),
        Down("anpi1", Ethernet),
        Down("en1", Ethernet),
        Down("en2", Ethernet),
        Down("bridge0", Ethernet),
        Down("ap1", WiFi),
        wifi,
        Up("awdl0", WiFi, ["fe80::a4c1:38ff:fe5d:7e21"]),
        Down("llw0", WiFi, ["fe80::a4c1:38ff:fe5d:7e21"]),
        Down("nan0", WiFi, ["fe80::a4c1:38ff:fe5d:7e22"]),
        Up("utun0", NoKind, ["198.18.0.1"]),
        Up("utun1", NoKind, ["fe80::6f1c:22d9:4b7e:915a"], ["fe80::"]),
        Up("utun2", NoKind, ["fe80::ce81:b1c:bd2c:69e"], ["fe80::"]),
        Up("utun3", NoKind, ["10.8.0.6"], ["10.8.0.1"]),
    ];

    private static LinkPrimaryProbe Probe(params MachineInterface[] table) => new(() => table, LinkPrimaryProbe.TableDeadline);

    [Fact]
    public async Task Behind_a_tunnel_the_physical_interface_still_counts()
    {
        var wifi = Up("en0", WiFi, ["fe80::1c3a:7bff:fe22:9d04", "fd3c:91a7:5e02:1:8b4:66d1:2f90:a3c7", "192.168.20.37"], ["192.168.20.1"]);
        var probe = Probe(MacBehindATunnel(wifi));

        Assert.Equal(ProbeKind.LinkPrimary, probe.Kind);
        Assert.Equal(ProbeReply.Yes, await probe.AskAsync(CancellationToken.None));
    }

    // The same Mac with Wi-Fi switched off. Its tunnels are still up, and one has an address and a gateway. If
    // any of them counted, a restart would be allowed on the evidence of a network that is not there.
    [Fact]
    public async Task With_no_physical_interface_up_the_tunnels_do_not_stand_in_for_one()
    {
        var probe = Probe(MacBehindATunnel(Down("en0", WiFi)));

        Assert.Equal(ProbeReply.No, await probe.AskAsync(CancellationToken.None));
    }

    [Fact]
    public async Task A_machine_with_no_interface_at_all_has_no_link()
    {
        Assert.Equal(ProbeReply.No, await Probe().AskAsync(CancellationToken.None));
    }

    public static TheoryData<string, string, NetworkInterfaceType, string[], string[]> Links => new()
    {
        { "Wi-Fi with an IPv4 address", "en0", WiFi, ["192.168.20.37"], ["192.168.20.1"] },
        { "Ethernet on an adapter, which a Mac numbers as it comes", "en10", Ethernet, ["10.20.4.18"], ["10.20.4.1"] },
        { "IPv6 alone, whose gateway is link-local as a matter of course", "en0", WiFi, ["fe80::1c3a:7bff:fe22:9d04", "2001:db8:41:7::2f"], ["fe80::1"] },
        { "an address it gave itself beside one it was given", "en0", WiFi, ["169.254.77.12", "2001:db8:41:7::2f"], ["fe80::1"] },
        { "mobile broadband", "pdp_ip0", NetworkInterfaceType.Wwanpp, ["10.164.3.9"], ["10.164.3.10"] },
        { "a name that only begins like a listed one", "apex0", Ethernet, ["192.168.20.37"], ["192.168.20.1"] },
    };

    [Theory]
    [MemberData(nameof(Links))]
    public void An_interface_that_is_up_with_an_address_and_a_gateway_is_a_link(string what, string name, NetworkInterfaceType kind, string[] addresses, string[] gateways)
    {
        Assert.True(LinkPrimaryProbe.IsLink(Up(name, kind, addresses, gateways)), what);
    }

    [Theory]
    [InlineData(OperationalStatus.Down)]
    [InlineData(OperationalStatus.Dormant)]
    [InlineData(OperationalStatus.LowerLayerDown)]
    [InlineData(OperationalStatus.NotPresent)]
    [InlineData(OperationalStatus.Testing)]
    [InlineData(OperationalStatus.Unknown)]
    public void An_interface_that_is_not_up_is_not_a_link(OperationalStatus status)
    {
        Assert.True(LinkPrimaryProbe.IsLink(Complete));
        Assert.False(LinkPrimaryProbe.IsLink(Complete with { Status = status }));
    }

    // What counts is listed, and nothing else does. A utun says it is of no kind the system can name.
    [Theory]
    [InlineData(NetworkInterfaceType.Loopback)]
    [InlineData(NetworkInterfaceType.Tunnel)]
    [InlineData(NetworkInterfaceType.Unknown)]
    [InlineData(NetworkInterfaceType.Ppp)]
    [InlineData(NetworkInterfaceType.Slip)]
    [InlineData(NetworkInterfaceType.GenericModem)]
    public void An_interface_of_a_kind_that_is_not_a_cable_or_a_radio_is_not_a_link(NetworkInterfaceType kind)
    {
        Assert.False(LinkPrimaryProbe.IsLink(Complete with { Kind = kind }));
    }

    // Each of these calls itself Ethernet or Wi-Fi here, and has an address and a gateway: only its name is
    // left to say what it is.
    [Theory]
    [InlineData("lo0")]
    [InlineData("utun0")]
    [InlineData("utun11")]
    [InlineData("gif0")]
    [InlineData("stf0")]
    [InlineData("ipsec0")]
    [InlineData("ppp0")]
    [InlineData("tun0")]
    [InlineData("tap0")]
    [InlineData("awdl0")]
    [InlineData("llw0")]
    [InlineData("nan0")]
    [InlineData("ap1")]
    [InlineData("anpi2")]
    [InlineData("bridge0")]
    [InlineData("bridge100")]
    [InlineData("vmenet0")]
    [InlineData("vmnet8")]
    [InlineData("vnic1")]
    [InlineData("vboxnet0")]
    [InlineData("feth4660")]
    public void A_tunnel_or_a_virtual_interface_is_not_a_link_whatever_kind_it_says_it_is(string name)
    {
        Assert.False(LinkPrimaryProbe.IsLink(Complete with { Name = name, Kind = Ethernet }));
        Assert.False(LinkPrimaryProbe.IsLink(Complete with { Name = name, Kind = WiFi }));
    }

    public static TheoryData<string, string[], string[]> NothingToLeaveBy => new()
    {
        { "no address", [], ["192.168.20.1"] },
        { "no gateway", ["192.168.20.37"], [] },
        { "only an IPv4 address it gave itself", ["169.254.77.12"], ["192.168.20.1"] },
        { "only an IPv6 address it gave itself", ["fe80::1c3a:7bff:fe22:9d04"], ["fe80::1"] },
        { "only its own loopback", ["127.0.0.1", "::1"], ["192.168.20.1", "fe80::1"] },
        { "an address of all zeroes", ["0.0.0.0"], ["192.168.20.1"] },
        { "a gateway of all zeroes", ["192.168.20.37"], ["0.0.0.0"] },
        { "an IPv4 address beside an IPv6 gateway", ["192.168.20.37", "fe80::1c3a:7bff:fe22:9d04"], ["fe80::1"] },
        { "an IPv6 address beside an IPv4 gateway", ["169.254.77.12", "2001:db8:41:7::2f"], ["192.168.20.1"] },
    };

    [Theory]
    [MemberData(nameof(NothingToLeaveBy))]
    public void An_interface_without_a_usable_address_and_a_gateway_for_it_is_not_a_link(string what, string[] addresses, string[] gateways)
    {
        Assert.False(LinkPrimaryProbe.IsLink(Up("en0", WiFi, addresses, gateways)), what);
    }

    // A table that cannot be read is no evidence that the link is down.
    [Fact]
    public async Task A_table_that_cannot_be_read_leaves_the_question_unasked()
    {
        var probe = new LinkPrimaryProbe(() => throw new NetworkInformationException(), LinkPrimaryProbe.TableDeadline);

        Assert.Equal(ProbeReply.CouldNotAsk, await probe.AskAsync(CancellationToken.None));
    }

    [Fact]
    public async Task A_table_that_is_not_read_within_the_deadline_leaves_the_question_unasked()
    {
        using var release = new ManualResetEventSlim();
        var deadline = TimeSpan.FromMilliseconds(200);
        var probe = new LinkPrimaryProbe(() => Held(release), deadline);
        var asked = Stopwatch.StartNew();
        try
        {
            var reply = await probe.AskAsync(CancellationToken.None);

            Assert.Equal(ProbeReply.CouldNotAsk, reply);
            Assert.InRange(asked.Elapsed, deadline * 0.9, deadline * 50);
        }
        finally
        {
            release.Set();
        }
    }

    [Fact]
    public async Task A_caller_that_cancels_is_cancelled_and_the_table_is_not_read_for_one_that_already_has()
    {
        using var release = new ManualResetEventSlim();
        var reads = 0;
        var probe = new LinkPrimaryProbe(
            () =>
            {
                Interlocked.Increment(ref reads);
                return Held(release);
            },
            TimeSpan.FromSeconds(30));
        using var whileWaiting = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));
        using var beforehand = new CancellationTokenSource();
        await beforehand.CancelAsync();

        try
        {
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => probe.AskAsync(beforehand.Token));
            Assert.Equal(0, Volatile.Read(ref reads));

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => probe.AskAsync(whileWaiting.Token));
        }
        finally
        {
            release.Set();
        }
    }

    // The one implementation that is not a test's: this machine's own table, read for real. Reading it sends
    // nothing. What it holds differs from machine to machine, so only what holds on any of them is asserted.
    [Fact]
    public async Task This_machines_own_table_can_be_read_and_its_loopback_is_never_a_link()
    {
        var table = MachineInterface.ReadAll();

        Assert.Contains(table, found => found.Kind == NetworkInterfaceType.Loopback);
        Assert.All(table, found => Assert.NotEmpty(found.Name));
        Assert.DoesNotContain(table, found => found.Kind == NetworkInterfaceType.Loopback && LinkPrimaryProbe.IsLink(found));

        var reply = await new LinkPrimaryProbe(MachineInterface.ReadAll, TimeSpan.FromSeconds(30)).AskAsync(CancellationToken.None);
        Assert.NotNull(reply.Answer);
    }

    private static MachineInterface[] Held(ManualResetEventSlim release)
    {
        release.Wait();
        return [];
    }
}
