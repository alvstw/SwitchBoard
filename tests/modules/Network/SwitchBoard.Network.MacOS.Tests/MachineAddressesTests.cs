using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using Microsoft.Extensions.DependencyInjection;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Internal.Engine;

namespace SwitchBoard.Network.MacOS.Tests;

/// <summary>
/// Whether this Mac has a global IPv6 address, for the leak audit. The tables are laid out by the tests in the
/// shape a Mac reports its own; every address is made up, and none is read from the machine the tests run on.
/// </summary>
public sealed class MachineAddressesTests
{
    private const NetworkInterfaceType Ethernet = NetworkInterfaceType.Ethernet;
    private const NetworkInterfaceType WiFi = NetworkInterfaceType.Wireless80211;
    private const NetworkInterfaceType NoKind = NetworkInterfaceType.Unknown;

    private static MachineInterface Up(string name, NetworkInterfaceType kind, params string[] addresses) =>
        new(name, kind, OperationalStatus.Up, [.. addresses.Select(IPAddress.Parse)], []);

    private static MachineInterface Down(string name, NetworkInterfaceType kind, params string[] addresses) =>
        new(name, kind, OperationalStatus.Down, [.. addresses.Select(IPAddress.Parse)], []);

    /// <summary>
    /// A Mac behind an engine's tunnel on a network without IPv6: its Wi-Fi with an IPv4 address and the
    /// link-local one every interface gives itself, the engine's tunnel with the unique local address the engine
    /// hands it, the system's own tunnels, and what else a Mac lists.
    /// </summary>
    private static MachineInterface[] MacWithoutIpv6(params MachineInterface[] more) =>
    [
        Up("lo0", NetworkInterfaceType.Loopback, "127.0.0.1", "::1", "fe80::1"),
        Down("gif0", NetworkInterfaceType.Tunnel),
        Down("stf0", NetworkInterfaceType.Tunnel),
        Down("en1", Ethernet),
        Up("en0", WiFi, "192.168.20.37", "fe80::1c2e:4bff:fe5d:7e21"),
        Up("awdl0", WiFi, "fe80::a4c1:38ff:fe5d:7e21"),
        Up("utun0", NoKind, "fe80::d5a1:7f3c:1b2e:9c04"),
        Up("utun8", NoKind, "198.18.0.1", "fdfe:dcba:9876::1"),
        Up("bridge100", Ethernet, "192.168.64.1", "fd5c:2a1b:7e30:91aa::1"),
        .. more,
    ];

    private static Task<MachineIpv6> ReadAsync(IReadOnlyList<MachineInterface> table) =>
        new MachineAddresses(() => table, MachineAddresses.TableDeadline).ReadIpv6Async(CancellationToken.None);

    [Fact]
    public async Task A_mac_whose_addresses_are_link_local_and_unique_local_has_no_global_ipv6_address()
    {
        Assert.Equal(MachineIpv6.NoGlobalAddress, await ReadAsync(MacWithoutIpv6()));
        Assert.Equal(MachineIpv6.NoGlobalAddress, await ReadAsync([]));
    }

    [Fact]
    public async Task A_global_address_on_an_interface_that_is_up_is_one_and_the_interface_is_named()
    {
        var onWiFi = MacWithoutIpv6();
        onWiFi[4] = Up("en0", WiFi, "192.168.20.37", "fe80::1c2e:4bff:fe5d:7e21", "2001:db8:20:37:1c2e:4bff:fe5d:7e21");

        Assert.Equal(MachineIpv6.GlobalAddressOn("en0"), await ReadAsync(onWiFi));
        Assert.Equal(MachineIpv6.GlobalAddressOn("utun6"), await ReadAsync(MacWithoutIpv6(Up("utun6", NoKind, "2001:db8:99::2"))));
    }

    [Theory]
    [InlineData("2001:db8::1", true)]
    [InlineData("2a02:26f0:1::5", true)]
    [InlineData("3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true)]
    [InlineData("2000::", true)]
    [InlineData("1fff:ffff::1", false)]
    [InlineData("4000::1", false)]
    [InlineData("fdfe:dcba:9876::1", false)]
    [InlineData("fc00::1", false)]
    [InlineData("fe80::1", false)]
    [InlineData("ff02::1", false)]
    [InlineData("::1", false)]
    [InlineData("::", false)]
    [InlineData("::ffff:203.0.113.7", false)]
    [InlineData("203.0.113.7", false)]
    [InlineData("32.1.13.184", false)]
    public async Task Only_an_address_in_the_range_the_internet_routes_counts(string address, bool global)
    {
        var read = await ReadAsync(MacWithoutIpv6(Up("en7", Ethernet, address)));

        Assert.Equal(global ? MachineIpv6.GlobalAddressOn("en7") : MachineIpv6.NoGlobalAddress, read);
    }

    [Fact]
    public async Task A_global_address_on_an_interface_that_is_down_or_on_loopback_does_not_count()
    {
        var table = MacWithoutIpv6(
            Down("en7", Ethernet, "2001:db8::7"),
            Up("lo1", NetworkInterfaceType.Loopback, "2001:db8::1"),
            new MachineInterface("en8", Ethernet, OperationalStatus.Dormant, [IPAddress.Parse("2001:db8::8")], []));

        Assert.Equal(MachineIpv6.NoGlobalAddress, await ReadAsync(table));
    }

    // SECURITY INVARIANT: what could not be read is neither a yes nor a no. It is said as not read, so that the
    // audit never takes a table it did not see for a Mac without IPv6.
    [Fact]
    public async Task A_table_that_cannot_be_read_is_not_read_and_never_no_address()
    {
        var failing = new MachineAddresses(() => throw new NetworkInformationException(), MachineAddresses.TableDeadline);

        Assert.Equal(MachineIpv6.NotRead, await failing.ReadIpv6Async(CancellationToken.None));
        Assert.Null(MachineIpv6.NotRead.HasGlobalAddress);
    }

    [Fact]
    public async Task A_table_that_is_not_read_in_time_is_not_read_and_the_caller_does_not_wait_for_it()
    {
        using var release = new ManualResetEventSlim();
        var stuck = new MachineAddresses(
            () =>
            {
                release.Wait(TimeSpan.FromSeconds(30));
                return [];
            },
            TimeSpan.FromMilliseconds(50));

        var watch = Stopwatch.StartNew();
        var read = await stuck.ReadIpv6Async(CancellationToken.None);
        release.Set();

        Assert.Equal(MachineIpv6.NotRead, read);
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(10), $"Reading took {watch.Elapsed}.");
    }

    [Fact]
    public async Task A_caller_that_has_given_up_is_cancelled_and_not_told_anything()
    {
        using var cancellation = new CancellationTokenSource();
        await cancellation.CancelAsync();
        var read = 0;
        var addresses = new MachineAddresses(
            () =>
            {
                read++;
                return [];
            },
            MachineAddresses.TableDeadline);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => addresses.ReadIpv6Async(cancellation.Token));
        Assert.Equal(0, read);
    }

    // SECURITY INVARIANT: a call into the system cannot be taken back once it is made. A read that hangs keeps
    // the one thread it hangs on and never a second, however often the audit is asked for.
    [Fact]
    public async Task A_read_that_hangs_is_not_asked_again_on_top_of_itself()
    {
        using var release = new ManualResetEventSlim();
        var reads = 0;
        var addresses = new MachineAddresses(
            () =>
            {
                Interlocked.Increment(ref reads);
                release.Wait(TimeSpan.FromSeconds(30));
                return MacWithoutIpv6();
            },
            TimeSpan.FromMilliseconds(50));

        Assert.Equal(MachineIpv6.NotRead, await addresses.ReadIpv6Async(CancellationToken.None));

        // It has been given up on. Whoever asks now is told at once that it was not read, and nothing is started.
        var watch = Stopwatch.StartNew();
        for (var asked = 0; asked < 20; asked++)
        {
            Assert.Equal(MachineIpv6.NotRead, await addresses.ReadIpv6Async(CancellationToken.None));
        }

        Assert.Equal(1, Volatile.Read(ref reads));
        Assert.True(watch.Elapsed < TimeSpan.FromMilliseconds(20 * 50), $"Whoever asked waited for a read that was given up on: {watch.Elapsed}.");

        // Once it has come back, the table is read again.
        release.Set();
        await WaitUntilAsync(async () => await addresses.ReadIpv6Async(CancellationToken.None) == MachineIpv6.NoGlobalAddress);
        Assert.Equal(2, Volatile.Read(ref reads));
    }

    // One read is out at a time: whoever asks while one is, waits for that one and is told what it finds.
    [Fact]
    public async Task While_a_read_is_out_whoever_asks_waits_for_that_one()
    {
        using var release = new ManualResetEventSlim();
        using var started = new ManualResetEventSlim();
        var reads = 0;
        var addresses = new MachineAddresses(
            () =>
            {
                Interlocked.Increment(ref reads);
                started.Set();
                release.Wait(TimeSpan.FromSeconds(30));
                return MacWithoutIpv6(Up("en7", Ethernet, "2001:db8::7"));
            },
            TimeSpan.FromSeconds(30));

        var first = addresses.ReadIpv6Async(CancellationToken.None);
        Assert.True(started.Wait(TimeSpan.FromSeconds(10)));
        Task<MachineIpv6>[] others = [.. Enumerable.Range(0, 16).Select(_ => addresses.ReadIpv6Async(CancellationToken.None))];
        release.Set();

        Assert.Equal(MachineIpv6.GlobalAddressOn("en7"), await first);
        Assert.All(await Task.WhenAll(others), read => Assert.Equal(MachineIpv6.GlobalAddressOn("en7"), read));
        Assert.Equal(1, Volatile.Read(ref reads));
    }

    public static TheoryData<Exception> WhatAReadMayThrow => new()
    {
        new NetworkInformationException(),
        new InvalidOperationException("made up"),
        new UnauthorizedAccessException("made up"),
        new System.ComponentModel.Win32Exception(13),
        new PlatformNotSupportedException("made up"),
        new NullReferenceException("made up"),
        new OutOfMemoryException("made up"),
    };

    // SECURITY INVARIANT: nothing a read of this Mac throws reaches whoever asked for the audit. A table that
    // could not be read, for whatever reason, is not read: it is neither a yes nor a no, and never an error.
    [Theory]
    [MemberData(nameof(WhatAReadMayThrow))]
    public async Task Nothing_a_read_throws_reaches_whoever_asked(Exception thrown)
    {
        var fails = true;
        var addresses = new MachineAddresses(() => fails ? throw thrown : MacWithoutIpv6(), MachineAddresses.TableDeadline);

        Assert.Equal(MachineIpv6.NotRead, await addresses.ReadIpv6Async(CancellationToken.None));
        Assert.Equal(MachineIpv6.NotRead, await addresses.ReadIpv6Async(CancellationToken.None));

        // A read that failed is not kept: the next one is asked, and answers.
        fails = false;
        Assert.Equal(MachineIpv6.NoGlobalAddress, await addresses.ReadIpv6Async(CancellationToken.None));
    }

    [Fact]
    public async Task A_caller_that_gives_up_while_a_read_is_out_is_cancelled_and_the_read_goes_on_for_the_next()
    {
        using var release = new ManualResetEventSlim();
        using var started = new ManualResetEventSlim();
        using var cancellation = new CancellationTokenSource();
        var reads = 0;
        var addresses = new MachineAddresses(
            () =>
            {
                Interlocked.Increment(ref reads);
                started.Set();
                release.Wait(TimeSpan.FromSeconds(30));
                return MacWithoutIpv6();
            },
            TimeSpan.FromSeconds(30));

        var givesUp = addresses.ReadIpv6Async(cancellation.Token);
        Assert.True(started.Wait(TimeSpan.FromSeconds(10)));
        var waits = addresses.ReadIpv6Async(CancellationToken.None);
        await cancellation.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => givesUp);
        release.Set();

        Assert.Equal(MachineIpv6.NoGlobalAddress, await waits);
        Assert.Equal(1, Volatile.Read(ref reads));
    }

    private static async Task WaitUntilAsync(Func<Task<bool>> holds)
    {
        var watch = Stopwatch.StartNew();
        while (!await holds())
        {
            Assert.True(watch.Elapsed < TimeSpan.FromSeconds(10), "It did not come about in time.");
            await Task.Delay(TimeSpan.FromMilliseconds(5));
        }
    }

    // As a host composes it. It is made here and never asked: asked, it would read this machine's own table.
    [Fact]
    public void The_adapter_registers_the_port_once_and_leaves_another_registration_in_place()
    {
        using var provider = new ServiceCollection().AddSingleton<SwitchBoard.Network.Internal.Connectivity.IEngineFacts>(StubEngineFacts.Silent).AddMacOSProbes().AddMacOSProbes().BuildServiceProvider();
        var standIn = new StandInAddresses();
        using var replaced = new ServiceCollection().AddSingleton<IMachineAddresses>(standIn).AddMacOSProbes().BuildServiceProvider();

        Assert.IsType<MachineAddresses>(Assert.Single(provider.GetServices<IMachineAddresses>()));
        Assert.Same(standIn, Assert.Single(replaced.GetServices<IMachineAddresses>()));
    }

    private sealed class StandInAddresses : IMachineAddresses
    {
        public Task<MachineIpv6> ReadIpv6Async(CancellationToken cancellationToken) => Task.FromResult(MachineIpv6.NotRead);
    }
}
