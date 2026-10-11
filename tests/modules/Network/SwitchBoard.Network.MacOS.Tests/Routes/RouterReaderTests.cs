using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.MacOS.Routes;
using static SwitchBoard.Network.MacOS.Tests.Routes.RouteMessages;

namespace SwitchBoard.Network.MacOS.Tests.Routes;

/// <summary>
/// The reading of the router the system resolved, with a test answering in place of the system's
/// configuration: what each answer comes to, that what is handed over is input, and that it is released on
/// every path.
/// </summary>
public sealed class RouterReaderTests
{
    private static (Observed<RouterSaid> Read, FakeStore Store) Read(FakeStore store)
    {
        var service = new PrimaryService(store);
        var read = new RouterReader(service).Read();

        // SECURITY INVARIANT: what the system's library hands over is released on every path: after a reading,
        // whatever it came to, nothing is held, nothing was released twice, and nothing borrowed was released.
        Assert.Equal(0, service.Outstanding);
        Assert.Equal(store.Copied.Order(), store.Released.Order());
        return (read, store);
    }

    private static RouterSaid Said(Observed<RouterSaid> read)
    {
        Assert.True(read.TryGet(out var said), $"The router was not read: {read.Because}");
        return said;
    }

    [Fact]
    public void The_router_the_system_resolved_is_read_with_its_hardware_address_its_address_and_its_interface()
    {
        var (read, store) = Read(new FakeStore());

        Assert.Equal(
            new ResolvedRouter(Host4Or6("192.168.20.1"), Hardware("02:11:22:33:44:01"), InterfaceName.Create("en0").Value),
            Said(read).Router);

        // Two questions to the system's configuration: which service is the primary one, and that service's
        // entry for IPv4. The inner one is given back first.
        Assert.Equal(["IPv4 as a whole", "IPv4"], store.Asked);
        Assert.Equal([FakeStore.Ipv4Entry, FakeStore.Global], store.Released);
        Assert.Equal(17 + 12 + 3, store.CharactersCopied);
    }

    // Capital letters are the same address, and it is held as the model holds every hardware address.
    [Fact]
    public void A_hardware_address_in_capital_letters_is_the_same_address()
    {
        var read = Read(new FakeStore { Texts = { [StoreKey.ResolvedHardwareAddress] = "0A:1B:2C:3D:4E:5F" } }).Read;

        Assert.Equal("0a:1b:2c:3d:4e:5f", Said(read).Router!.HardwareAddress.ToString());
    }

    // SECURITY INVARIANT: only "there is no such entry", and an entry without the value, are taken for no
    // router. A call that is refused or fails is a router that could not be read, and never that.
    [Fact]
    public void No_primary_service_and_no_router_resolved_are_nothing_held_and_a_call_that_fails_is_not_that()
    {
        var noEntryForIPv4 = Read(new FakeStore { GlobalFailsWith = PrimaryService.NoSuchKey });
        var noPrimaryService = Read(new FakeStore { NamesAService = false });
        var noEntryOfTheService = Read(new FakeStore { EntryFailsWith = { [StoreEntity.IPv4] = PrimaryService.NoSuchKey } });
        var nothingResolved = new FakeStore();
        nothingResolved.Texts.Remove(StoreKey.ResolvedHardwareAddress);
        nothingResolved.Texts.Remove(StoreKey.ResolvedAddress);

        Assert.All(new[] { noEntryForIPv4, noPrimaryService, noEntryOfTheService, Read(nothingResolved) }, none =>
        {
            Assert.Same(RouterSaid.Nothing, Said(none.Read));
            Assert.Null(RouterSaid.Nothing.Router);
            Assert.Equal(0, none.Store.CharactersCopied);
        });
        Assert.Equal(["IPv4 as a whole"], noEntryForIPv4.Store.Asked);
        Assert.Equal(["IPv4 as a whole"], noPrimaryService.Store.Asked);

        var refused = Read(new FakeStore { GlobalFailsWith = PrimaryService.AccessRefused }).Read;
        var refusedLater = Read(new FakeStore { EntryFailsWith = { [StoreEntity.IPv4] = PrimaryService.AccessRefused } }).Read;
        Assert.All(new[] { refused, refusedLater }, read =>
            Assert.Equal((RouteNotToldReason.Refused, "macOS refused the account SwitchBoard runs as."), (read.Why, read.Because)));

        Assert.All(new[] { 0, 1001, 1002, 2001, 2002, -1, 1005 }, status =>
        {
            var because = $"The system's configuration handed nothing over (status {status}).";
            var failed = Read(new FakeStore { GlobalFailsWith = status }).Read;
            var failedLater = Read(new FakeStore { EntryFailsWith = { [StoreEntity.IPv4] = status } }).Read;

            Assert.Equal((RouteNotToldReason.Failed, because), (failed.Why, failed.Because));
            Assert.Equal((RouteNotToldReason.Failed, because), (failedLater.Why, failedLater.Because));
        });
    }

    // SECURITY INVARIANT: what is handed over is input. Its kind is checked before it is treated as that kind,
    // and what is not of the kind it should be is not understood: never read as something else.
    [Fact]
    public void What_is_handed_over_and_is_not_of_the_kind_it_should_be_is_not_understood()
    {
        var entryForIPv4 = Read(new FakeStore { GlobalIsDictionary = false });
        var service = Read(new FakeStore { ServiceIsText = false });
        var entryOfTheService = Read(new FakeStore { NotADictionary = { StoreEntity.IPv4 } });

        Assert.Equal((RouteNotToldReason.NotUnderstood, "What the system's configuration handed over as its entry for IPv4 is not a dictionary."), (entryForIPv4.Read.Why, entryForIPv4.Read.Because));
        Assert.Equal((RouteNotToldReason.NotUnderstood, "What the system's configuration names as the primary service is not text."), (service.Read.Why, service.Read.Because));
        Assert.Equal(["IPv4 as a whole"], service.Store.Asked);
        Assert.Equal((RouteNotToldReason.NotUnderstood, "What the system's configuration handed over as an entry of the primary service is not a dictionary."), (entryOfTheService.Read.Why, entryOfTheService.Read.Because));

        Assert.All(
            new[]
            {
                (StoreKey.ResolvedHardwareAddress, "The hardware address the system's configuration resolved for the router is not text."),
                (StoreKey.ResolvedAddress, "The address the system's configuration resolved a hardware address for is not text."),
                (StoreKey.InterfaceName, "The interface of the primary service in the system's configuration is not text."),
            },
            value =>
            {
                var (read, store) = Read(new FakeStore { NotText = { value.Item1 } });

                Assert.Equal((RouteNotToldReason.NotUnderstood, value.Item2), (read.Why, read.Because));
                Assert.True(store.CharactersCopied < 17 + 12 + 3);
            });
    }

    // The two values are set together. A hardware address without what it was resolved for, or without the
    // interface it is on, is not what was verified, and nothing is made of it.
    [Fact]
    public void A_hardware_address_without_its_address_or_its_interface_is_not_understood()
    {
        var noAddress = new FakeStore();
        noAddress.Texts.Remove(StoreKey.ResolvedAddress);
        var noInterface = new FakeStore();
        noInterface.Texts.Remove(StoreKey.InterfaceName);

        var address = Read(noAddress).Read;
        var named = Read(noInterface).Read;

        Assert.Equal(
            (RouteNotToldReason.NotUnderstood, "The address the system's configuration resolved a hardware address for is not there, though the hardware address it resolved is."),
            (address.Why, address.Because));
        Assert.Equal(
            (RouteNotToldReason.NotUnderstood, "The interface of the primary service in the system's configuration is not there, though the hardware address it resolved is."),
            (named.Why, named.Because));
    }

    // SECURITY INVARIANT: a text is held to exactly the form it is written in. What is close to it is not made
    // the best of: it is not understood, and no address comes of it.
    [Theory]
    [InlineData("")]
    [InlineData("02:11:22:33:44")]
    [InlineData("02:11:22:33:44:1")]
    [InlineData("02:11:22:33:44:011")]
    [InlineData("02:11:22:33:44:01:02")]
    [InlineData("02-11-22-33-44-01")]
    [InlineData("0211.2233.4401")]
    [InlineData("02:11:22:33:44:0g")]
    [InlineData("02:11:22:33:44: 1")]
    [InlineData(" 2:11:22:33:44:01")]
    [InlineData("02:11:22:33:44:01\n")]
    [InlineData("02:11:22:33:44:０１")]
    [InlineData("02:11:22:33:44:01:02:03")]
    public void A_hardware_address_that_is_not_six_pairs_of_hexadecimal_digits_is_not_understood(string held)
    {
        var read = Read(new FakeStore { Texts = { [StoreKey.ResolvedHardwareAddress] = held } }).Read;

        Assert.Equal(
            (RouteNotToldReason.NotUnderstood, "The hardware address the system's configuration resolved for the router is not six pairs of hexadecimal digits with colons between them."),
            (read.Why, read.Because));
        Assert.False(RouterReader.TryHardwareAddress(held, out _));
    }

    [Theory]
    [InlineData("")]
    [InlineData("192.168.20")]
    [InlineData("192.168.20.")]
    [InlineData(".192.168.20.1")]
    [InlineData("192.168..1")]
    [InlineData("192.168.20.1.5")]
    [InlineData("192.168.20.256")]
    [InlineData("192.168.20.1000")]
    [InlineData("192.168.020.1")]
    [InlineData("192.168.20.01")]
    [InlineData("192.168.20.-1")]
    [InlineData("192.168.20.+1")]
    [InlineData("192.168.20.1 ")]
    [InlineData(" 192.168.20.1")]
    [InlineData("192.168.20.0x1")]
    [InlineData("192.168.20.１")]
    [InlineData("3232240641")]
    [InlineData("2001:db8::1")]
    [InlineData("router.example")]
    public void An_address_that_is_not_four_numbers_with_points_is_not_understood(string held)
    {
        var read = Read(new FakeStore { Texts = { [StoreKey.ResolvedAddress] = held } }).Read;

        Assert.Equal(
            (RouteNotToldReason.NotUnderstood, "The address the system's configuration resolved a hardware address for is not four numbers with points between them."),
            (read.Why, read.Because));
        Assert.False(RouterReader.TryAddress(held, out _));
    }

    [Theory]
    [InlineData("0.0.0.0")]
    [InlineData("10.0.0.1")]
    [InlineData("255.255.255.255")]
    [InlineData("192.0.2.200")]
    public void An_address_of_four_numbers_with_points_is_that_address(string held)
    {
        Assert.True(RouterReader.TryAddress(held, out var address));
        Assert.Equal(held, address.ToString());
        Assert.Equal(IpFamily.IPv4, address.Family);
    }

    [Theory]
    [InlineData("")]
    [InlineData("0en")]
    [InlineData("en 0")]
    [InlineData("en0\n")]
    [InlineData("en0/../../etc")]
    [InlineData("an-interface-name-too-long")]
    public void An_interface_that_is_not_an_interfaces_name_is_not_understood(string held)
    {
        var read = Read(new FakeStore { Texts = { [StoreKey.InterfaceName] = held } }).Read;

        Assert.Equal(
            (RouteNotToldReason.NotUnderstood, "The interface of the primary service in the system's configuration is not an interface's name."),
            (read.Why, read.Because));
    }

    // SECURITY INVARIANT: the length of a text is checked before anything is made to hold that many
    // characters. One beyond the bound, and one whose length is no length, is not read and nothing of it is
    // copied.
    [Fact]
    public void A_text_longer_than_is_read_is_not_read_and_nothing_of_it_is_copied()
    {
        Assert.Equal(64, PrimaryService.MostTextCharacters);

        // At the bound it is copied, and is then held to its form like any other.
        var atTheBound = Read(new FakeStore { Texts = { [StoreKey.ResolvedHardwareAddress] = new string('0', 64) } });
        Assert.Equal(64, atTheBound.Store.CharactersCopied);
        Assert.Equal(RouteNotToldReason.NotUnderstood, atTheBound.Read.Why);

        Assert.All(
            new[]
            {
                (StoreKey.ResolvedHardwareAddress, "The hardware address the system's configuration resolved for the router"),
                (StoreKey.ResolvedAddress, "The address the system's configuration resolved a hardware address for"),
                (StoreKey.InterfaceName, "The interface of the primary service in the system's configuration"),
            },
            value => Assert.All(new nint[] { PrimaryService.MostTextCharacters + 1, int.MaxValue, nint.MaxValue, -1, nint.MinValue }, length =>
            {
                var before = Read(new FakeStore { NotText = { value.Item1 } }).Store.CharactersCopied;
                var (read, store) = Read(new FakeStore { SaysItsLengthIs = { [value.Item1] = length } });

                Assert.Equal((RouteNotToldReason.TooMuch, $"{value.Item2} is longer than the 64 characters that are read."), (read.Why, read.Because));
                Assert.Equal(before, store.CharactersCopied);
            }));
    }

    // A call that throws is a defect, and still leaves nothing held.
    [Theory]
    [InlineData("CopyGlobal", 0)]
    [InlineData("IsDictionary", 1)]
    [InlineData("ValueOf", 1)]
    [InlineData("IsText", 1)]
    [InlineData("CopyOfService", 1)]
    [InlineData("TextLength", 2)]
    [InlineData("CopyText", 2)]
    public void A_call_that_fails_in_the_middle_leaves_nothing_held(string failing, int handedOver)
    {
        var store = new FakeStore { Failing = failing };
        var service = new PrimaryService(store);

        Assert.Throws<InvalidOperationException>(() => new RouterReader(service).Read());

        Assert.Equal(0, service.Outstanding);
        Assert.Equal(handedOver, store.Copied.Count);
        Assert.Equal(store.Copied.Order(), store.Released.Order());
    }

    // Reading again and again holds nothing between two readings.
    [Fact]
    public void Between_two_readings_nothing_is_held()
    {
        var store = new FakeStore();
        var service = new PrimaryService(store);
        var reader = new RouterReader(service);

        for (var reading = 0; reading < 200; reading++)
        {
            store.NotText.Clear();
            store.NotADictionary.Clear();
            if (reading % 3 == 1)
            {
                store.NotText.Add(StoreKey.ResolvedAddress);
            }

            if (reading % 7 == 3)
            {
                store.NotADictionary.Add(StoreEntity.IPv4);
            }

            store.GlobalIsDictionary = reading % 5 != 2;
            _ = reader.Read();
            Assert.Equal(0, service.Outstanding);
        }

        Assert.Equal(store.Copied.Order(), store.Released.Order());
        Assert.Equal(200, store.Copied.Count(copied => copied == FakeStore.Global));
    }
}
