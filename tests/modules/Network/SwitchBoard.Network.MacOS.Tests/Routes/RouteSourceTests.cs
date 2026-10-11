using System.Text;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.MacOS.Routes;
using static SwitchBoard.Network.MacOS.Tests.Routes.RouteMessages;

namespace SwitchBoard.Network.MacOS.Tests.Routes;

/// <summary>
/// The source of this Mac's routes, with a test answering in place of each call into macOS: what an answer and
/// what a failure come to. One test at the end asks the Mac the tests run on, once, and holds it only to
/// answering.
/// </summary>
public sealed class RouteSourceTests
{
    private static readonly byte[] OrdinaryTable = Table(
        Through("0.0.0.0/0", "192.168.20.1", "en0"),
        Through("127.0.0.0/8", "127.0.0.1", "lo0"),
        DirectlyOn("192.168.20.0/24", "en0"),
        Neighbour("192.168.20.1", "en0", "02:11:22:33:44:01"),
        Through("128.0.0.0/1", "198.18.0.1", "utun8"));

    // The lease and the router the system resolved are asked of the same configuration, by the same calls.
    private static RouteSource Source(RouteTableCall table, LeaseReaderTests.FakeLeaseCalls? lease = null, InterfaceNameCall? nameOf = null, FakeStore? store = null)
    {
        var service = new PrimaryService(store ?? new FakeStore());
        return new RouteSource(table, nameOf ?? NameOf, new LeaseReader(lease ?? new LeaseReaderTests.FakeLeaseCalls(), service), new RouterReader(service));
    }

    private static RouteTableCall Answers(byte[] table) => _ => new SystemAnswer<byte[]>(table, 0);

    private static RouteTableCall FailsWith(int error) => _ => new SystemAnswer<byte[]>([], error);

    [Fact]
    public void It_says_what_it_is_and_which_versions_of_macos_it_was_verified_on()
    {
        var source = Source(Answers(OrdinaryTable));

        Assert.Equal("route table, lease, and resolved router", source.Name);
        Assert.Equal("macOS 27.0.1", source.VerifiedOn.ToString());
    }

    [Fact]
    public void A_reading_is_the_table_the_lease_and_the_resolved_router_each_read_by_itself()
    {
        var most = 0;
        var source = Source(
            asked =>
            {
                most = asked;
                return new SystemAnswer<byte[]>(OrdinaryTable, 0);
            },
            new LeaseReaderTests.FakeLeaseCalls { Options = { [121] = [24, 203, 0, 113, 192, 168, 20, 1] } });

        var reading = source.Read();

        Assert.True(reading.Table.TryGet(out var table));
        Assert.Equal(5, table.Routes.Count);
        Assert.Equal(Hardware("02:11:22:33:44:01"), table.Routes[3].HardwareAddress);
        Assert.True(reading.Lease.TryGet(out var lease));
        Assert.Equal(Range("203.0.113.0/24"), lease.ClasslessRoutes[0].Routes[0].Destination);
        Assert.True(reading.Router.TryGet(out var said));
        Assert.Equal(new ResolvedRouter(Host4Or6("192.168.20.1"), Hardware("02:11:22:33:44:01"), InterfaceName.Create("en0").Value), said.Router);

        // SECURITY INVARIANT: the kernel is never asked for more than the bound.
        Assert.Equal(2 * 1024 * 1024, RouteSource.MostTableBytes);
        Assert.Equal(RouteSource.MostTableBytes, most);
    }

    // SECURITY INVARIANT: unreadable is never "no such route". A call that fails or is refused, and a table
    // that is too large, are each a table that was not read, with the reason, and never one with nothing in it.
    [Theory]
    [InlineData(MacRouting.NotPermitted, RouteNotToldReason.Refused, "macOS refused the account SwitchBoard runs as.")]
    [InlineData(MacRouting.AccessDenied, RouteNotToldReason.Refused, "macOS refused the account SwitchBoard runs as.")]
    [InlineData(MacRouting.LargerThanIsRead, RouteNotToldReason.TooMuch, "The kernel's route table is larger than the 2097152 bytes that are read.")]
    [InlineData(MacRouting.NotEnoughRoom, RouteNotToldReason.Failed, "The kernel's route table kept growing while it was asked for.")]
    [InlineData(2, RouteNotToldReason.Failed, "The call failed (error 2).")]
    [InlineData(22, RouteNotToldReason.Failed, "The call failed (error 22).")]
    [InlineData(-1, RouteNotToldReason.Failed, "The call failed (error -1).")]
    public void A_call_that_fails_is_a_table_that_was_not_read(int error, RouteNotToldReason why, string because)
    {
        var reading = Source(FailsWith(error)).Read();

        Assert.False(reading.Table.IsRead);
        Assert.Equal((why, because), (reading.Table.Why, reading.Table.Because));

        // The lease and the router the system resolved are other questions, and are answered all the same.
        Assert.True(reading.Lease.IsRead);
        Assert.True(reading.Router.IsRead);
    }

    [Fact]
    public void A_table_that_cannot_be_understood_is_not_read_and_the_lease_still_is()
    {
        var cut = Source(Answers(OrdinaryTable[..^9])).Read();
        var empty = Source(Answers([])).Read();
        var unnamed = Source(Answers(OrdinaryTable), nameOf: _ => null).Read();

        Assert.All(new[] { cut, empty, unnamed }, reading =>
        {
            Assert.False(reading.Table.IsRead);
            Assert.Equal(RouteNotToldReason.NotUnderstood, reading.Table.Why);
            Assert.True(reading.Lease.IsRead);
            Assert.True(reading.Router.IsRead);
        });
    }

    // A lease that cannot be read does not stop the table from being read.
    [Fact]
    public void A_lease_that_cannot_be_read_is_not_read_and_the_table_still_is()
    {
        var reading = Source(
            Answers(OrdinaryTable),
            new LeaseReaderTests.FakeLeaseCalls { HandsOver = false },
            store: new FakeStore { EntryFailsWith = { [StoreEntity.Dhcp] = 2002 } }).Read();

        Assert.True(reading.Table.IsRead);
        Assert.True(reading.Router.IsRead);
        Assert.Equal((RouteNotToldReason.Failed, "The system's configuration handed nothing over (status 2002)."), (reading.Lease.Why, reading.Lease.Because));
    }

    // Nor does a router that cannot be read stop the table or the lease, and it is never "no router resolved".
    [Fact]
    public void A_resolved_router_that_cannot_be_read_is_not_read_and_the_table_and_the_lease_still_are()
    {
        var refused = Source(Answers(OrdinaryTable), store: new FakeStore { GlobalFailsWith = PrimaryService.AccessRefused }).Read();
        var notUnderstood = Source(Answers(OrdinaryTable), store: new FakeStore { Texts = { [StoreKey.ResolvedHardwareAddress] = "02:11:22:33:44" } }).Read();

        Assert.All(new[] { refused, notUnderstood }, reading =>
        {
            Assert.True(reading.Table.IsRead);
            Assert.True(reading.Lease.IsRead);
            Assert.False(reading.Router.IsRead);
        });
        Assert.Equal((RouteNotToldReason.Refused, "macOS refused the account SwitchBoard runs as."), (refused.Router.Why, refused.Router.Because));
        Assert.Equal(RouteNotToldReason.NotUnderstood, notUnderstood.Router.Why);

        // A Mac whose system resolved no router was read, and holds none.
        var none = Source(Answers(OrdinaryTable), store: new FakeStore { NamesAService = false }).Read();
        Assert.True(none.Router.TryGet(out var said));
        Assert.Null(said.Router);
    }

    // SECURITY INVARIANT: the source never throws for what it finds, and a defect in one part is not taken for
    // an answer: that part was not read, the other was, and only the kind of failure is said.
    [Fact]
    public void A_defect_in_one_part_leaves_that_part_not_read_and_says_only_what_kind_it_was()
    {
        var tableFails = Source(_ => throw new InvalidOperationException("A defect that names 192.168.20.1 on en0.")).Read();
        var nameFails = Source(Answers(OrdinaryTable), nameOf: _ => throw new FormatException("en0")).Read();
        var leaseFails = Source(Answers(OrdinaryTable), new LeaseReaderTests.FakeLeaseCalls { Options = { [121] = [0, 1, 2, 3, 4] }, Failing = "DataLength" }).Read();
        var routerFails = Source(Answers(OrdinaryTable), store: new FakeStore { Failing = "CopyText", FailsWith = _ => new FormatException("A defect that names 02:11:22:33:44:01.") }).Read();

        Assert.Equal((RouteNotToldReason.Failed, "Reading it failed in a way that is a defect in SwitchBoard (InvalidOperationException)."), (tableFails.Table.Why, tableFails.Table.Because));
        Assert.True(tableFails.Lease.IsRead);
        Assert.Equal((RouteNotToldReason.Failed, "Reading it failed in a way that is a defect in SwitchBoard (FormatException)."), (nameFails.Table.Why, nameFails.Table.Because));
        Assert.True(leaseFails.Table.IsRead);
        Assert.True(leaseFails.Router.IsRead);
        Assert.Equal((RouteNotToldReason.Failed, "Reading it failed in a way that is a defect in SwitchBoard (InvalidOperationException)."), (leaseFails.Lease.Why, leaseFails.Lease.Because));
        Assert.True(routerFails.Table.IsRead);
        Assert.True(routerFails.Lease.IsRead);
        Assert.Equal((RouteNotToldReason.Failed, "Reading it failed in a way that is a defect in SwitchBoard (FormatException)."), (routerFails.Router.Why, routerFails.Router.Because));
    }

    public static TheoryData<Type> WhatIsNotThere => new() { typeof(DllNotFoundException), typeof(EntryPointNotFoundException) };

    // SECURITY INVARIANT: the source is asked on every version of macOS, so reading on one nobody checked must
    // not hurt. A library, a symbol, or a call that is not there on it leaves that part not read, with the
    // reason, and never throws: the other part is read all the same, and nothing is left held.
    [Theory]
    [MemberData(nameof(WhatIsNotThere))]
    public void A_library_or_a_call_that_macos_does_not_have_leaves_that_part_not_read(Type kind)
    {
        Exception NotThere(string what) => (Exception)Activator.CreateInstance(kind, $"Unable to find '{what}'.")!;
        var because = $"This version of macOS does not have the call that reads it ({kind.Name}).";

        var noTableCall = Source(_ => throw NotThere("sysctl")).Read();
        Assert.Equal((RouteNotToldReason.Failed, because), (noTableCall.Table.Why, noTableCall.Table.Because));
        Assert.True(noTableCall.Lease.IsRead);

        var noNameCall = Source(Answers(OrdinaryTable), nameOf: _ => throw NotThere("if_indextoname")).Read();
        Assert.Equal((RouteNotToldReason.Failed, because), (noNameCall.Table.Why, noNameCall.Table.Because));
        Assert.True(noNameCall.Lease.IsRead);

        // The call for the lease itself, and each call made on what it hands over.
        Assert.All(new[] { "CopyLease", "IsDictionary", "OptionData", "IsData", "DataLength", "CopyBytes" }, call =>
        {
            var calls = new LeaseReaderTests.FakeLeaseCalls { Options = { [121] = [0, 192, 168, 20, 1] }, Failing = call, FailsWith = NotThere };

            var reading = Source(Answers(OrdinaryTable), calls).Read();

            Assert.True(reading.Table.IsRead);
            Assert.True(reading.Router.IsRead);
            Assert.Equal((RouteNotToldReason.Failed, because), (reading.Lease.Why, reading.Lease.Because));
            Assert.Equal(calls.Copied, calls.Released);
            Assert.Equal(call == "CopyLease" ? 0 : 1, calls.Released.Count);
        });

        // The call for an entry of the system's configuration, and each call made on what it hands over.
        Assert.All(new[] { "CopyGlobal", "IsDictionary", "ValueOf", "IsText", "CopyOfService", "TextLength", "CopyText" }, call =>
        {
            var store = new FakeStore { Failing = call, FailsWith = NotThere };

            var reading = Source(Answers(OrdinaryTable), store: store).Read();

            Assert.True(reading.Table.IsRead);
            Assert.True(reading.Lease.IsRead);
            Assert.Equal((RouteNotToldReason.Failed, because), (reading.Router.Why, reading.Router.Because));
            Assert.Equal(store.Copied.Order(), store.Released.Order());
        });
    }

    // The same for which macOS this is: a kernel that cannot be asked has not said, and that is a version
    // nobody checked, not a failure of whoever asked.
    [Theory]
    [MemberData(nameof(WhatIsNotThere))]
    public void A_kernel_that_cannot_be_asked_which_macos_it_is_has_not_said(Type kind)
    {
        var asked = 0;
        var system = new RunningSystem((_, _) =>
        {
            asked++;
            throw (Exception)Activator.CreateInstance(kind, "Unable to find 'sysctlbyname'.")!;
        });

        Assert.Null(system.Version());
        Assert.Null(system.Version());
        Assert.Equal(1, asked);
    }

    // ---- which macOS this is ---------------------------------------------------------------------------------

    [Theory]
    [InlineData("27.0.1\0", "27.0.1")]
    [InlineData("27.0.1", "27.0.1")]
    [InlineData("27.0\0", "27.0")]
    [InlineData("27\0junk after the end", "27")]
    public void The_running_system_is_what_the_kernel_says_when_that_is_a_version(string answered, string version)
    {
        var asked = new List<(string Name, int Most)>();
        var system = new RunningSystem((name, most) =>
        {
            asked.Add((name, most));
            return new SystemAnswer<byte[]>(Encoding.ASCII.GetBytes(answered), 0);
        });

        Assert.Equal(version, system.Version()!.ToString());

        // It is asked once, by its name, for no more than a version's length.
        Assert.Equal(version, system.Version()!.ToString());
        Assert.Equal([("kern.osproductversion", 32)], asked);
    }

    // SECURITY INVARIANT: a version that could not be told is no version, and is not one anybody checked.
    [Fact]
    public void What_the_kernel_does_not_say_or_says_otherwise_is_no_version()
    {
        Assert.Null(new RunningSystem((_, _) => new SystemAnswer<byte[]>([], 2)).Version());
        Assert.All(new[] { "", "\0", "macOS 27", "27.0.1 (25A1)", "27.0.1.4", "27..1", " 27" }, answered =>
            Assert.Null(new RunningSystem((_, _) => new SystemAnswer<byte[]>(Encoding.ASCII.GetBytes(answered), 0)).Version()));
        Assert.False(VerifiedVersions.Of("1", "9999").Covers(new RunningSystem((_, _) => new SystemAnswer<byte[]>([], 2)).Version()));
    }

    // ---- the real calls ----------------------------------------------------------------------------------------

    // The one test that asks the Mac it runs on. Whatever that Mac says is its own business: the source is held
    // only to answering, with a reading of the shape a reading has, and nothing is asserted of what it holds.
    [Fact]
    public void The_real_source_answers_on_this_Mac_with_a_reading_of_the_right_shape()
    {
        var primaryService = new PrimaryService(new MacDynamicStore());
        var lease = new LeaseReader(new MacLease(), primaryService);
        var source = new RouteSource(MacRouting.RouteTable, MacRouting.InterfaceName, lease, new RouterReader(primaryService));

        var reading = source.Read();

        if (reading.Table.TryGet(out var table))
        {
            Assert.NotEmpty(table.Routes);
            Assert.True(table.Routes.Count <= RouteConsts.MostRoutes);
            Assert.All(table.Routes, route =>
            {
                Assert.InRange(route.Destination.PrefixLength, 0, route.Destination.Network.Width);
                Assert.InRange(route.Interface.Value.Length, 1, RouteConsts.MaxInterfaceNameLength);
            });
        }
        else
        {
            Assert.NotNull(reading.Table.Why);
            Assert.NotEmpty(reading.Table.Because);
        }

        if (reading.Lease.TryGet(out var held))
        {
            Assert.All(held.ClasslessRoutes, option => Assert.Contains((byte)option.Code, ClasslessRoutes.Options));
        }
        else
        {
            Assert.NotNull(reading.Lease.Why);
            Assert.NotEmpty(reading.Lease.Because);
        }

        // The router the system resolved: one, with an address for IPv4, or none, or not read with the reason.
        if (reading.Router.TryGet(out var said))
        {
            if (said.Router is { } resolved)
            {
                Assert.Equal(IpFamily.IPv4, resolved.Address.Family);
                Assert.InRange(resolved.Interface.Value.Length, 1, RouteConsts.MaxInterfaceNameLength);
                Assert.Equal(17, resolved.HardwareAddress.ToString().Length);
            }
        }
        else
        {
            Assert.NotNull(reading.Router.Why);
            Assert.NotEmpty(reading.Router.Because);
        }

        // Whatever the system's library handed over was released.
        Assert.Equal(0, lease.Outstanding);
        Assert.Equal(0, primaryService.Outstanding);

        // SECURITY INVARIANT: the kernel is asked how large its table is before anything is made to hold it,
        // and a table larger than the bound is not asked for at all: with a bound of one byte, nothing of it is
        // handed over.
        var bounded = MacRouting.RouteTable(most: 1);
        Assert.Empty(bounded.Value);
        Assert.Equal(MacRouting.LargerThanIsRead, bounded.Error);

        // The kernel names the version it is, and has no name for an interface that is none.
        Assert.False(MacRouting.KernelValue(RunningSystem.ValueName, RunningSystem.MostBytes).Failed);
        Assert.True(MacRouting.KernelValue("kern.switchboard.no-such-value", 32).Failed);
        Assert.Null(MacRouting.InterfaceName(0));
        Assert.Null(MacRouting.InterfaceName(-5));
        Assert.Null(MacRouting.InterfaceName(60_000));
    }
}
