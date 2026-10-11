using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.MacOS.Routes;
using static SwitchBoard.Network.MacOS.Tests.Routes.RouteMessages;

namespace SwitchBoard.Network.MacOS.Tests.Routes;

/// <summary>The classless static routes of a lease, over options a test writes byte by byte, as RFC 3442 lays them out.</summary>
public sealed class ClasslessRoutesTests
{
    private static PushedRoute Pushed(string range, string? router) => new(Range(range), router is null ? null : Host4Or6(router));

    [Fact]
    public void The_two_options_that_carry_them_are_121_and_249()
    {
        Assert.Equal([121, 249], ClasslessRoutes.Options);
    }

    // The examples of the standard: only as many bytes of a destination are written as hold its leading bits.
    [Fact]
    public void Each_route_is_a_width_the_bytes_of_the_destination_that_hold_it_and_a_router()
    {
        byte[] option =
        [
            0, 192, 168, 20, 1,
            8, 10, 192, 168, 20, 1,
            24, 203, 0, 113, 192, 168, 20, 1,
            25, 198, 51, 100, 128, 192, 168, 20, 254,
            32, 192, 0, 2, 7, 192, 168, 20, 1,
            17, 172, 16, 128, 192, 168, 20, 1,
        ];

        var read = ClasslessRoutes.Parse(121, option);

        Assert.Equal((121, true, false), (read.Code, read.Understood, read.CutShort));
        Assert.Equal(
            [
                Pushed("0.0.0.0/0", "192.168.20.1"),
                Pushed("10.0.0.0/8", "192.168.20.1"),
                Pushed("203.0.113.0/24", "192.168.20.1"),
                Pushed("198.51.100.128/25", "192.168.20.254"),
                Pushed("192.0.2.7/32", "192.168.20.1"),
                Pushed("172.16.128.0/17", "192.168.20.1"),
            ],
            read.Routes);
    }

    // A router of 0.0.0.0 says the destination is directly on the link, and what a destination has after the
    // bits its width fixes is dropped.
    [Fact]
    public void A_router_of_all_zeroes_is_no_router_and_a_destination_is_cut_to_its_width()
    {
        byte[] option = [24, 203, 0, 113, 0, 0, 0, 0, 20, 198, 51, 111, 192, 168, 20, 1];

        var read = ClasslessRoutes.Parse(249, option);

        Assert.Equal((249, true), (read.Code, read.Understood));
        Assert.Equal([Pushed("203.0.113.0/24", null), Pushed("198.51.96.0/20", "192.168.20.1")], read.Routes);
    }

    // SECURITY INVARIANT: what a network sent is an opponent's until it has been read. An option that is not as
    // the standard lays it out is said as not understood, with what was read until then, and never fails.
    [Fact]
    public void An_option_that_is_not_laid_out_as_the_standard_says_is_not_understood_and_keeps_what_was_read()
    {
        byte[] whole = [24, 203, 0, 113, 192, 168, 20, 1];

        Assert.All(new byte[][] { [], [0], [24], [24, 203, 0, 113], [24, 203, 0, 113, 192, 168, 20], [33, 1, 2, 3, 4, 5, 6, 7, 8, 9], [255], [0, 1, 2, 3] }, option =>
        {
            var alone = ClasslessRoutes.Parse(121, option);
            Assert.Equal((false, false), (alone.Understood, alone.CutShort));
            Assert.Empty(alone.Routes);

            // After a route that is whole, that route is kept.
            if (option.Length > 0)
            {
                var after = ClasslessRoutes.Parse(121, [.. whole, .. option]);
                Assert.False(after.Understood);
                Assert.Equal([Pushed("203.0.113.0/24", "192.168.20.1")], after.Routes);
            }
        });
    }

    // SECURITY INVARIANT: the routes taken from one option have a cap, and an option that was cut says so.
    [Fact]
    public void No_more_routes_are_taken_from_an_option_than_the_cap()
    {
        Assert.Equal(256, ClasslessRoutes.MostRoutes);
        byte[] route = [0, 192, 168, 20, 1];

        var atTheCap = ClasslessRoutes.Parse(121, [.. Enumerable.Repeat(route, ClasslessRoutes.MostRoutes).SelectMany(bytes => bytes)]);
        var beyond = ClasslessRoutes.Parse(121, [.. Enumerable.Repeat(route, ClasslessRoutes.MostRoutes + 1).SelectMany(bytes => bytes)]);

        Assert.Equal((ClasslessRoutes.MostRoutes, true, false), (atTheCap.Routes.Count, atTheCap.Understood, atTheCap.CutShort));
        Assert.Equal((ClasslessRoutes.MostRoutes, true, true), (beyond.Routes.Count, beyond.Understood, beyond.CutShort));
    }

    [Fact]
    public void Whatever_bytes_it_is_handed_it_answers_and_does_not_fail()
    {
        var random = new Random(20261011);
        for (var round = 0; round < 5000; round++)
        {
            var option = new byte[random.Next(0, 300)];
            random.NextBytes(option);

            var read = ClasslessRoutes.Parse(121, option);

            Assert.True(read.Routes.Count <= ClasslessRoutes.MostRoutes);
            Assert.All(read.Routes, route => Assert.Equal(IpFamily.IPv4, route.Destination.Family));
        }
    }
}
