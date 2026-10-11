using Microsoft.Extensions.DependencyInjection;
using SwitchBoard.Cli;
using SwitchBoard.Composition;
using SwitchBoard.Network.Abstractions.Connectivity;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Internal.Connectivity;
using SwitchBoard.Platform.Contracts.Audit;

namespace SwitchBoard.Integration.Tests;

/// <summary>
/// This Mac's routes as the composed program has them: the source the adapter brings, the query through the
/// generated pipeline, and that nothing here reads the route table of the machine the tests run on.
/// </summary>
public sealed class RoutesCompositionTests
{
    // The source is made here and never asked: asked, it would read this Mac. What is checked is that the
    // composed program has the one that reads macOS, once, and that it says which versions it was verified on.
    [Fact]
    public void The_composed_program_has_the_source_that_reads_macos_and_it_states_the_versions_it_was_verified_on()
    {
        var services = new ServiceCollection().AddSwitchBoard();
        using var provider = services.BuildServiceProvider();

        var source = Assert.Single(provider.GetServices<IRouteSource>());

        Assert.Equal("SwitchBoard.Network.MacOS.Routes.RouteSource", source.GetType().FullName);
        Assert.Equal("macOS 27.0.1", source.VerifiedOn.ToString());
        Assert.Equal("SwitchBoard.Network.MacOS.Routes.RunningSystem", provider.GetRequiredService<IRunningSystem>().GetType().FullName);

        // What reads on a clock is there for a program to host, and is made by no one here.
        Assert.Equal(
            "SwitchBoard.Network.Application.Connectivity.RouteReader",
            Assert.Single(services, service => service.ServiceType == typeof(IRouteReader)).ImplementationType!.FullName);
    }

    // SECURITY INVARIANT: no test reads this Mac by accident. The composition the tests of the whole run on has
    // the real source taken out, and what stands in its place is asked by nobody: nothing here reads on a clock.
    [Fact]
    public async Task The_composition_the_tests_run_on_has_the_real_source_taken_out()
    {
        await using var store = await TemporaryStore.CreateAsync(migrate: false);

        var sources = await store.InScopeAsync<IEnumerable<IRouteSource>, List<IRouteSource>>(found => Task.FromResult(found.ToList()));

        Assert.Same(store.Routes, Assert.Single(sources));
        Assert.Equal(0, store.Routes.Asked);
    }

    // Through the bus, as a program asks. A program that runs and ends has read nothing when the question
    // comes, and it says so: every check not told, never an answer with nothing found. Asking reads nothing.
    [Fact]
    public async Task Asked_through_the_bus_it_says_that_nothing_was_read_and_reads_nothing_for_the_question()
    {
        await using var store = await TemporaryStore.CreateAsync();

        var answer = (await store.RequestAsync(new GetRoutes())).Value;
        var again = (await store.RequestAsync(new GetRoutes())).Value;

        Assert.Null(answer.AsOf);
        Assert.Equal((null, "macOS 27.0.1"), (answer.Verified, answer.VerifiedOn));
        Assert.Empty(answer.Findings);
        Assert.Empty(answer.InOrder);
        Assert.Equal(Enum.GetValues<RouteCheck>(), answer.CannotBeTold.Select(notTold => notTold.Check));
        Assert.All(answer.CannotBeTold, notTold => Assert.Equal(RouteNotToldReason.NotReadYet, notTold.Reason));
        Assert.Null(answer.Gateway);
        Assert.Empty(answer.Changes);
        Assert.Null(again.AsOf);
        Assert.Equal(0, store.Routes.Asked);

        // A query: nothing of it is in the audit trail.
        Assert.Empty((await store.RequestAsync(new GetRecentControlAudit(10))).Value.Entries);
    }

    // The command has no word for this: it would need the engine's tunnel device, and only the daemon talks to
    // the controller. A word that is not there is refused, and nothing is read for it.
    [Theory]
    [InlineData("network", "routes")]
    [InlineData("network", "routes", "show")]
    [InlineData("network", "route")]
    public async Task The_command_has_no_word_for_this_macs_routes(params string[] words)
    {
        await using var store = await TemporaryStore.CreateAsync(migrate: false);
        using var output = new StringWriter();
        using var error = new StringWriter();

        var exitCode = await SwitchBoardCli.RunAsync(["--data-dir", store.DataDirectory, .. words], output, error);

        Assert.NotEqual(0, exitCode);
        Assert.DoesNotContain("asOf", output.ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("TunnelHoldsDefault", output.ToString(), StringComparison.Ordinal);
    }
}
