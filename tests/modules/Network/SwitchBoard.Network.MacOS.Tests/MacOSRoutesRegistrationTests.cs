using Microsoft.Extensions.DependencyInjection;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Connectivity;
using SwitchBoard.Network.MacOS.Routes;

namespace SwitchBoard.Network.MacOS.Tests;

/// <summary>The source of this Mac's routes as a program composes it. It is made here and never asked: asked, it would read this Mac.</summary>
public sealed class MacOSRoutesRegistrationTests
{
    private static readonly ServiceProviderOptions Checked = new() { ValidateOnBuild = true, ValidateScopes = true };

    [Fact]
    public void The_source_and_the_running_system_are_registered_and_each_is_made_once()
    {
        using var provider = new ServiceCollection().AddMacOSRoutes().AddMacOSRoutes().BuildServiceProvider(Checked);

        var source = Assert.IsType<RouteSource>(Assert.Single(provider.GetServices<IRouteSource>()));
        Assert.Same(source, provider.GetRequiredService<IRouteSource>());
        Assert.IsType<RunningSystem>(Assert.Single(provider.GetServices<IRunningSystem>()));

        // SECURITY INVARIANT: the source states the versions of macOS it was verified on, in its own code.
        Assert.Equal("macOS 27.0.1", source.VerifiedOn.ToString());
        Assert.Equal("route table, lease, and resolved router", source.Name);
    }

    // A program, or a test, that names its own is left with its own.
    [Fact]
    public void Another_registration_is_left_in_place()
    {
        var source = new StandInSource();
        var system = new StandInSystem();

        using var provider = new ServiceCollection()
            .AddSingleton<IRouteSource>(source)
            .AddSingleton<IRunningSystem>(system)
            .AddMacOSRoutes()
            .BuildServiceProvider(Checked);

        Assert.Same(source, Assert.Single(provider.GetServices<IRouteSource>()));
        Assert.Same(system, Assert.Single(provider.GetServices<IRunningSystem>()));
    }

    // It registers what reads this Mac's routes and nothing else: no probe, and nothing of the monitor's.
    [Fact]
    public void It_registers_nothing_but_the_two()
    {
        var services = new ServiceCollection().AddMacOSRoutes();

        Assert.Equal([typeof(IRunningSystem), typeof(IRouteSource)], services.Select(service => service.ServiceType));
    }

    private sealed class StandInSource : IRouteSource
    {
        public string Name => "stand-in";

        public VerifiedVersions VerifiedOn { get; } = VerifiedVersions.Of("27.0.1", "27.0.1");

        public RouteReading Read() => RouteReading.NotRead(Contracts.Connectivity.RouteNotToldReason.Failed, "A stand-in reads nothing.");
    }

    private sealed class StandInSystem : IRunningSystem
    {
        public MacOSVersion? Version() => null;
    }
}
