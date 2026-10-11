using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Connectivity;

namespace SwitchBoard.Network.MacOS.Tests;

/// <summary>The probes as a host composes them. They are made here and never asked: asked, they would ask for real.</summary>
public sealed class MacOSProbesRegistrationTests
{
    private static readonly ServiceProviderOptions Checked = new() { ValidateOnBuild = true, ValidateScopes = true };

    private static IServiceCollection WithAnEngine() => new ServiceCollection().AddSingleton<IEngineFacts>(StubEngineFacts.Silent);

    [Fact]
    public void The_five_probes_of_this_machine_are_registered_and_each_is_made_once()
    {
        using var provider = WithAnEngine().AddMacOSProbes().BuildServiceProvider(Checked);

        var probes = provider.GetServices<INetworkProbe>().ToList();

        Assert.Equal([ProbeKind.LinkPrimary, ProbeKind.EngineTunnel, ProbeKind.EngineDns, ProbeKind.ClientProxy, ProbeKind.ClientTunnel], probes.Select(probe => probe.Kind));
        Assert.Equal(probes, provider.GetServices<INetworkProbe>());
    }

    [Fact]
    public void Registering_them_twice_registers_none_of_them_twice_and_leaves_another_adapters_probe_beside_them()
    {
        var services = WithAnEngine().AddSingleton<INetworkProbe>(new ProbeOfAnotherAdapter()).AddMacOSProbes().AddMacOSProbes();
        using var provider = services.BuildServiceProvider(Checked);

        Assert.Equal(
            [ProbeKind.EngineController, ProbeKind.LinkPrimary, ProbeKind.EngineTunnel, ProbeKind.EngineDns, ProbeKind.ClientProxy, ProbeKind.ClientTunnel],
            provider.GetServices<INetworkProbe>().Select(probe => probe.Kind));
    }

    // The monitor's settings are bound once, by whoever registers the monitor. Bound here a second time, a list
    // would be read twice over, and every page asked for twice.
    [Fact]
    public void The_monitors_settings_are_left_to_whoever_binds_them()
    {
        var settings = new Dictionary<string, string?>
        {
            ["Network:Monitor:Pages:0"] = "http://127.0.0.1:1/generate_204",
            ["Network:Monitor:PageDeadlineSeconds"] = "2",
        };
        var services = WithAnEngine().AddSingleton<IConfiguration>(new ConfigurationBuilder().AddInMemoryCollection(settings).Build());
        services.AddOptions<MonitorOptions>().BindConfiguration(MonitorOptions.SectionName);
        using var provider = services.AddMacOSProbes().BuildServiceProvider(Checked);

        var watch = provider.GetRequiredService<IOptions<MonitorOptions>>().Value;

        Assert.Equal(["http://127.0.0.1:1/generate_204"], watch.Pages);
        Assert.Equal(TimeSpan.FromSeconds(2), watch.PageDeadline);
    }

    private sealed class ProbeOfAnotherAdapter : INetworkProbe
    {
        public ProbeKind Kind => ProbeKind.EngineController;

        public Task<ProbeReply> AskAsync(CancellationToken cancellationToken) => Task.FromResult(ProbeReply.Yes);
    }
}
