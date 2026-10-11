using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using SwitchBoard.Network.Internal.Connectivity;
using SwitchBoard.Network.Internal.Engine;

namespace SwitchBoard.Network.MacOS;

public static class MacOSProbesServiceCollectionExtensions
{
    /// <summary>
    /// Registers the probes that ask from this Mac itself: its link, whether the engine's tunnel holds the
    /// traffic, the system resolver, the engine's proxy port, and the way a program's request takes. They ask
    /// the engine about itself through <see cref="IEngineFacts"/>, which whoever speaks to the engine registers.
    /// With them, the one thing the leak audit reads of this Mac: whether it has a global IPv6 address.
    /// </summary>
    public static IServiceCollection AddMacOSProbes(this IServiceCollection services)
    {
        // The monitor's settings are bound once, by whoever registers the monitor. Bound here as well, the list
        // of pages would be read twice over. This only makes sure the settings can be asked for.
        services.AddOptions();

        services.TryAddEnumerable(ServiceDescriptor.Singleton<INetworkProbe, LinkPrimaryProbe>(
            _ => new LinkPrimaryProbe(MachineInterface.ReadAll, LinkPrimaryProbe.TableDeadline)));
        services.TryAddEnumerable(ServiceDescriptor.Singleton<INetworkProbe, EngineTunnelProbe>(provider => new EngineTunnelProbe(
            provider.GetRequiredService<IEngineFacts>(),
            MachineRoute.LandsOn)));
        services.TryAddEnumerable(ServiceDescriptor.Singleton<INetworkProbe, EngineDnsProbe>(provider => new EngineDnsProbe(
            provider.GetRequiredService<IEngineFacts>(),
            provider.GetRequiredService<IOptions<MonitorOptions>>(),
            MachineRoute.LandsOn,
            Dns.GetHostAddressesAsync)));
        services.TryAddEnumerable(ServiceDescriptor.Singleton<INetworkProbe, ClientProxyProbe>());
        services.TryAddEnumerable(ServiceDescriptor.Singleton<INetworkProbe, ClientTunnelProbe>(provider => new ClientTunnelProbe(
            provider.GetRequiredService<IEngineFacts>(),
            provider.GetRequiredService<IOptions<MonitorOptions>>(),
            MachineRoute.LandsOn)));

        // Read when a leak audit is asked for, and at no other time.
        services.TryAddSingleton<IMachineAddresses>(_ => new MachineAddresses(MachineInterface.ReadAll, MachineAddresses.TableDeadline));

        return services;
    }
}
