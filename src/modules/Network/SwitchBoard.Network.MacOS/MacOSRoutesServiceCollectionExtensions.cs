using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using SwitchBoard.Network.Internal.Connectivity;
using SwitchBoard.Network.MacOS.Routes;

namespace SwitchBoard.Network.MacOS;

public static class MacOSRoutesServiceCollectionExtensions
{
    /// <summary>
    /// Registers what reads this Mac's own routes: the version of macOS it runs, and the one source of its
    /// route table, of the lease of its primary link, and of the router the system resolved for that link,
    /// handed the real calls. They only read: none starts a program, sends anything, or changes a route.
    /// </summary>
    public static IServiceCollection AddMacOSRoutes(this IServiceCollection services)
    {
        services.TryAddSingleton<IRunningSystem>(_ => new RunningSystem(MacRouting.KernelValue));
        services.TryAddSingleton<IRouteSource>(_ =>
        {
            var primaryService = new PrimaryService(new MacDynamicStore());
            return new RouteSource(MacRouting.RouteTable, MacRouting.InterfaceName, new LeaseReader(new MacLease(), primaryService), new RouterReader(primaryService));
        });

        return services;
    }
}
