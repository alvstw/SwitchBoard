using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using SwitchBoard.Network.Abstractions.Connectivity;
using SwitchBoard.Network.Application.Connectivity;
using SwitchBoard.Network.Application.Engine;
using SwitchBoard.Network.Internal.Connectivity;
using SwitchBoard.Network.Internal.Engine;
using SwitchBoard.Network.Internal.Routing;
using Wolverine;

namespace SwitchBoard.Network.Application;

/// <summary>
/// The network module as composition sees it: the engine, its proxy groups, the way to its web UI, the
/// monitor, and what this Mac's own routes show.
/// Composition calls both methods; nothing else does.
/// </summary>
public static class NetworkModule
{
    public static IServiceCollection AddNetworkModule(this IServiceCollection services)
    {
        // Hosts that can listen for browsers register the real gateway; everywhere else the engine UI stays shut.
        services.TryAddSingleton<IEngineUiGateway, UnavailableEngineUiGateway>();

        // Privileged lifecycle is not connected; ordinary engine facts cannot stand in for its evidence.
        services.TryAddSingleton<IEngineLifecycleSource, UnavailableEngineLifecycleSource>();

        // SECURITY INVARIANT: production cannot accept Restart before a qualified broker and automatic
        // terminal audit delivery exist. No controller or rootful fallback is registered here.
        services.TryAddSingleton<IRestartOperationGateway, UnavailableRestartOperationGateway>();

        // The monitor. It is registered everywhere and runs only where a program hosts it, and then asks
        // something only when the recovery mode says so: a command that runs and ends never watches anything.
        services.AddOptions<MonitorOptions>().BindConfiguration(MonitorOptions.SectionName).ValidateOnStart();
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IValidateOptions<MonitorOptions>, MonitorOptionsValidator>());
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<NetworkWatchRecord>();
        services.TryAddSingleton<INetworkWatchRecord>(provider => provider.GetRequiredService<NetworkWatchRecord>());
        services.TryAddSingleton<DiagnosisAnnouncer>(provider => async (diagnosed, _) =>
        {
            // A change of diagnosis goes out on the bus, where the log, and later the history and the recovery,
            // each take it up. The monitor lives as long as the program; the bus is asked for once for each change.
            await using var scope = provider.GetRequiredService<IServiceScopeFactory>().CreateAsyncScope();
            await scope.ServiceProvider.GetRequiredService<IMessageBus>().PublishAsync(diagnosed);
        });
        services.TryAddSingleton<RecoveryModeSignal>();
        services.TryAddSingleton<IRecoveryModeSignal>(provider => provider.GetRequiredService<RecoveryModeSignal>());
        services.TryAddSingleton<RecoveryModeReader>(provider => async cancellation =>
        {
            // The mode is read from the store each time, which is how a change made by another program is
            // found. The monitor lives as long as the program; what reads the store lives for one reading.
            await using var scope = provider.GetRequiredService<IServiceScopeFactory>().CreateAsyncScope();
            var policy = await scope.ServiceProvider.GetRequiredService<IRecoveryPolicyRepository>().GetAsync(cancellation);
            return policy.Effective;
        });
        services.TryAddSingleton<INetworkMonitor, NetworkMonitor>();

        // What this Mac's own routes show is kept in memory, by one record for the program, and read on a clock
        // only where a program hosts the reader: a command that runs and ends reads nothing, and says so. What
        // reads this Mac, the source and the version of macOS, an adapter registers.
        services.TryAddSingleton<RouteRecord>();
        services.TryAddSingleton<IRouteRecord>(provider => provider.GetRequiredService<RouteRecord>());
        services.TryAddSingleton<IRouteReader, RouteReader>();

        // The leak audit. The auditor lives as long as the program, so that one audit is under way at a time;
        // what reads the engine and this Mac lives for one audit.
        services.TryAddSingleton<LeakAuditMaker>(provider => async cancellation =>
        {
            await using var scope = provider.GetRequiredService<IServiceScopeFactory>().CreateAsyncScope();
            return await LeakAuditor.MakeAsync(
                scope.ServiceProvider.GetRequiredService<IEngineGateway>(),
                scope.ServiceProvider.GetRequiredService<IMachineAddresses>(),
                cancellation);
        });
        services.TryAddSingleton<ILeakAuditor, LeakAuditor>();

        return services;
    }

    /// <summary>Adds the module's handlers to the bus.</summary>
    public static void ConfigureMessaging(WolverineOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        options.Discovery.IncludeAssembly(typeof(NetworkModule).Assembly);

        // The module's ports are resolved from the container for each message rather than constructed inline.
        // Their implementations are internal to their assemblies, and this keeps the generated code independent
        // of which implementation a host or a test registers.
        options.CodeGeneration.AlwaysUseServiceLocationFor<IProxyGroupRepository>();
        options.CodeGeneration.AlwaysUseServiceLocationFor<IEngineGateway>();
        options.CodeGeneration.AlwaysUseServiceLocationFor<IEngineUiGateway>();
        options.CodeGeneration.AlwaysUseServiceLocationFor<IEngineLifecycleSource>();
        options.CodeGeneration.AlwaysUseServiceLocationFor<IRestartOperationGateway>();
        options.CodeGeneration.AlwaysUseServiceLocationFor<IMachineAddresses>();
        options.CodeGeneration.AlwaysUseServiceLocationFor<ILeakAuditor>();
        options.CodeGeneration.AlwaysUseServiceLocationFor<INetworkWatchRecord>();
        options.CodeGeneration.AlwaysUseServiceLocationFor<IRouteRecord>();
        options.CodeGeneration.AlwaysUseServiceLocationFor<IRecoveryPolicyRepository>();
        options.CodeGeneration.AlwaysUseServiceLocationFor<IRecoveryModeSignal>();
    }
}
