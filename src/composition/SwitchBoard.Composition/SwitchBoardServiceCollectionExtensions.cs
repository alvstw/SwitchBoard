using JasperFx.CodeGeneration;
using Microsoft.Extensions.DependencyInjection;
using SwitchBoard.Machine.Application;
using SwitchBoard.Machine.MacOS;
using SwitchBoard.Machine.Persistence;
using SwitchBoard.Network.Application;
using SwitchBoard.Network.MacOS;
using SwitchBoard.Network.Mihomo;
using SwitchBoard.Network.Persistence;
using SwitchBoard.Platform.Application;
using SwitchBoard.Platform.Persistence;
using Wolverine;

namespace SwitchBoard.Composition;

public static class SwitchBoardServiceCollectionExtensions
{
    /// <summary>
    /// Registers SwitchBoard: every module, what each one needs to do its work, and the message bus that
    /// carries requests to them. Every host composes SwitchBoard through this one method, so that they all
    /// run the same modules behind the same pipeline. A module is part of SwitchBoard because it is named
    /// here, and for no other reason.
    /// </summary>
    public static IServiceCollection AddSwitchBoard(this IServiceCollection services)
    {
        services.AddPlatformModule();
        services.AddPlatformPersistence();

        services.AddNetworkModule();
        services.AddNetworkPersistence();
        services.AddMihomoEngine();
        services.AddMacOSProbes();
        services.AddMacOSRoutes();

        services.AddMachineModule();
        services.AddMachinePersistence();
        services.AddMacOSPosture();

        // SECURITY INVARIANT: extensions are never discovered by scanning assemblies. Only what is configured
        // here is part of the bus.
        services.AddWolverine(ExtensionDiscovery.ManualOnly, ConfigureMessaging);

        return services;
    }

    private static void ConfigureMessaging(WolverineOptions options)
    {
        options.ServiceName = "SwitchBoard";

        // The code generated for every module's handlers lives in this assembly, whichever host is running.
        options.ApplicationAssembly = typeof(SwitchBoardServiceCollectionExtensions).Assembly;

        // SECURITY INVARIANT: the pipeline around each handler is generated ahead of time and compiled into
        // this assembly. Nothing is compiled at runtime, and no compiler ships with the hosts. After changing
        // a handler signature or a policy, regenerate with tools/SwitchBoard.CodeGen.
        options.CodeGeneration.TypeLoadMode = TypeLoadMode.Static;

        // One process, one node: no leader election and no cross-node agents.
        options.Durability.Mode = DurabilityMode.Solo;

        // Each module adds its own handlers and policies. Handlers are found in the assemblies named there
        // and nowhere else.
        PlatformModule.ConfigureMessaging(options);
        NetworkModule.ConfigureMessaging(options);
        MachineModule.ConfigureMessaging(options);
    }
}
