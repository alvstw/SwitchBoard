using JasperFx.CodeGeneration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using SwitchBoard.Application.Audit;
using SwitchBoard.Application.Contracts.Messaging;
using SwitchBoard.Application.Engine;
using SwitchBoard.Domain.Access;
using SwitchBoard.Domain.Audit;
using SwitchBoard.Domain.Engine;
using SwitchBoard.Domain.Routing;
using Wolverine;

namespace SwitchBoard.Application;

public static class ApplicationServiceCollectionExtensions
{
    /// <summary>
    /// Registers the application: the message bus, its handlers, and the policies that apply to them. Every
    /// host composes the application through this one method so that they all run the same pipeline.
    /// </summary>
    public static IServiceCollection AddSwitchBoardApplication(this IServiceCollection services)
    {
        services.TryAddSingleton(TimeProvider.System);

        // Hosts that can listen for browsers register the real gateway; everywhere else the engine UI stays shut.
        services.TryAddSingleton<IEngineUiGateway, UnavailableEngineUiGateway>();

        // SECURITY INVARIANT: extensions are never discovered by scanning assemblies. Only what is configured
        // here is part of the bus.
        services.AddWolverine(ExtensionDiscovery.ManualOnly, ConfigureMessaging);

        return services;
    }

    private static void ConfigureMessaging(WolverineOptions options)
    {
        options.ServiceName = "SwitchBoard";

        // Handlers live in this assembly, and so does the code generated for them, whichever host is running.
        options.ApplicationAssembly = typeof(ApplicationServiceCollectionExtensions).Assembly;

        // SECURITY INVARIANT: the pipeline around each handler is generated ahead of time and compiled into
        // this assembly. Nothing is compiled at runtime, and no compiler ships with the hosts. After changing
        // a handler signature or a policy below, regenerate with tools/SwitchBoard.CodeGen.
        options.CodeGeneration.TypeLoadMode = TypeLoadMode.Static;

        // The domain's ports are resolved from the container for each message rather than constructed inline.
        // Their implementations are internal to their assemblies, and this keeps the generated code independent
        // of which implementation a host or a test registers.
        options.CodeGeneration.AlwaysUseServiceLocationFor<IAccessTokenRepository>();
        options.CodeGeneration.AlwaysUseServiceLocationFor<IControlAuditRepository>();
        options.CodeGeneration.AlwaysUseServiceLocationFor<IProxyGroupRepository>();
        options.CodeGeneration.AlwaysUseServiceLocationFor<IEngineGateway>();
        options.CodeGeneration.AlwaysUseServiceLocationFor<IEngineUiGateway>();

        // One process, one node: no leader election and no cross-node agents.
        options.Durability.Mode = DurabilityMode.Solo;

        // Every control command is audited by the bus itself.
        options.Policies.ForMessagesOfType<IControlCommand>().AddMiddleware(typeof(ControlAuditMiddleware));

        // "Last used" updates are written one at a time so they never contend with each other for the database.
        options.LocalQueueFor<AccessTokenUsed>().Sequential();
    }
}
