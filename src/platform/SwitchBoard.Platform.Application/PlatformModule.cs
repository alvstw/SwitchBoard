using CSharpFunctionalExtensions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Platform.Abstractions.Storage;
using SwitchBoard.Platform.Application.Audit;
using SwitchBoard.Platform.Application.Storage;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Contracts.Messaging;
using SwitchBoard.Platform.Domain.Access;
using SwitchBoard.Platform.Internal.Access;
using SwitchBoard.Platform.Internal.Audit;
using Wolverine;

namespace SwitchBoard.Platform.Application;

/// <summary>
/// The platform as composition sees it: access tokens, the audit trail, and what every other module is
/// handed. Composition calls both methods; nothing else does.
/// </summary>
public static class PlatformModule
{
    public static IServiceCollection AddPlatformModule(this IServiceCollection services)
    {
        services.TryAddSingleton(TimeProvider.System);

        // How much is kept of what grows in the store. The settings are held to the model's ranges when the
        // program starts, and a program that was given one outside its range does not start. The program that
        // trims binds them; everywhere else they are the defaults, and nothing reads them.
        services.AddOptions<RetentionOptions>().ValidateOnStart();
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IValidateOptions<RetentionOptions>, RetentionOptionsValidator>());
        services.TryAddSingleton(provider => provider.GetRequiredService<IOptions<RetentionOptions>>().Value.ToAuditRetention());
        services.TryAddSingleton(provider => provider.GetRequiredService<IOptions<RetentionOptions>>().Value.ToDeadTokenRetention());

        // The store's trimmer. It is registered everywhere and runs only where a program hosts it: a command
        // that runs and ends trims nothing.
        services.TryAddSingleton<StoreTrimSender>(provider => async cancellation =>
        {
            // A trim is a message, like every other use case. The trimmer lives as long as the program; the
            // bus is asked for once for each trim.
            await using var scope = provider.GetRequiredService<IServiceScopeFactory>().CreateAsyncScope();
            return await scope.ServiceProvider.GetRequiredService<IMessageBus>().InvokeAsync<Result<StoreTrimSummary, Error>>(new TrimStore(), cancellation);
        });

        // What the last verification of the audit trail found. It is kept in memory, written by the trimmer's
        // daily step and read with the trail; a command that runs and ends has none.
        services.TryAddSingleton<AuditIntegrityRecord>();
        services.TryAddSingleton<IAuditIntegrityRecord>(provider => provider.GetRequiredService<AuditIntegrityRecord>());
        services.TryAddSingleton<AuditIntegrityRefresher>(provider => async cancellation =>
        {
            await using var scope = provider.GetRequiredService<IServiceScopeFactory>().CreateAsyncScope();
            return await scope.ServiceProvider.GetRequiredService<IMessageBus>().InvokeAsync<Result<AuditIntegrityDto, Error>>(new RefreshAuditIntegrity(), cancellation);
        });
        services.TryAddSingleton<IStoreTrimmer, StoreTrimmer>();

        return services;
    }

    /// <summary>Adds the platform's handlers and policies to the bus.</summary>
    public static void ConfigureMessaging(WolverineOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        options.Discovery.IncludeAssembly(typeof(PlatformModule).Assembly);

        // The module's ports are resolved from the container for each message rather than constructed inline.
        // Their implementations are internal to their assemblies, and this keeps the generated code independent
        // of which implementation a host or a test registers.
        options.CodeGeneration.AlwaysUseServiceLocationFor<IAccessTokenRepository>();
        options.CodeGeneration.AlwaysUseServiceLocationFor<IControlAuditRepository>();
        options.CodeGeneration.AlwaysUseServiceLocationFor<IAuditIntegrityRecord>();
        options.CodeGeneration.AlwaysUseServiceLocationFor<IStoreJournal>();

        // Every control command, whichever module it belongs to, is audited by the bus itself.
        options.Policies.ForMessagesOfType<IControlCommand>().AddMiddleware(typeof(ControlAuditMiddleware));

        // "Last used" updates are written one at a time so they never contend with each other for the database.
        options.LocalQueueFor<AccessTokenUsed>().Sequential();
    }
}
