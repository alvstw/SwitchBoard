using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using SwitchBoard.Machine.Abstractions.Posture;
using SwitchBoard.Machine.Abstractions.Tampering;
using SwitchBoard.Machine.Application.Posture;
using SwitchBoard.Machine.Application.Tampering;
using SwitchBoard.Machine.Internal.Posture;
using SwitchBoard.Machine.Internal.Tampering;
using Wolverine;

namespace SwitchBoard.Machine.Application;

/// <summary>
/// The machine module as composition sees it: this Mac's own posture, and its watched sets held against the
/// baseline the owner approved, read and never changed. Composition calls both methods; nothing else does.
/// </summary>
public static class MachineModule
{
    public static IServiceCollection AddMachineModule(this IServiceCollection services)
    {
        // Posture is kept in memory, by one record for the program. It is registered everywhere and read on a
        // clock only where a program hosts the reader: a command that runs and ends reads once, when asked.
        // What reads this Mac, the sources and the version of macOS, an adapter registers.
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<PostureRecord>();
        services.TryAddSingleton<IPostureRecord>(provider => provider.GetRequiredService<PostureRecord>());
        services.TryAddSingleton<IPostureReader, PostureReader>();

        // The watched sets are kept the same way, and read on the same clock where a program hosts their reader.
        // Where the baseline is stored, the module's persistence registers.
        services.TryAddSingleton<InventoryRecord>();
        services.TryAddSingleton<IInventoryRecord>(provider => provider.GetRequiredService<InventoryRecord>());
        services.TryAddSingleton<IInventoryReader, InventoryReader>();

        return services;
    }

    /// <summary>Adds the module's handlers to the bus.</summary>
    public static void ConfigureMessaging(WolverineOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        options.Discovery.IncludeAssembly(typeof(MachineModule).Assembly);

        // The module's ports are resolved from the container for each message rather than constructed inline.
        // Their implementations are internal to their assemblies, and this keeps the generated code independent
        // of which implementation a host or a test registers.
        options.CodeGeneration.AlwaysUseServiceLocationFor<IPostureRecord>();
        options.CodeGeneration.AlwaysUseServiceLocationFor<IInventoryRecord>();
        options.CodeGeneration.AlwaysUseServiceLocationFor<IBaselineRepository>();
    }
}
