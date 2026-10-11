using Microsoft.Extensions.DependencyInjection;
using SwitchBoard.Network.Internal.Engine;

namespace SwitchBoard.Network.Mihomo.WebUi;

public static class EngineUiGatewayServiceCollectionExtensions
{
    /// <summary>
    /// Registers the gateway to the engine's web UI, replacing the always-closed one the application
    /// registers for hosts that cannot listen. It listens for nobody until it is opened through the application.
    /// </summary>
    public static IServiceCollection AddMihomoEngineUiGateway(this IServiceCollection services)
    {
        services
            .AddOptions<EngineUiOptions>()
            .BindConfiguration(EngineUiOptions.SectionName)
            .ValidateDataAnnotations()
            .ValidateOnStart();

        services.AddSingleton<EngineUiGateway>();
        services.AddSingleton<IEngineUiGateway>(provider => provider.GetRequiredService<EngineUiGateway>());

        return services;
    }
}
