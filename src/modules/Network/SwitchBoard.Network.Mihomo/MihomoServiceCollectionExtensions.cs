using System.Net.Sockets;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using SwitchBoard.Network.Internal.Connectivity;
using SwitchBoard.Network.Internal.Engine;
using SwitchBoard.Network.Internal.Routing;
using SwitchBoard.Network.Mihomo.Connectivity;

namespace SwitchBoard.Network.Mihomo;

public static class MihomoServiceCollectionExtensions
{
    private static readonly TimeSpan ProbeTimeout = TimeSpan.FromSeconds(1);

    /// <summary>Registers mihomo as the engine behind the domain's routing and engine ports.</summary>
    public static IServiceCollection AddMihomoEngine(this IServiceCollection services)
    {
        services.AddOptions<MihomoOptions>()
            .BindConfiguration(MihomoOptions.SectionName)
            .PostConfigure(options =>
            {
                if (options.WatchedTcpControllers.Count == 0)
                {
                    options.WatchedTcpControllers.Add(MihomoOptions.ConventionalTcpController);
                }
            })
            .ValidateOnStart();
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IValidateOptions<MihomoOptions>, MihomoOptionsValidator>());

        // The client that knows the controller's address and secret is this adapter's own; see the class.
        services.AddSingleton(provider =>
        {
            var options = provider.GetRequiredService<IOptions<MihomoOptions>>().Value;
            return new MihomoControllerClient(ParseAddress(options), options);
        });
        services.AddTransient(provider => new MihomoApiClient(provider.GetRequiredService<MihomoControllerClient>().Http));

        // The exposure probe has its own client: it must present no secret, and it gives up quickly, because a
        // port nobody listens on is the answer it hopes for. It comes from the factory, and knows nothing that
        // is worth asking the factory for.
        services
            .AddHttpClient(MihomoControllerProbe.HttpClientName, client => client.Timeout = ProbeTimeout)
            .ConfigurePrimaryHttpMessageHandler(() => CreateProbeHandler());
        services.AddScoped(provider => new MihomoControllerProbe(
            provider.GetRequiredService<IHttpClientFactory>().CreateClient(MihomoControllerProbe.HttpClientName),
            provider.GetRequiredService<IOptions<MihomoOptions>>()));

        services.AddSingleton(provider => new MihomoControllerConnection(
            ParseAddress(provider.GetRequiredService<IOptions<MihomoOptions>>().Value),
            provider.GetRequiredService<IOptions<MihomoOptions>>().Value.Secret));

        services.AddScoped<IProxyGroupRepository, MihomoProxyGroupRepository>();
        services.AddScoped<IEngineGateway, MihomoEngineGateway>();

        // The probes that only the engine can answer. They are asked by the monitor, and only while it is on.
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<EngineExits>();
        services.TryAddSingleton<IEngineFacts, MihomoEngineFacts>();
        services.TryAddEnumerable(ServiceDescriptor.Singleton<INetworkProbe, EngineControllerProbe>());
        services.TryAddEnumerable(ServiceDescriptor.Singleton<INetworkProbe, ExitSelectedProbe>());
        services.TryAddEnumerable(ServiceDescriptor.Singleton<INetworkProbe, ExitAnyProbe>());
        services.TryAddEnumerable(ServiceDescriptor.Singleton<INetworkProbe, DirectEngineProbe>());

        return services;
    }

    internal static SocketsHttpHandler CreateHandler(MihomoControllerAddress address)
    {
        // SECURITY INVARIANT: controller traffic goes straight to the local engine. It never uses a system or
        // environment proxy (which would hand the engine's secret to that proxy), never follows a redirect to
        // somewhere else, and never sends ambient credentials or cookies.
        var handler = new SocketsHttpHandler
        {
            UseProxy = false,
            AllowAutoRedirect = false,
            UseCookies = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
        };

        if (address.UnixSocketPath is { } socketPath)
        {
            handler.ConnectCallback = async (_, cancellationToken) =>
            {
                var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
                try
                {
                    await socket.ConnectAsync(new UnixDomainSocketEndPoint(socketPath), cancellationToken);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch
                {
                    socket.Dispose();
                    throw;
                }
            };
        }

        return handler;
    }

    internal static SocketsHttpHandler CreateProbeHandler() => new()
    {
        UseProxy = false,
        AllowAutoRedirect = false,
        UseCookies = false,
        ConnectTimeout = ProbeTimeout,
    };

    private static MihomoControllerAddress ParseAddress(MihomoOptions options) =>
        MihomoControllerAddress.TryParse(options.Controller, out var address, out var error)
            ? address
            : throw new OptionsValidationException(MihomoOptions.SectionName, typeof(MihomoOptions), [error]);
}
