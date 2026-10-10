using System.Net.Http.Headers;
using System.Net.Sockets;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using SwitchBoard.Domain.Engine;
using SwitchBoard.Domain.Routing;

namespace SwitchBoard.Engine.Mihomo;

public static class MihomoServiceCollectionExtensions
{
    // The proxy listing carries per-member delay history, so it is much larger than the fields SwitchBoard reads.
    private const long MaxResponseBytes = 16 * 1024 * 1024;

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

        services
            .AddHttpClient<MihomoApiClient>((provider, client) =>
            {
                var options = provider.GetRequiredService<IOptions<MihomoOptions>>().Value;
                client.BaseAddress = ParseAddress(options).BaseAddress;
                client.Timeout = TimeSpan.FromSeconds(options.TimeoutSeconds);
                client.MaxResponseContentBufferSize = MaxResponseBytes;
                if (!string.IsNullOrEmpty(options.Secret))
                {
                    client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", options.Secret);
                }
            })
            .ConfigurePrimaryHttpMessageHandler(provider =>
                CreateHandler(ParseAddress(provider.GetRequiredService<IOptions<MihomoOptions>>().Value)));

        // The exposure probe has its own client: it must present no secret, and it gives up quickly, because a
        // port nobody listens on is the answer it hopes for.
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
