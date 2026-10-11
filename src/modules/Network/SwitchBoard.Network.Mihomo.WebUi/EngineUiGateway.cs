using CSharpFunctionalExtensions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Internal.Engine;
using Yarp.ReverseProxy.Forwarder;

namespace SwitchBoard.Network.Mihomo.WebUi;

/// <summary>
/// The gateway to the engine's web UI. While it is closed nothing listens at all. Opening it starts a
/// listener on loopback that relays the engine controller's protocol under the rules of
/// <see cref="EngineUiRequestGate"/>; closing it, or the grant running out, stops the listener again.
/// </summary>
// SECURITY INVARIANT: the engine itself never listens for a browser. This gateway is the only way to the
// engine UI, so whether the engine UI is reachable is decided here, at runtime, by an audited command, and it is
// off whenever nobody has asked for it.
internal sealed class EngineUiGateway(
    IOptions<EngineUiOptions> options,
    MihomoControllerConnection engine,
    TimeProvider timeProvider,
    ILoggerFactory loggerFactory) : IEngineUiGateway, IAsyncDisposable
{
    /// <summary>The policy that lets no page frame this one. It restricts nothing else about a page.</summary>
    internal const string FrameAncestorsNone = "frame-ancestors 'none'";

    private static readonly ForwarderRequestConfig RelayConfig = new() { ActivityTimeout = TimeSpan.FromMinutes(2) };

    private readonly ILogger _logger = loggerFactory.CreateLogger<EngineUiGateway>();
    private readonly SemaphoreSlim _gate = new(1, 1);
    private Listener? _current;
    private int _disposed;

    private string Address => $"http://127.0.0.1:{options.Value.Port}";

    public EngineUiStatus GetStatus() =>
        Volatile.Read(ref _current) is { } current && current.Access.IsOpenAt(timeProvider.GetUtcNow())
            ? new EngineUiStatus(EngineUiState.Open, Address, current.Access.ExpiresAt)
            : EngineUiStatus.Closed;

    public async Task<Result<EngineUiStatus, Error>> OpenAsync(EngineUiAccess access, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(access);

        if (!options.Value.Enabled)
        {
            return new EngineUiUnavailableError("This daemon is not configured to offer the engine UI.");
        }

        await _gate.WaitAsync(cancellationToken);
        try
        {
            // Opening again replaces the grant, and with it the secret.
            await StopAsync();

            var listener = new Listener(access, BuildApplication(access));
            try
            {
                await listener.Application.StartAsync(cancellationToken);
            }
            catch (IOException)
            {
                await listener.DisposeAsync();
                return new EngineUiUnavailableError($"The engine UI port {options.Value.Port} is in use by something else.");
            }

            var remaining = access.ExpiresAt - timeProvider.GetUtcNow();
            listener.Expiry = timeProvider.CreateTimer(
                _ => _ = ExpireAsync(listener),
                state: null,
                remaining > TimeSpan.Zero ? remaining : TimeSpan.Zero,
                Timeout.InfiniteTimeSpan);

            Volatile.Write(ref _current, listener);
            return GetStatus();
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<EngineUiStatus> CloseAsync(CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            await StopAsync();
            return EngineUiStatus.Closed;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async ValueTask DisposeAsync()
    {
        // The container holds this gateway under two service types and disposes it once for each.
        if (Interlocked.Exchange(ref _disposed, 1) == 1)
        {
            return;
        }

        await CloseAsync(CancellationToken.None);
        _gate.Dispose();
    }

    private async Task ExpireAsync(Listener expired)
    {
        await _gate.WaitAsync();
        try
        {
            // A later grant may already have replaced this one; only the grant that ran out is closed.
            if (ReferenceEquals(Volatile.Read(ref _current), expired))
            {
                await StopAsync();
                _logger.LogInformation("The engine UI gateway closed because its time ran out.");
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task StopAsync()
    {
        if (Interlocked.Exchange(ref _current, null) is { } listener)
        {
            await listener.DisposeAsync();
        }
    }

    private WebApplication BuildApplication(EngineUiAccess access)
    {
        var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions());
        builder.WebHost.UseKestrelCore().ConfigureKestrel(kestrel =>
        {
            kestrel.AddServerHeader = false;
            EngineUiListenerLimits.Apply(kestrel.Limits);

            // SECURITY INVARIANT: like the API, the gateway listens on loopback only, and no setting widens that.
            kestrel.ListenLocalhost(options.Value.Port);
        });

        builder.Services.AddLogging();
        builder.Services.Replace(ServiceDescriptor.Singleton(loggerFactory));
        builder.Services.AddHttpForwarder();

        var application = builder.Build();
        var forwarder = application.Services.GetRequiredService<IHttpForwarder>();
        var invoker = new HttpMessageInvoker(engine.CreateHandler());
        var transformer = new EngineUiRelayTransformer(engine.Secret);
        application.Lifetime.ApplicationStopped.Register(invoker.Dispose);

        application.Run(context => RelayAsync(context, access, forwarder, invoker, transformer));
        return application;
    }

    private async Task RelayAsync(
        HttpContext context,
        EngineUiAccess access,
        IHttpForwarder forwarder,
        HttpMessageInvoker invoker,
        EngineUiRelayTransformer transformer)
    {
        var request = context.Request;

        // Whatever is answered, a refusal, the engine's answer, or the engine UI's own page, is answered with this.
        context.Response.OnStarting(ForbidFraming, context.Response);

        var verdict = EngineUiRequestGate.Decide(
            access,
            timeProvider.GetUtcNow(),
            request.Method,
            request.Path.Value ?? "/",
            request.Host.Host,
            request.Headers.Authorization.ToString(),
            request.Query["token"].ToString() is { Length: > 0 } token ? token : null,
            isUpgrade: request.Headers.Upgrade.Count > 0);

        if (verdict == EngineUiVerdict.ForwardIfSettingsChangeIsAllowed)
        {
            // SECURITY INVARIANT: the body is read once, into memory, and decided on there. What the engine is
            // then sent is that memory, in place of the request's own stream, so nothing can arrive after the
            // check that was not checked.
            var change = await EngineUiSettingsChange.ReadAsync(request.Body, request.ContentLength, context.RequestAborted);
            if (change.TryGetValue(out var allowed))
            {
                request.Body = allowed.OpenBody();
                request.ContentLength = allowed.Length;
                verdict = EngineUiVerdict.Forward;
            }
            else
            {
                verdict = EngineUiVerdict.Forbidden;
            }
        }

        if (verdict != EngineUiVerdict.Forward)
        {
            // The body mirrors the engine's own error shape, so the engine UI shows the right prompt.
            var (status, message) = verdict switch
            {
                EngineUiVerdict.BadHost => (StatusCodes.Status400BadRequest, "Bad Request"),
                EngineUiVerdict.Unauthorized => (StatusCodes.Status401Unauthorized, "Unauthorized"),
                _ => (StatusCodes.Status403Forbidden, "SwitchBoard does not relay this request to the engine."),
            };

            context.Response.StatusCode = status;
            await context.Response.WriteAsJsonAsync(new EngineUiRefusal(message), context.RequestAborted);
            return;
        }

        var error = await forwarder.SendAsync(context, engine.BaseAddress.ToString(), invoker, RelayConfig, transformer);
        if (error != ForwarderError.None && !context.Response.HasStarted)
        {
            context.Response.StatusCode = StatusCodes.Status502BadGateway;
        }
    }

    // SECURITY INVARIANT: no other page can show the engine UI inside itself. Framed, it could be laid under
    // something else and a person made to click through to it, and it steers a root process. Both headers say
    // the same: the older one for a browser that does not read the newer. They are set as the answer starts, so
    // that nothing the engine sent stands in their place.
    private static Task ForbidFraming(object response)
    {
        var headers = ((HttpResponse)response).Headers;
        headers.XFrameOptions = "DENY";

        // Beside any policy the engine sent for its page, never in place of one: a browser keeps to all of them.
        headers.ContentSecurityPolicy = StringValues.Concat(headers.ContentSecurityPolicy, FrameAncestorsNone);
        return Task.CompletedTask;
    }

    private sealed record EngineUiRefusal(string Message);

    private sealed class Listener(EngineUiAccess access, WebApplication application) : IAsyncDisposable
    {
        public EngineUiAccess Access { get; } = access;

        public WebApplication Application { get; } = application;

        public ITimer? Expiry { get; set; }

        public async ValueTask DisposeAsync()
        {
            if (Expiry is not null)
            {
                await Expiry.DisposeAsync();
            }

            await Application.StopAsync(TimeSpan.FromSeconds(2));
            await Application.DisposeAsync();
        }
    }
}
