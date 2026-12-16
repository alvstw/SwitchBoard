using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using SwitchBoard.Composition;
using SwitchBoard.Daemon.Http;
using SwitchBoard.Daemon.Ipc;
using SwitchBoard.Kernel;

namespace SwitchBoard.Daemon.Hosting;

/// <summary>Owns the runtime and both transports. A caller-supplied test certificate remains caller-owned.</summary>
public sealed class SwitchBoardDaemonHost : IAsyncDisposable
{
    private readonly DaemonOptions _options;
    private readonly TimeProvider _clock;
    private readonly SemaphoreSlim _lifecycle = new(1, 1);
    private readonly CancellationTokenSource _stop = new();
    private ControlSocketLease? _lease;
    private X509Certificate2? _ownedCertificate;
    private WebApplication? _app;
    private RefusalLog? _refusals;
    private Task _control = Task.CompletedTask;
    private bool _stopped;

    public SwitchBoardDaemonHost(DaemonOptions options, SwitchBoardRuntime? runtime = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        _options = options;
        _clock = options.Runtime.Clock ?? TimeProvider.System;
        Runtime = runtime ?? SwitchBoardRuntime.Create(options.Runtime);
    }

    public int BoundHttpsPort { get; private set; }
    public string ControlSocketPath => _options.ControlSocketPath;
    public SwitchBoardRuntime Runtime { get; }

    public async Task<UnitResult> StartAsync(CancellationToken cancellationToken = default)
    {
        await _lifecycle.WaitAsync(cancellationToken);
        try
        {
            if (_stopped) return new ConflictError("The daemon has already stopped.");
            if (_app is not null) return UnitResult.Success();
            var stage = "validate-options";
            try
            {
                // SECURITY INVARIANT: PRES-UNPRIV-NO-EXEC
                if (ControlPeerAuthenticator.GetEffectiveUid() == 0)
                    return new SecurityViolationError("The daemon cannot run as root.");
                if (_options.ShowHelp || _options.HttpsPort is < 0 or > 65535 ||
                    (_options.SandboxRoot is null && (_options.HttpsPort != DaemonOptions.ProductionPort ||
                        _options.OverrideCertificate is not null)) ||
                    (_options.BindDualLoopback && _options.HttpsPort == 0))
                    return new InvalidValueError("Invalid daemon options.");

                stage = "load-tls-certificate";
                var certificate = _options.OverrideCertificate ?? (_ownedCertificate =
                    X509Certificate2.CreateFromPemFile(_options.LeafCertificatePath, _options.LeafPrivateKeyPath));
                if (!certificate.HasPrivateKey) return new SecurityViolationError("HTTPS requires a private key.");

                stage = "bind-control-socket";
                _lease = new ControlSocketLease(_options);

                stage = "initialize-runtime";
                var initialized = await Runtime.InitializeAsync(cancellationToken);
                if (initialized.IsFailure) return initialized;

                stage = "build-https-server";
                _app = BuildApplication(certificate);

                stage = "start-https-server";
                await _app.StartAsync(cancellationToken);
                var port = _options.SandboxRoot is null
                    ? DaemonOptions.ProductionPort
                    : new Uri(_app.Urls.First()).Port;

                stage = "listen-control-socket";
                _lease.Listen();
                var server = new ControlSocketServer(_lease, new ControlDispatcher(Runtime.Bus, _clock),
                    _options.AllowOwnUidOnControlSocket);
                _control = server.RunAsync(_stop.Token);
                BoundHttpsPort = port;
                return UnitResult.Success();
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
            catch (Exception ex)
            {
                return new UnavailableError(FormatStartupFailure(stage, ex));
            }
            finally
            {
                if (BoundHttpsPort == 0) await ShutdownAsync();
            }
        }
        finally { _lifecycle.Release(); }
    }

    internal static string FormatStartupFailure(string stage, Exception exception)
    {
        // Only emit controlled messages from our own lease checks; never surface raw crypto, file, or OS
        // exception text that could carry paths or private material.
        var detail = exception switch
        {
            IOException io when stage is "bind-control-socket" => io.Message,
            SocketException socket => $"SocketException: {socket.SocketErrorCode}",
            _ => exception.GetType().Name,
        };
        return $"Could not start the daemon at stage '{stage}' ({detail}).";
    }

    private WebApplication BuildApplication(X509Certificate2 certificate)
    {
        // SECURITY INVARIANT: PRES-LISTENER-BOUNDS
        // Install NoTraceContext globally before host creation so neither inbound HTTPS nor outbound HTTP
        // accepts caller-chosen trace identities or injects trace/baggage headers.
        var noTrace = new NoTraceContext();
        System.Diagnostics.DistributedContextPropagator.Current = noTrace;

        // SECURITY INVARIANT: INV-LAUNCHD-LOOPBACK-ONLY
        // Empty configuration prevents ASPNETCORE_URLS or inherited settings from adding listeners.
        // Production binds strictly to 127.0.0.1:7780 and [::1]:7780 with TLS 1.2/1.3 only.
        var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions { EnvironmentName = Environments.Production });
        builder.WebHost.UseKestrelCore();
        builder.Services.AddRoutingCore();
        builder.Services.AddSingleton<System.Diagnostics.DistributedContextPropagator>(noTrace);
        builder.WebHost.ConfigureKestrel(server =>
        {
            server.AddServerHeader = false;
            server.Limits.MaxConcurrentConnections = 128;
            server.Limits.MaxConcurrentUpgradedConnections = 0;
            server.Limits.MaxRequestHeaderCount = 64;
            server.Limits.MaxRequestHeadersTotalSize = 16 * 1024;
            server.Limits.MaxRequestBodySize = SecurityMiddleware.SmallBodyLimit;
            server.Limits.RequestHeadersTimeout = TimeSpan.FromSeconds(5);
            server.Limits.KeepAliveTimeout = TimeSpan.FromSeconds(30);
            server.Limits.Http2.MaxStreamsPerConnection = 32;
            server.Listen(IPAddress.Loopback, _options.HttpsPort, listen => UseTls(listen, certificate));
            if (_options.SandboxRoot is null || _options.BindDualLoopback)
            {
                server.Listen(IPAddress.IPv6Loopback, _options.HttpsPort, listen => UseTls(listen, certificate));
            }
        });

        var app = builder.Build();
        app.UseRouting();
        _refusals = new RefusalLog(_clock);
        var security = new SecurityMiddleware(Runtime, _options.SandboxRoot is not null,
            DashboardStaticAssets.Create(_options), _refusals);
        app.Use(security.InvokeAsync);
        new DaemonHttpEndpoints(app, Runtime, _clock, security).Map();
        return app;
    }

    private static void UseTls(ListenOptions listen, X509Certificate2 certificate) =>
        listen.UseHttps(certificate, options => options.SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13);

    internal async Task WaitForShutdownAsync(CancellationToken cancellationToken)
    {
        using var signal = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _app!.Lifetime.ApplicationStopping);
        try { await _control.WaitAsync(signal.Token); }
        catch (OperationCanceledException) when (signal.IsCancellationRequested) { }
    }

    public async Task StopAsync(CancellationToken cancellationToken = default)
    {
        await _lifecycle.WaitAsync(cancellationToken);
        try { await ShutdownAsync(); }
        finally { _lifecycle.Release(); }
    }

    private async Task ShutdownAsync()
    {
        if (_stopped) return;
        _stopped = true;
        BoundHttpsPort = 0;
        try
        {
            await _stop.CancelAsync();
            if (_app is not null) await _app.StopAsync();
        }
        finally
        {
            try
            {
                if (_app is not null) await _app.DisposeAsync();
                _refusals?.Dispose();
                _refusals = null;
                await _control;
            }
            finally
            {
                try { await Runtime.DisposeAsync(); }
                finally
                {
                    _lease?.Dispose();
                    _ownedCertificate?.Dispose();
                    _stop.Dispose();
                }
            }
        }
    }

    public ValueTask DisposeAsync() => new(StopAsync());
}
