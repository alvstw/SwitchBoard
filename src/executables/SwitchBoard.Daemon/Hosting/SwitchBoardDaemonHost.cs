using System.Net;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Server.Kestrel.Transport.Sockets;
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
    private readonly LaunchdSocketActivator _activation = new();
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
            try
            {
                // SECURITY INVARIANT: PRES-UNPRIV-NO-EXEC
                if (ControlPeerAuthenticator.GetEffectiveUid() == 0)
                    return new SecurityViolationError("The daemon cannot run as root.");
                if (_options.ShowHelp || _options.HttpsPort is < 0 or > 65535 ||
                    _options.UseLaunchdSocketActivation && (_options.HttpsPort != DaemonOptions.ProductionPort ||
                        _options.OverrideCertificate is not null))
                    return new InvalidValueError("Invalid daemon options.");

                if (_options.UseLaunchdSocketActivation) _activation.Acquire(_options.LaunchdSocketName);
                var certificate = _options.OverrideCertificate ?? (_ownedCertificate =
                    X509Certificate2.CreateFromPemFile(_options.LeafCertificatePath, _options.LeafPrivateKeyPath));
                if (!certificate.HasPrivateKey) return new SecurityViolationError("HTTPS requires a private key.");

                _lease = new ControlSocketLease(_options);
                var initialized = await Runtime.InitializeAsync(cancellationToken);
                if (initialized.IsFailure) return initialized;
                _app = BuildApplication(certificate);
                await _app.StartAsync(cancellationToken);
                var port = _options.UseLaunchdSocketActivation ? DaemonOptions.ProductionPort : new Uri(_app.Urls.Single()).Port;
                _lease.Listen();
                var server = new ControlSocketServer(_lease, new ControlDispatcher(Runtime.Bus, _clock),
                    _options.AllowOwnUidOnControlSocket);
                _control = server.RunAsync(_stop.Token);
                BoundHttpsPort = port;
                return UnitResult.Success();
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
            catch (Exception)
            {
                return new UnavailableError("Could not start the daemon. Check the certificate, socket directory and listeners.");
            }
            finally
            {
                if (BoundHttpsPort == 0) await ShutdownAsync();
            }
        }
        finally { _lifecycle.Release(); }
    }

    private WebApplication BuildApplication(X509Certificate2 certificate)
    {
        // SECURITY INVARIANT: PRES-LISTENER-BOUNDS
        // Install NoTraceContext globally before host creation so neither inbound HTTPS nor outbound HTTP
        // accepts caller-chosen trace identities or injects trace/baggage headers.
        var noTrace = new NoTraceContext();
        System.Diagnostics.DistributedContextPropagator.Current = noTrace;

        // Empty configuration prevents inherited settings from adding listeners or enabling request logging.
        var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions { EnvironmentName = Environments.Production });
        builder.WebHost.UseKestrelCore();
        builder.Services.AddRoutingCore();
        builder.Services.AddSingleton<System.Diagnostics.DistributedContextPropagator>(noTrace);
        if (_options.UseLaunchdSocketActivation)
            builder.Services.Configure<SocketTransportOptions>(transport => transport.CreateBoundListenSocket = _activation.TakeListener);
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
            if (_options.UseLaunchdSocketActivation) _activation.Configure(server, certificate);
            else server.Listen(IPAddress.Loopback, _options.HttpsPort, listen => LaunchdSocketActivator.UseTls(listen, certificate));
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
                    _activation.Dispose();
                    _ownedCertificate?.Dispose();
                    _stop.Dispose();
                }
            }
        }
    }

    public ValueTask DisposeAsync() => new(StopAsync());
}
