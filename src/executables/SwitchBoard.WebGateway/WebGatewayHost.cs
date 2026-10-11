using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.FileProviders.Physical;
using Microsoft.Extensions.Options;
using SwitchBoard.WebGateway.Logging;

namespace SwitchBoard.WebGateway;

/// <summary>
/// The dashboard's home on an installed system: one unprivileged process that serves the dashboard's files and
/// is the browser's gateway to the daemon. It keeps both off the daemon, which serves nothing to anybody without
/// a token, and it gives the browser a single origin, so no cross-origin rule exists anywhere.
/// </summary>
public static class WebGatewayHost
{
    // The one name the dashboard is opened by. It is SwitchBoard's own, and a name under localhost is loopback.
    private const string OwnName = SwitchBoard.Transport.CertificateScope.DashboardName;

    /// <summary>The name the server logs under when it turns a connection away.</summary>
    internal const string TurnedAwayConnectionsLog = "Microsoft.AspNetCore.Server.Kestrel.Connections";

    // SECURITY INVARIANT: the dashboard may load and call only its own origin. Nothing inline runs, nothing can
    // frame it, and nothing it shows can send a form or a request anywhere else.
    internal const string ContentSecurityPolicy =
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; " +
        "base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

    public static WebApplication Build(string[] args, Action<WebApplicationBuilder>? configure = null)
    {
        // Before the host exists, because the host keeps whichever propagator is current when it is built.
        NoTraceContextPropagator.Install();

        var builder = WebApplication.CreateBuilder(args);
        configure?.Invoke(builder);

        // SECURITY INVARIANT: requests addressed to any other host name are refused, and no setting widens that.
        // It is what stops a web page elsewhere from reaching this port under a name of its own, and the name
        // is the one the dashboard's certificate answers to.
        builder.Configuration["AllowedHosts"] = OwnName;

        builder.Services.AddSingleton<IValidateOptions<WebGatewayOptions>, WebGatewayOptionsValidator>();
        builder.Services
            .AddOptions<WebGatewayOptions>()
            .BindConfiguration(WebGatewayOptions.SectionName)
            .Validate(options => options.Port != options.DaemonPort, "The gateway cannot listen on the daemon's own port.")
            .Validate(
                options => File.Exists(Path.Combine(options.ResolveDashboardDirectory(), "index.html")),
                "The dashboard was not found. Build it (npm run build in dashboard/) and name its directory with Web:DashboardDirectory.")
            .Validate(
                options => options.ReadDaemonPin() is not null,
                "The daemon's certificate was not found, or cannot be read as one. Name it with Web:DaemonCertificate: the gateway passes a call on only to the daemon it can tell from anything else on that port.")
            .ValidateOnStart();
        builder.Services.AddOptions<GatewayTransportOptions>().BindConfiguration(GatewayTransportOptions.SectionName);
        builder.Services.TryAddSingleton(TimeProvider.System);

        // SECURITY INVARIANT: the server's warning for each connection it turns away at the listener's limit is
        // not written. Opening connections costs a caller nothing, and the log is a file nothing shortens. This
        // is in code, where no settings file can leave it out.
        builder.Logging.AddFilter(TurnedAwayConnectionsLog, LogLevel.Error);

        // An installed gateway keeps its own log: rolled at a size, a fixed number of files, none older than
        // a number of days, so that it has a cap. What the program's output receives is then only what is said
        // before there is a log. Run from source, with no directory named, the log goes to that output.
        builder.Logging.ClearProviders();
        if (string.IsNullOrWhiteSpace(builder.Configuration[$"{WebGatewayOptions.SectionName}:{nameof(WebGatewayOptions.LogDirectory)}"]))
        {
            builder.Logging.AddSimpleConsole(console =>
            {
                console.SingleLine = true;
                console.UseUtcTimestamp = true;
                console.TimestampFormat = "[yyyy-MM-dd HH:mm:ss.fff'Z'] ";
            });
        }
        else
        {
            // Made by the container, so that it is the container that lets go of it when the gateway stops:
            // what was still waiting to be written is written then.
            builder.Services.AddSingleton<ILoggerProvider>(services =>
            {
                var kept = services.GetRequiredService<IOptions<WebGatewayOptions>>().Value;
                return new RollingLogProvider(
                    kept.LogDirectory!,
                    WebGatewayOptions.LogName,
                    LogLimits.Of(kept.LogFileMegabytes, kept.LogFiles, kept.LogDays),
                    services.GetRequiredService<TimeProvider>());
            });
        }

        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            kestrel.AddServerHeader = false;
            GatewayListenerLimits.Apply(kestrel.Limits);
        });

        // Where the gateway listens and with what identity: TLS on loopback, and nowhere else. It is decided
        // when the server starts, after the limits above.
        builder.Services.AddSingleton<IConfigureOptions<Microsoft.AspNetCore.Server.Kestrel.Core.KestrelServerOptions>, GatewayListenerSetup>();

        // The one thing the gateway writes as JSON is its own refusal. Its shape is described when the program
        // is built: a natively compiled program that had to find it out while running answered 500 in its place.
        builder.Services.ConfigureHttpJsonOptions(json => json.SerializerOptions.TypeInfoResolverChain.Insert(0, GatewayJson.Default));

        builder.Services.AddHttpForwarder();
        builder.Services.AddSingleton<DaemonRelay>();

        var app = builder.Build();
        var dashboard = new PhysicalFileProvider(app.Services.GetRequiredService<IOptions<WebGatewayOptions>>().Value.ResolveDashboardDirectory(), ExclusionFilters.Sensitive);
        app.Lifetime.ApplicationStopped.Register(dashboard.Dispose);

        app.Use(async (context, next) =>
        {
            var headers = context.Response.Headers;
            headers.ContentSecurityPolicy = ContentSecurityPolicy;
            headers.XContentTypeOptions = "nosniff";
            headers.XFrameOptions = "DENY";
            headers["Referrer-Policy"] = "no-referrer";
            headers["Cross-Origin-Opener-Policy"] = "same-origin";
            headers["Cross-Origin-Resource-Policy"] = "same-origin";

            var request = context.Request;
            var verdict = GatewayRequestGate.Decide(
                request.Method,
                request.Path,
                request.Scheme,
                request.Host.Value ?? string.Empty,
                request.Headers.Origin,
                request.Headers["Sec-Fetch-Site"],
                request.ContentLength,
                chunked: request.Headers.TransferEncoding.Count > 0);

            switch (verdict)
            {
                case GatewayVerdict.Api:
                    await context.RequestServices.GetRequiredService<DaemonRelay>().ForwardAsync(context);
                    break;
                case GatewayVerdict.Asset:
                    await next(context);
                    break;
                default:
                    context.Response.StatusCode = verdict switch
                    {
                        GatewayVerdict.CrossOrigin => StatusCodes.Status403Forbidden,
                        GatewayVerdict.BodyRefused => request.ContentLength is null ? StatusCodes.Status411LengthRequired : StatusCodes.Status413PayloadTooLarge,
                        _ => StatusCodes.Status405MethodNotAllowed,
                    };
                    break;
            }
        });

        // Only files that are really in the dashboard's directory are served, never a listing, never a file whose
        // name starts with a dot, and never anything of a type the server does not know.
        app.UseDefaultFiles(new DefaultFilesOptions { FileProvider = dashboard, DefaultFileNames = ["index.html"] });
        app.UseStaticFiles(new StaticFileOptions
        {
            FileProvider = dashboard,
            ServeUnknownFileTypes = false,
            OnPrepareResponse = served =>
            {
                // Built files carry a hash of their content in their name and never change; the page that names
                // them is asked for again every time.
                var hashed = served.Context.Request.Path.StartsWithSegments("/assets", StringComparison.Ordinal);
                served.Context.Response.Headers.CacheControl = hashed ? "public, max-age=31536000, immutable" : "no-cache";
            },
        });

        return app;
    }
}
