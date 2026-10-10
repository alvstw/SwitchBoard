using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.FileProviders.Physical;
using Microsoft.Extensions.Options;

namespace SwitchBoard.WebGateway;

/// <summary>
/// The dashboard's home on an installed system: one unprivileged process that serves the dashboard's files and
/// is the browser's gateway to the daemon. It keeps both off the daemon, which serves nothing to anybody without
/// a token, and it gives the browser a single origin, so no cross-origin rule exists anywhere.
/// </summary>
public static class WebGatewayHost
{
    private const string LoopbackNames = "localhost;127.0.0.1;[::1]";

    // SECURITY INVARIANT: the dashboard may load and call only its own origin. Nothing inline runs, nothing can
    // frame it, and nothing it shows can send a form or a request anywhere else.
    internal const string ContentSecurityPolicy =
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; " +
        "base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

    public static WebApplication Build(string[] args, Action<WebApplicationBuilder>? configure = null)
    {
        var builder = WebApplication.CreateBuilder(args);
        configure?.Invoke(builder);

        // SECURITY INVARIANT: requests addressed to any other host name are refused, and no setting widens that.
        // It is what stops a web page elsewhere from reaching this port under a name of its own.
        builder.Configuration["AllowedHosts"] = LoopbackNames;

        builder.Services
            .AddOptions<WebGatewayOptions>()
            .BindConfiguration(WebGatewayOptions.SectionName)
            .ValidateDataAnnotations()
            .Validate(options => options.Port != options.DaemonPort, "The gateway cannot listen on the daemon's own port.")
            .Validate(
                options => File.Exists(Path.Combine(options.ResolveDashboardDirectory(), "index.html")),
                "The dashboard was not found. Build it (npm run build in dashboard/) and name its directory with Web:DashboardDirectory.")
            .ValidateOnStart();

        builder.Logging.ClearProviders();
        builder.Logging.AddSimpleConsole(console =>
        {
            console.SingleLine = true;
            console.UseUtcTimestamp = true;
            console.TimestampFormat = "[yyyy-MM-dd HH:mm:ss.fff'Z'] ";
        });

        builder.WebHost.ConfigureKestrel((context, kestrel) =>
        {
            var port = context.Configuration.GetValue($"{WebGatewayOptions.SectionName}:{nameof(WebGatewayOptions.Port)}", WebGatewayOptions.DefaultPort);

            kestrel.AddServerHeader = false;
            kestrel.Limits.MaxRequestBodySize = WebGatewayOptions.MaxRequestBodyBytes;

            // SECURITY INVARIANT: the gateway listens on loopback only, and no setting widens that. It is a way
            // to the control surface of a root process.
            kestrel.ListenLocalhost(port);
        });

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
