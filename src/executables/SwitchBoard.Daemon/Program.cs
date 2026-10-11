using System.Globalization;
using System.Text.Json.Serialization;
using FastEndpoints;
using FastEndpoints.OpenApi;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Options;
using Microsoft.OpenApi;
using Scalar.AspNetCore;
using Serilog;
using Serilog.Core;
using Serilog.Events;
using SwitchBoard.Composition;
using SwitchBoard.Daemon.Hosting;
using SwitchBoard.Daemon.Security;
using SwitchBoard.Network.Mihomo.WebUi;
using SwitchBoard.Platform.Abstractions.Storage;

// SECURITY INVARIANT: the daemon is the unprivileged side of the boundary. It parses HTTP and JSON from other
// processes, so it must never hold root; the engine's privileges stay with the engine. Started as root, it exits.
if (Environment.IsPrivilegedProcess)
{
    Console.Error.WriteLine("SwitchBoard.Daemon must not run as root. Start it as the operator account.");
    return 1;
}

// A setting the daemon cannot run with, or an identity it will not serve with, ends it in plain words and
// with a status, and not as a crash for the system to write a report about each time launchd starts it again.
// It is caught here, at the very end, and not around the host: whatever starts the daemon inside its own
// process, a test for one, has to see the refusal itself.
AppDomain.CurrentDomain.UnhandledException += (_, unhandled) =>
{
    if (unhandled.ExceptionObject is OptionsValidationException invalid)
    {
        Console.Error.WriteLine(string.Join(Environment.NewLine, invalid.Failures));
        Environment.Exit(1);
    }
};

// Before the host exists, because the host keeps whichever propagator is current when it is built.
NoTraceContextPropagator.Install();

var builder = WebApplication.CreateBuilder(args);

builder.Services
    .AddOptions<DaemonOptions>()
    .BindConfiguration(DaemonOptions.SectionName)
    .ValidateDataAnnotations()
    .ValidateOnStart();
builder.Services.AddOptions<StorageOptions>().BindConfiguration(StorageOptions.SectionName);

// How much the store keeps. The daemon is the program that trims, so it is the one that reads these; the
// platform holds them to their ranges, and a daemon that was given one outside its range does not start.
builder.Services.AddOptions<RetentionOptions>().BindConfiguration(RetentionOptions.SectionName);

builder.Services.AddOptions<TransportOptions>().BindConfiguration(TransportOptions.SectionName);

builder.WebHost.ConfigureKestrel(kestrel =>
{
    kestrel.AddServerHeader = false;
    ApiListenerLimits.Apply(kestrel.Limits);
});

// Where the API listens and with what identity: TLS on loopback, and nowhere else. It is decided when the
// server starts, after the limits above.
builder.Services.AddSingleton<IConfigureOptions<KestrelServerOptions>, ApiListenerSetup>();

builder.Services.AddSerilog((services, logger) =>
{
    var options = services.GetRequiredService<IOptions<DaemonOptions>>().Value;
    logger
        .MinimumLevel.Is(options.LogLevel)
        .MinimumLevel.Override("Microsoft.AspNetCore", LogEventLevel.Warning)

        // SECURITY INVARIANT: the server's warning for each connection it turns away at a listener's limit is
        // not written. Opening connections costs a caller nothing, and the log is a file nothing shortens.
        // They are counted by TurnedAwayConnections and said in summary.
        .MinimumLevel.Override("Microsoft.AspNetCore.Server.Kestrel.Connections", LogEventLevel.Error)
        .MinimumLevel.Override("Microsoft.EntityFrameworkCore", LogEventLevel.Warning)
        .MinimumLevel.Override("System.Net.Http.HttpClient", LogEventLevel.Warning)
        .Enrich.FromLogContext();

    // An installed daemon keeps its own log: rolled at a size, a fixed number of files, none older than a
    // number of days, so that it has a cap. What the program's output receives is then only what is said
    // before there is a log. Run from source, with no directory named, the log goes to that output.
    const string line = "[{UtcTimestamp:yyyy-MM-dd HH:mm:ss.fff}Z {Level:u3}] {SourceContext}: {Message:lj}{NewLine}{Exception}";
    if (string.IsNullOrWhiteSpace(options.LogDirectory))
    {
        logger.WriteTo.Console(outputTemplate: line, formatProvider: CultureInfo.InvariantCulture);
    }
    else
    {
        logger.WriteTo.File(
            Path.Combine(options.LogDirectory, DaemonOptions.LogFileName),
            outputTemplate: line,
            formatProvider: CultureInfo.InvariantCulture,
            fileSizeLimitBytes: options.LogFileMegabytes * 1024L * 1024L,
            rollOnFileSizeLimit: true,
            retainedFileCountLimit: options.LogFiles,
            retainedFileTimeLimit: TimeSpan.FromDays(options.LogDays),
            buffered: true,
            flushToDiskInterval: DaemonOptions.LogWrittenEvery);
    }

    // Nothing of ours registers a sink. The tests do, to read the log this configuration really writes.
    foreach (var sink in services.GetServices<ILogEventSink>())
    {
        logger.WriteTo.Sink(sink);
    }
});

builder.Services.AddSwitchBoard();
builder.Services.AddHostedService<DatabaseInitializer>();
builder.Services.AddHostedService<StoreTrimmerHost>();
builder.Services.AddHostedService<ControllerExposureReporter>();
builder.Services.AddHostedService<NetworkMonitorHost>();
builder.Services.AddHostedService<PostureReaderHost>();
builder.Services.AddHostedService<RouteReaderHost>();

// The gateway to the engine's web UI. It replaces the always-closed gateway the network module registers,
// and it listens for nobody until it is opened through the API.
builder.Services.AddMihomoEngineUiGateway();

// What is refused, a request for want of a token or a permission and a connection for want of room, is counted
// here and said in summary.
builder.Services.AddSingleton<RefusalLog>();
builder.Services.AddHostedService<TurnedAwayConnections>();

builder.Services
    .AddAuthentication(AccessTokenAuthentication.Scheme)
    .AddScheme<AuthenticationSchemeOptions, AccessTokenAuthenticationHandler>(AccessTokenAuthentication.Scheme, null);

// SECURITY INVARIANT: authorization is deny-by-default. Anything that is not explicitly anonymous needs an
// authenticated caller, including routes added outside FastEndpoints.
builder.Services
    .AddAuthorizationBuilder()
    .SetFallbackPolicy(new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());

// Failures the model defines come back from the bus as results and are mapped to problem responses by the
// endpoints. Only an unexpected exception reaches this handler, and it answers with a bare 500.
builder.Services.AddProblemDetails();

// Typed results are written with ASP.NET Core's own JSON options, so enums are named there as well.
builder.Services.ConfigureHttpJsonOptions(options =>
    options.SerializerOptions.Converters.Add(new JsonStringEnumConverter()));

builder.Services
    .AddFastEndpoints()
    .OpenApiDocument(options =>
    {
        options.DocumentName = "v1";
        options.Title = "SwitchBoard API";
        options.Version = "v1";
        options.EnableJWTBearerAuth = false;
        options.ConfigureOpenApi = openApi =>
        {
            openApi.AddDocumentTransformer((document, _, _) =>
            {
                document.Info.Description = "Guarded control surface for the local proxy engine.";
                document.Components ??= new OpenApiComponents();
                document.Components.SecuritySchemes ??= new Dictionary<string, IOpenApiSecurityScheme>();
                document.Components.SecuritySchemes[AccessTokenAuthentication.Scheme] = new OpenApiSecurityScheme
                {
                    Type = SecuritySchemeType.Http,
                    Scheme = "bearer",
                    Description = "A SwitchBoard access token issued with `switchboard platform access token issue`.",
                };
                return Task.CompletedTask;
            });

            // Every endpoint that is not open says so in the description: it needs the token.
            openApi.AddOperationTransformer((operation, context, _) =>
            {
                if (!context.Description.ActionDescriptor.EndpointMetadata.OfType<IAllowAnonymous>().Any())
                {
                    operation.Security ??= [];
                    operation.Security.Add(new OpenApiSecurityRequirement
                    {
                        [new OpenApiSecuritySchemeReference(AccessTokenAuthentication.Scheme, context.Document)] = [],
                    });
                }

                return Task.CompletedTask;
            });
        };
    });

var app = builder.Build();

app.UseExceptionHandler();

app.UseAuthentication();
app.UseAuthorization();
app.UseFastEndpoints(config =>
{
    config.Security.PermissionsClaimType = PermissionClaims.Type;
    config.Serializer.Options.Converters.Add(new JsonStringEnumConverter());

    // SECURITY INVARIANT: a body that names a property twice is refused. Read leniently, the last one wins,
    // and a request then says one thing to whoever reads its beginning and another to the daemon.
    config.Serializer.Options.AllowDuplicateProperties = false;
    config.Errors.UseProblemDetails();
});

if (app.Environment.IsDevelopment())
{
    // The description and the page that shows it: development only, and open so the page can load the document.
    app.MapOpenApi("/openapi/{documentName}.json").AllowAnonymous();
    app.MapScalarApiReference("/scalar", options => options.WithTitle("SwitchBoard API Reference")).AllowAnonymous();
}

await app.RunAsync();
return 0;

public partial class Program;
