using System.Globalization;
using System.Text.Json.Serialization;
using FastEndpoints;
using FastEndpoints.Swagger;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.Options;
using NSwag;
using Scalar.AspNetCore;
using Serilog;
using Serilog.Events;
using SwitchBoard.Application;
using SwitchBoard.Daemon.Hosting;
using SwitchBoard.Daemon.Security;
using SwitchBoard.Engine.Mihomo;
using SwitchBoard.Engine.Mihomo.WebUi;
using SwitchBoard.Persistence;
using SwitchBoard.Persistence.Storage;

// SECURITY INVARIANT: the daemon is the unprivileged side of the boundary. It parses HTTP and JSON from other
// processes, so it must never hold root; the engine's privileges stay with the engine. Started as root, it exits.
if (Environment.IsPrivilegedProcess)
{
    Console.Error.WriteLine("SwitchBoard.Daemon must not run as root. Start it as the operator account.");
    return 1;
}

var builder = WebApplication.CreateBuilder(args);

builder.Services
    .AddOptions<DaemonOptions>()
    .BindConfiguration(DaemonOptions.SectionName)
    .ValidateDataAnnotations()
    .ValidateOnStart();
builder.Services.AddOptions<StorageOptions>().BindConfiguration(StorageOptions.SectionName);

builder.WebHost.ConfigureKestrel((context, kestrel) =>
{
    var port = context.Configuration.GetValue(
        $"{DaemonOptions.SectionName}:{nameof(DaemonOptions.Port)}",
        DaemonOptions.DefaultPort);

    kestrel.AddServerHeader = false;
    kestrel.Limits.MaxRequestBodySize = DaemonOptions.MaxRequestBodyBytes;

    // SECURITY INVARIANT: the API listens on loopback only, and no setting widens that. Reaching it from another
    // machine must be a deliberate change to this line, not a configuration slip.
    kestrel.ListenLocalhost(port);
});

builder.Services.AddSerilog((services, logger) =>
{
    var options = services.GetRequiredService<IOptions<DaemonOptions>>().Value;
    logger
        .MinimumLevel.Is(options.LogLevel)
        .MinimumLevel.Override("Microsoft.AspNetCore", LogEventLevel.Warning)
        .MinimumLevel.Override("Microsoft.EntityFrameworkCore", LogEventLevel.Warning)
        .MinimumLevel.Override("System.Net.Http.HttpClient", LogEventLevel.Warning)
        .Enrich.FromLogContext()
        .WriteTo.Console(
            outputTemplate: "[{UtcTimestamp:yyyy-MM-dd HH:mm:ss.fff}Z {Level:u3}] {SourceContext}: {Message:lj}{NewLine}{Exception}",
            formatProvider: CultureInfo.InvariantCulture);
});

builder.Services.AddSwitchBoardApplication();
builder.Services.AddSwitchBoardPersistence();
builder.Services.AddMihomoEngine();
builder.Services.AddHostedService<DatabaseInitializer>();
builder.Services.AddHostedService<ControllerExposureReporter>();

// The gateway to the engine's web UI. It replaces the always-closed gateway the application registers,
// and it listens for nobody until it is opened through the API.
builder.Services.AddMihomoEngineUiGateway();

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
    .SwaggerDocument(options =>
    {
        options.EnableJWTBearerAuth = false;
        options.DocumentSettings = settings =>
        {
            settings.DocumentName = "v1";
            settings.Title = "SwitchBoard API";
            settings.Version = "v1";
            settings.Description = "Guarded control surface for the local proxy engine.";
            settings.AddAuth(AccessTokenAuthentication.Scheme, new OpenApiSecurityScheme
            {
                Type = OpenApiSecuritySchemeType.Http,
                Scheme = "bearer",
                Description = "A SwitchBoard access token issued with `switchboard token issue`.",
            });
        };
    });

var app = builder.Build();

app.UseExceptionHandler();

if (app.Environment.IsDevelopment())
{
    // Served ahead of authorization so the reference UI can load the document; development only.
    app.UseOpenApi(options => options.Path = "/openapi/{documentName}.json");
}

app.UseAuthentication();
app.UseAuthorization();
app.UseFastEndpoints(config =>
{
    config.Security.PermissionsClaimType = PermissionClaims.Type;
    config.Serializer.Options.Converters.Add(new JsonStringEnumConverter());
    config.Errors.UseProblemDetails();
});

if (app.Environment.IsDevelopment())
{
    app.MapScalarApiReference("/scalar", options => options.WithTitle("SwitchBoard API Reference")).AllowAnonymous();
}

await app.RunAsync();
return 0;

public partial class Program;
