using System.CommandLine;
using CSharpFunctionalExtensions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using SwitchBoard.Application;
using SwitchBoard.Application.Contracts.Audit;
using SwitchBoard.Domain.Shared.Audit;
using SwitchBoard.Engine.Mihomo;
using SwitchBoard.Persistence;
using SwitchBoard.Persistence.Storage;
using SwitchBoard.Shared.Results;
using Wolverine;

namespace SwitchBoard.Cli;

/// <summary>Composition root for one CLI invocation: the same application and bus the daemon runs, hosted briefly.</summary>
internal static class CliHost
{
    public const int Success = 0;
    public const int Refused = 2;

    /// <summary>
    /// The CLI acts for whoever runs it; ownership of the data directory is what authorises them. When it is
    /// run through sudo as the service account, the person who invoked sudo is named too, so the audit trail
    /// does not attribute everything to the service account. That name is an aid to attribution, not proof.
    /// </summary>
    public static ActorDto LocalOperator
    {
        get
        {
            var account = Environment.UserName;
            var invokedBy = Environment.GetEnvironmentVariable("SUDO_USER");
            var name = string.IsNullOrWhiteSpace(invokedBy) || invokedBy == account ? account : $"{invokedBy} as {account}";
            return new ActorDto(ActorKind.LocalOperator, TokenId: null, name);
        }
    }

    /// <summary>
    /// Runs a command against a started bus with an up-to-date database. A failure the model defines becomes a
    /// message on the error stream and a non-zero exit code.
    /// </summary>
    public static async Task<int> RunAsync(
        ParseResult parseResult,
        Option<DirectoryInfo?> dataDirectory,
        Func<IMessageBus, IServiceProvider, TextWriter, CancellationToken, Task<UnitResult<Error>>> command,
        CancellationToken cancellationToken)
    {
        var output = parseResult.InvocationConfiguration.Output;
        var error = parseResult.InvocationConfiguration.Error;

        using var host = BuildHost(parseResult.GetValue(dataDirectory)?.FullName);
        await host.StartAsync(cancellationToken);
        try
        {
            await using var scope = host.Services.CreateAsyncScope();
            await scope.ServiceProvider.GetRequiredService<DatabaseMigrator>().MigrateAsync(cancellationToken);

            var bus = scope.ServiceProvider.GetRequiredService<IMessageBus>();
            var result = await command(bus, scope.ServiceProvider, output, cancellationToken);
            if (result.TryGetError(out var refusal))
            {
                await error.WriteLineAsync(refusal.Message);
                return Refused;
            }

            return Success;
        }
        finally
        {
            // Stopping drains what the command published, such as the event that announces a new token.
            await host.StopAsync(CancellationToken.None);
        }
    }

    private static IHost BuildHost(string? dataDirectory)
    {
        // SECURITY INVARIANT: the CLI reads configuration from the environment and its own arguments only. It
        // never picks up a settings file from the directory it happens to be run in.
        var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings { DisableDefaults = true });
        builder.Configuration.AddEnvironmentVariables();
        if (dataDirectory is not null)
        {
            builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
            {
                [$"{StorageOptions.SectionName}:{nameof(StorageOptions.DataDirectory)}"] = dataDirectory,
            });
        }

        // The CLI's own output is the only output: nothing is logged to the console.
        builder.Logging.ClearProviders();

        builder.Services.AddOptions<StorageOptions>().BindConfiguration(StorageOptions.SectionName);
        builder.Services.AddSwitchBoardApplication();
        builder.Services.AddSwitchBoardPersistence();
        builder.Services.AddMihomoEngine();

        return builder.Build();
    }
}
