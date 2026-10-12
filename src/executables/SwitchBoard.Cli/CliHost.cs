using System.CommandLine;
using CSharpFunctionalExtensions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using SwitchBoard.Composition;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Output;
using SwitchBoard.Platform.Abstractions.Storage;
using SwitchBoard.Platform.Contracts.Audit;
using Wolverine;

namespace SwitchBoard.Cli;

/// <summary>Composition root for one CLI invocation: the same modules and bus the daemon runs, hosted briefly.</summary>
internal static class CliHost
{
    public const int Success = 0;
    public const int Refused = 2;

    /// <summary>
    /// What a command that checks something ends with when it could check and what it found does not hold: the
    /// audit trail was walked, and does not verify. It is not a refusal, which would say nothing was found out.
    /// </summary>
    public const int DoesNotHold = 3;

    /// <summary>
    /// The CLI's store words act for whoever runs them; ownership of the data directory authorises them. When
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
    /// Runs a command against a started bus, with an up-to-date database when storage is available. A failure
    /// the model defines becomes a message on the error stream and a non-zero exit code.
    /// </summary>
    public static Task<int> RunAsync(
        ParseResult parseResult,
        Option<DirectoryInfo?> dataDirectory,
        Func<IMessageBus, IServiceProvider, IOutput, CancellationToken, Task<UnitResult<Error>>> command,
        CancellationToken cancellationToken,
        bool storageAvailable = true) =>
        RunAsync(
            parseResult,
            dataDirectory,
            (bus, services, output, cancellation) => command(bus, services, output, cancellation).Map(() => Success),
            cancellationToken,
            storageAvailable);

    /// <summary>
    /// The same, for a command whose answer decides what it exits with: it showed what it found, and says with
    /// its exit code whether that holds.
    /// </summary>
    public static async Task<int> RunAsync(
        ParseResult parseResult,
        Option<DirectoryInfo?> dataDirectory,
        Func<IMessageBus, IServiceProvider, IOutput, CancellationToken, Task<Result<int, Error>>> command,
        CancellationToken cancellationToken,
        bool storageAvailable = true)
    {
        var output = CliOutput.For(parseResult.InvocationConfiguration.Output);
        var error = CliOutput.For(parseResult.InvocationConfiguration.Error);

        using var host = BuildHost(parseResult.GetValue(dataDirectory)?.FullName, storageAvailable);
        await host.StartAsync(cancellationToken);
        try
        {
            await using var scope = host.Services.CreateAsyncScope();
            // SECURITY INVARIANT: caller startup reads this Mac without resolving or migrating any store.
            // The storage adapter also refuses resolution, so a mistaken use cannot make a per-user store.
            if (storageAvailable)
            {
                await scope.ServiceProvider.GetRequiredService<IDatabaseMigrator>().MigrateAsync(cancellationToken);
            }

            var bus = scope.ServiceProvider.GetRequiredService<IMessageBus>();
            var result = await command(bus, scope.ServiceProvider, output, cancellationToken);
            if (!result.TryGetValue(out var exitCode, out var refusal))
            {
                error.Error(refusal.Message);
                return Refused;
            }

            return exitCode;
        }
        finally
        {
            // Stopping drains what the command published, such as the event that announces a new token.
            await host.StopAsync(CancellationToken.None);
        }
    }

    private static IHost BuildHost(string? dataDirectory, bool storageAvailable)
    {
        // SECURITY INVARIANT: the CLI reads configuration from the environment and its own arguments only. It
        // never picks up a settings file from the directory it happens to be run in.
        var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings { DisableDefaults = true });
        // SECURITY INVARIANT: caller startup is told nothing of the store or engine, including settings the
        // wrapper did not recognise. The same composition starts with its defaults and storage disabled.
        if (storageAvailable)
        {
            builder.Configuration.AddEnvironmentVariables();
        }

        if (storageAvailable && dataDirectory is not null)
        {
            builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
            {
                [$"{StorageOptions.SectionName}:{nameof(StorageOptions.DataDirectory)}"] = dataDirectory,
            });
        }

        // The CLI's own output is the only output: nothing is logged to the console.
        builder.Logging.ClearProviders();

        builder.Services.AddOptions<StorageOptions>().BindConfiguration(StorageOptions.SectionName);
        // The way the wrapper started the program decides this, never a storage setting from the caller.
        builder.Services.PostConfigure<StorageOptions>(options =>
        {
            if (!storageAvailable)
            {
                options.StartWithoutStore();
            }
        });
        builder.Services.AddSwitchBoard();

        return builder.Build();
    }
}
