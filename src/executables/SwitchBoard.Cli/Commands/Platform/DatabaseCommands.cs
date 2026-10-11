using System.CommandLine;
using CSharpFunctionalExtensions;
using Microsoft.Extensions.DependencyInjection;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Output;
using SwitchBoard.Platform.Abstractions.Storage;

namespace SwitchBoard.Cli.Commands.Platform;

internal static class DatabaseCommands
{
    public static Command Create(Option<DirectoryInfo?> dataDirectory)
    {
        var migrate = new Command("migrate", "Create the database or bring its schema up to date.");
        migrate.SetAction((parseResult, cancellationToken) => CliHost.RunAsync(
            parseResult,
            dataDirectory,
            (_, services, output, _) =>
            {
                // CliHost has already migrated; this command exists so the schema can be moved without the daemon.
                var storage = services.GetRequiredService<IStorageLocation>();
                output.Success("Database is up to date.");
                output.Verbatim(storage.DatabasePath);
                return Task.FromResult(UnitResult.Success<Error>());
            },
            cancellationToken));

        var database = new Command("db", "Manage SwitchBoard's database.");
        database.Subcommands.Add(migrate);
        return database;
    }
}
