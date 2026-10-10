using System.CommandLine;
using CSharpFunctionalExtensions;
using Microsoft.Extensions.DependencyInjection;
using SwitchBoard.Persistence.Storage;
using SwitchBoard.Shared.Results;

namespace SwitchBoard.Cli.Commands;

internal static class DatabaseCommands
{
    public static Command Create(Option<DirectoryInfo?> dataDirectory)
    {
        var migrate = new Command("migrate", "Create the database or bring its schema up to date.");
        migrate.SetAction((parseResult, cancellationToken) => CliHost.RunAsync(
            parseResult,
            dataDirectory,
            async (_, services, output, _) =>
            {
                // CliHost has already migrated; this command exists so the schema can be moved without the daemon.
                var storage = services.GetRequiredService<SwitchBoardStorage>();
                await output.WriteLineAsync($"Database is up to date: {storage.DatabasePath}");
                return UnitResult.Success<Error>();
            },
            cancellationToken));

        var database = new Command("db", "Manage SwitchBoard's database.");
        database.Subcommands.Add(migrate);
        return database;
    }
}
