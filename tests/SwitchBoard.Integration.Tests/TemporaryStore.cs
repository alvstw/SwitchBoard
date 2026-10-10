using CSharpFunctionalExtensions;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using SwitchBoard.Application;
using SwitchBoard.Application.Contracts.Messaging;
using SwitchBoard.Application.Messaging;
using SwitchBoard.Domain.Engine;
using SwitchBoard.Domain.Routing;
using SwitchBoard.Persistence;
using SwitchBoard.Persistence.Storage;
using SwitchBoard.Shared.Results;
using Wolverine;

namespace SwitchBoard.Integration.Tests;

/// <summary>
/// The real application on a real SQLite store in a temporary directory: the bus is started, the generated
/// handler pipeline is the one that ships, and only the engine is a stand-in.
/// </summary>
internal sealed class TemporaryStore : IAsyncDisposable
{
    private readonly IHost _host;

    private TemporaryStore(string dataDirectory, IHost host, StubEngine engine)
    {
        DataDirectory = dataDirectory;
        _host = host;
        Engine = engine;
    }

    public string DataDirectory { get; }

    public StubEngine Engine { get; }

    public string DatabasePath => Path.Combine(DataDirectory, SwitchBoardStorage.DatabaseFileName);

    public static async Task<TemporaryStore> CreateAsync(bool migrate = true)
    {
        var parent = Directory.CreateTempSubdirectory("switchboard-integration-tests-").FullName;

        // A child that does not exist yet, so the store has to create and protect it itself.
        var store = await OpenAsync(Path.Combine(parent, "data"));
        if (migrate)
        {
            await store.MigrateAsync();
        }

        return store;
    }

    /// <summary>Starts a second, independent composition over an existing data directory.</summary>
    public static async Task<TemporaryStore> OpenAsync(string dataDirectory)
    {
        var engine = new StubEngine();
        var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings { DisableDefaults = true });
        builder.Logging.ClearProviders();
        builder.Services.AddSwitchBoardApplication();
        builder.Services.AddSwitchBoardPersistence();
        builder.Services.Configure<StorageOptions>(options => options.DataDirectory = dataDirectory);
        builder.Services.AddSingleton<IProxyGroupRepository>(engine);
        builder.Services.AddSingleton<IEngineGateway>(engine);

        var host = builder.Build();
        await host.StartAsync();
        return new TemporaryStore(dataDirectory, host, engine);
    }

    public async Task<IReadOnlyList<string>> MigrateAsync()
    {
        await using var scope = _host.Services.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<DatabaseMigrator>().MigrateAsync(CancellationToken.None);
    }

    /// <summary>Sends a request through the bus, as a host would.</summary>
    public async Task<Result<TResponse, Error>> RequestAsync<TResponse>(IRequest<TResponse> request)
    {
        await using var scope = _host.Services.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<IMessageBus>().RequestAsync(request);
    }

    /// <summary>Runs work against a service in its own scope, as one message would.</summary>
    public async Task<TResult> InScopeAsync<TService, TResult>(Func<TService, Task<TResult>> work)
        where TService : notnull
    {
        await using var scope = _host.Services.CreateAsyncScope();
        return await work(scope.ServiceProvider.GetRequiredService<TService>());
    }

    public async Task InScopeAsync<TService>(Func<TService, Task> work)
        where TService : notnull
    {
        await using var scope = _host.Services.CreateAsyncScope();
        await work(scope.ServiceProvider.GetRequiredService<TService>());
    }

    public async ValueTask DisposeAsync()
    {
        await _host.StopAsync();
        _host.Dispose();
        SqliteConnection.ClearAllPools();

        var parent = Path.GetDirectoryName(DataDirectory)!;
        if (Path.GetFileName(parent).StartsWith("switchboard-integration-tests-", StringComparison.Ordinal) && Directory.Exists(parent))
        {
            Directory.Delete(parent, recursive: true);
        }
    }
}
