using CSharpFunctionalExtensions;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using SwitchBoard.Composition;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Internal.Connectivity;
using SwitchBoard.Network.Internal.Engine;
using SwitchBoard.Network.Internal.Routing;
using SwitchBoard.Platform.Abstractions.Messaging;
using SwitchBoard.Platform.Abstractions.Storage;
using SwitchBoard.Platform.Contracts.Messaging;
using SwitchBoard.Platform.Persistence;
using SwitchBoard.Platform.Persistence.Storage;
using Wolverine;

namespace SwitchBoard.Integration.Tests;

/// <summary>
/// The real modules on a real SQLite store in a temporary directory: the bus is started, the generated
/// handler pipeline is the one that ships, and only the engine and the source of this Mac's routes are
/// stand-ins.
/// </summary>
/// <remarks>
/// The real source of this Mac's routes is taken out, so that no test here reads the route table of the machine
/// it runs on by accident. Nothing in this composition reads on a clock, and the stand-in counts whoever asks.
/// </remarks>
internal sealed class TemporaryStore : IAsyncDisposable
{
    private readonly IHost _host;

    private TemporaryStore(string dataDirectory, IHost host, StubEngine engine, StubRoutes routes)
    {
        DataDirectory = dataDirectory;
        _host = host;
        Engine = engine;
        Routes = routes;
    }

    public string DataDirectory { get; }

    public StubEngine Engine { get; }

    /// <summary>What stands in for the source of this Mac's routes, and how often it was asked.</summary>
    public StubRoutes Routes { get; }

    public string DatabasePath => Path.Combine(DataDirectory, SwitchBoardStorage.DatabaseFileName);

    public static async Task<TemporaryStore> CreateAsync(bool migrate = true, Action<IServiceCollection>? services = null)
    {
        var parent = Directory.CreateTempSubdirectory("switchboard-integration-tests-").FullName;

        // A child that does not exist yet, so the store has to create and protect it itself.
        var store = await OpenAsync(Path.Combine(parent, "data"), services);
        if (migrate)
        {
            await store.MigrateAsync();
        }

        return store;
    }

    /// <summary>
    /// Starts a second, independent composition over an existing data directory. What a test adds to it, such as
    /// a stand-in for a source of this Mac's own, is added last, over what the composition registered.
    /// </summary>
    public static async Task<TemporaryStore> OpenAsync(string dataDirectory, Action<IServiceCollection>? services = null)
    {
        var engine = new StubEngine();
        var routes = new StubRoutes();
        var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings { DisableDefaults = true });
        builder.Logging.ClearProviders();
        builder.Services.AddSwitchBoard();
        builder.Services.Configure<StorageOptions>(options => options.DataDirectory = dataDirectory);
        builder.Services.AddSingleton<IProxyGroupRepository>(engine);
        builder.Services.AddSingleton<IEngineGateway>(engine);
        builder.Services.AddSingleton<IMachineAddresses>(engine);
        builder.Services.RemoveAll<IRouteSource>();
        builder.Services.AddSingleton<IRouteSource>(routes);
        services?.Invoke(builder.Services);

        var host = builder.Build();
        await host.StartAsync();
        return new TemporaryStore(dataDirectory, host, engine, routes);
    }

    public async Task<IReadOnlyList<string>> MigrateAsync()
    {
        await using var scope = _host.Services.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<DatabaseMigrator>().MigrateAsync(CancellationToken.None);
    }

    /// <summary>Sends a request through the bus, as a host would.</summary>
    public async Task<Result<TResponse, Error>> RequestAsync<TResponse>(IRequest<TResponse> request, CancellationToken cancellationToken = default)
    {
        await using var scope = _host.Services.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<IMessageBus>().RequestAsync(request, cancellationToken);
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

    /// <summary>
    /// Writes the store by hand as someone does who has switched its tables' checks off first: whoever can write
    /// the file can. It is done on a connection of its own, which is not used again, so that nothing else the
    /// test writes by hand goes past the checks with it.
    /// </summary>
    public async Task WriteAroundTheChecksAsync(string sql)
    {
        await using var connection = new SqliteConnection($"Data Source={DatabasePath};Pooling=False");
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = $"PRAGMA ignore_check_constraints = ON; {sql}";
        await command.ExecuteNonQueryAsync();
    }

    public async ValueTask DisposeAsync()
    {
        await _host.StopAsync();
        _host.Dispose();
        StorePools.CloseFor(DatabasePath);

        var parent = Path.GetDirectoryName(DataDirectory)!;
        if (Path.GetFileName(parent).StartsWith("switchboard-integration-tests-", StringComparison.Ordinal) && Directory.Exists(parent))
        {
            Directory.Delete(parent, recursive: true);
        }
    }
}
