using System.Net.Http.Headers;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Time.Testing;
using SwitchBoard.Application.Contracts.Access;
using SwitchBoard.Application.Contracts.Audit;
using SwitchBoard.Application.Messaging;
using SwitchBoard.Domain.Engine;
using SwitchBoard.Domain.Routing;
using SwitchBoard.Domain.Shared.Access;
using SwitchBoard.Domain.Shared.Audit;
using Wolverine;

namespace SwitchBoard.Daemon.Tests;

/// <summary>
/// Hosts the real daemon in memory in the Production environment, with a private SQLite database, a fake
/// engine, and a controllable clock.
/// </summary>
public sealed class DaemonFactory : WebApplicationFactory<Program>
{
    private static readonly ActorDto Operator = new(ActorKind.LocalOperator, null, "test-operator");

    private readonly string _dataDirectory = Directory.CreateTempSubdirectory("switchboard-daemon-tests-").FullName;

    internal FakeEngine Engine { get; } = new();

    public FakeTimeProvider Time { get; } = new(DateTimeOffset.UtcNow);

    public string DataDirectory => _dataDirectory;

    /// <summary>Extra configuration for the daemon under test, applied before it starts.</summary>
    public Dictionary<string, string?> Settings { get; } = [];

    public async Task<IssuedAccessTokenDto> IssueTokenAsync(AccessPermissions permissions, TimeSpan? lifetime = null)
    {
        await using var scope = Services.CreateAsyncScope();
        var issued = await scope.ServiceProvider.GetRequiredService<IMessageBus>().RequestAsync(
            new IssueAccessToken($"test-{permissions}", permissions, lifetime, Operator));
        return issued.Value;
    }

    public async Task RevokeTokenAsync(Guid tokenId)
    {
        await using var scope = Services.CreateAsyncScope();
        var revoked = await scope.ServiceProvider.GetRequiredService<IMessageBus>().RequestAsync(
            new RevokeAccessToken(tokenId, Operator));
        _ = revoked.Value;
    }

    public async Task<HttpClient> CreateClientAsync(AccessPermissions permissions)
    {
        var issued = await IssueTokenAsync(permissions);
        return CreateClientWithToken(issued.BearerToken);
    }

    public HttpClient CreateClientWithToken(string bearerToken)
    {
        var client = CreateClient();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", bearerToken);
        return client;
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Production");
        builder.UseSetting("Storage:DataDirectory", _dataDirectory);
        foreach (var setting in Settings)
        {
            builder.UseSetting(setting.Key, setting.Value);
        }

        builder.ConfigureTestServices(services =>
        {
            services.RemoveAll<IProxyGroupRepository>();
            services.RemoveAll<IEngineGateway>();
            services.AddSingleton<IProxyGroupRepository>(Engine);
            services.AddSingleton<IEngineGateway>(Engine);

            services.RemoveAll<TimeProvider>();
            services.AddSingleton<TimeProvider>(Time);
        });
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        // The base class can dispose more than once, so cleanup has to be repeatable.
        if (disposing && Directory.Exists(_dataDirectory))
        {
            SqliteConnection.ClearAllPools();
            Directory.Delete(_dataDirectory, recursive: true);
        }
    }
}
