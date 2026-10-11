using System.Net.Http.Headers;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Time.Testing;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Internal.Posture;
using SwitchBoard.Network.Internal.Connectivity;
using SwitchBoard.Network.Internal.Engine;
using SwitchBoard.Network.Internal.Routing;
using SwitchBoard.Platform.Abstractions.Messaging;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Persistence.Storage;
using SwitchBoard.Transport;
using Wolverine;
using IMachineRunningSystem = SwitchBoard.Machine.Internal.Posture.IRunningSystem;
using INetworkRunningSystem = SwitchBoard.Network.Internal.Connectivity.IRunningSystem;

namespace SwitchBoard.Daemon.Tests;

/// <summary>
/// Hosts the real daemon in memory in the Production environment, with a private SQLite database, a fake
/// engine, and a controllable clock.
/// </summary>
/// <remarks>
/// <para>
/// Every probe the daemon would ask is taken out, whether the monitor is switched on or not, so that no test
/// can reach the engine on this machine or a site on the Internet. A test that wants probes names its own.
/// </para>
/// <para>
/// Every source of posture is taken out as well. The daemon reads posture as it starts, so with the real ones
/// every test here would read the Mac it runs on. A test that wants sources names its own.
/// </para>
/// <para>
/// The source of this Mac's routes is taken out for the same reason: the daemon reads the route table as it
/// starts and every thirty seconds. What stands in its place is a made-up Mac on an ordinary network, which a
/// test changes when it wants something found; what the engine says of its tunnel is the test's as well.
/// </para>
/// </remarks>
public sealed class DaemonFactory : WebApplicationFactory<Program>
{
    private static readonly ActorDto Operator = new(ActorKind.LocalOperator, null, "test-operator");

    private readonly string _dataDirectory = Directory.CreateTempSubdirectory("switchboard-daemon-tests-").FullName;
    private readonly string _identityDirectory = Directory.CreateTempSubdirectory("switchboard-daemon-identity-").FullName;

    internal FakeEngine Engine { get; } = new();

    /// <summary>
    /// What the leak audit reads of the machine the daemon runs on. It is the test's, so that no answer depends
    /// on the addresses of the machine the tests happen to run on.
    /// </summary>
    internal FakeMachine Machine { get; } = new();

    /// <summary>
    /// What this daemon reads as its Mac's routes, the macOS it is told it runs on for them, and what the engine
    /// says of its tunnel. It is the test's, so that no answer depends on the network the tests happen to run on.
    /// </summary>
    internal FakeRoutes Routes { get; } = new();

    /// <summary>
    /// The daemon's clock, which only a test moves. A test that has to know what the daemon waits for on it
    /// gives the daemon a clock that can be asked, before it starts.
    /// </summary>
    public FakeTimeProvider Time { get; init; } = new(DateTimeOffset.UtcNow);

    public string DataDirectory => _dataDirectory;

    /// <summary>The file the daemon under test keeps its store in, for a test that writes it around the daemon.</summary>
    public string DatabasePath => Path.Combine(_dataDirectory, SwitchBoardStorage.DatabaseFileName);

    /// <summary>
    /// The certificate the daemon under test serves with: a throwaway identity of the daemon's kind, made for
    /// this one daemon. The daemon has no way to run without one.
    /// </summary>
    public string CertificatePath => Path.Combine(_identityDirectory, "daemon.crt");

    private string KeyPath => Path.Combine(_identityDirectory, "daemon.key");

    /// <summary>The probes the monitor has in this daemon. None, unless a test puts some here before it starts.</summary>
    internal List<INetworkProbe> Probes { get; } = [];

    /// <summary>The sources of posture in this daemon. None, unless a test puts some here before it starts.</summary>
    internal List<IProtectionSource> Sources { get; } = [];

    /// <summary>The macOS this daemon is told it runs on: the build the made-up sources say they were verified on.</summary>
    internal string? RunningVersion { get; set; } = "27.0.1";

    /// <summary>Extra configuration for the daemon under test, applied before it starts.</summary>
    public Dictionary<string, string?> Settings { get; } = [];

    /// <summary>What a test adds to the daemon so that it can watch it from inside: a sink for its log, a step at the front of its pipeline.</summary>
    public List<Action<IServiceCollection>> Watchers { get; } = [];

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
        var identity = TransportIdentity.Make(CertificateScope.Daemon, DateTimeOffset.UtcNow);
        File.WriteAllText(CertificatePath, identity.CertificatePem);
        File.WriteAllText(KeyPath, identity.KeyPem);
        File.SetUnixFileMode(KeyPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);

        builder.UseEnvironment("Production");
        builder.UseSetting("Storage:DataDirectory", _dataDirectory);
        builder.UseSetting("Transport:Certificate", CertificatePath);
        builder.UseSetting("Transport:Key", KeyPath);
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

            services.RemoveAll<IMachineAddresses>();
            services.AddSingleton<IMachineAddresses>(Machine);

            services.RemoveAll<INetworkProbe>();
            services.RemoveAll<IEngineFacts>();
            foreach (var probe in Probes)
            {
                services.AddSingleton(probe);
            }

            // The real source of this Mac's routes would read the route table of the machine the tests run on,
            // and the real engine facts would ask an engine. Both are the test's here.
            services.RemoveAll<IRouteSource>();
            services.RemoveAll<INetworkRunningSystem>();
            services.AddSingleton<IRouteSource>(Routes);
            services.AddSingleton<INetworkRunningSystem>(Routes);
            services.AddSingleton<IEngineFacts>(Routes);

            services.RemoveAll<IProtectionSource>();
            services.RemoveAll<IMachineRunningSystem>();
            services.AddSingleton<IMachineRunningSystem>(new ToldSystem(RunningVersion));
            foreach (var source in Sources)
            {
                services.AddSingleton(source);
            }

            services.RemoveAll<TimeProvider>();
            services.AddSingleton<TimeProvider>(Time);

            foreach (var watcher in Watchers)
            {
                watcher(services);
            }
        });
    }

    private sealed class ToldSystem(string? version) : IMachineRunningSystem
    {
        public CSharpFunctionalExtensions.Maybe<MacOSVersion> Version() =>
            version is null ? CSharpFunctionalExtensions.Maybe<MacOSVersion>.None : MacOSVersion.Create(version).Value;
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        // The base class can dispose more than once, so cleanup has to be repeatable.
        if (disposing && Directory.Exists(_dataDirectory))
        {
            StorePools.CloseFor(DatabasePath);
            Directory.Delete(_dataDirectory, recursive: true);
        }

        if (disposing && Directory.Exists(_identityDirectory))
        {
            Directory.Delete(_identityDirectory, recursive: true);
        }
    }
}
