using System.Net;
using CSharpFunctionalExtensions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Internal.Engine;
using SwitchBoard.Platform.Contracts.Access;

namespace SwitchBoard.Daemon.Tests;

public sealed class EngineLifecycleEndpointTests
{
    private const string Route = "/v1/network/engine/lifecycle";

    [Fact]
    public async Task Default_lifecycle_is_unavailable_even_when_controller_status_is_available()
    {
        using var factory = new DaemonFactory();
        using var client = await factory.CreateClientAsync(AccessPermissions.Observe);

        var response = await client.GetAsync(Route);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("""{"proof":"Unavailable","receipt":null,"unavailableReason":"Privileged engine lifecycle is not connected."}""",
            await response.Content.ReadAsStringAsync());
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/v1/network/engine")).StatusCode);
        Assert.Empty(factory.Engine.Applied);
    }

    [Fact]
    public async Task A_caller_cannot_fabricate_evidence_in_the_address()
    {
        using var factory = new DaemonFactory();
        using var client = await factory.CreateClientAsync(AccessPermissions.Observe);

        var response = await client.GetAsync(Route + "?proof=Current&state=Running&generation=1&fencingEpoch=1");

        var answer = await response.ReadAsync<EngineLifecycleDto>();
        Assert.Equal(ProofAvailability.Unavailable, answer.Proof);
        Assert.Null(answer.Receipt);
    }

    [Fact]
    public async Task Lifecycle_requires_authentication()
    {
        using var factory = new DaemonFactory();
        using var client = factory.CreateClient();

        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync(Route)).StatusCode);
    }

    [Theory]
    [InlineData(AccessPermissions.Control)]
    [InlineData(AccessPermissions.Administer)]
    public async Task Other_permissions_do_not_imply_Observe(AccessPermissions permission)
    {
        using var factory = new DaemonFactory();
        using var client = await factory.CreateClientAsync(permission);

        Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync(Route)).StatusCode);
    }

    // This exercises the real endpoint, generated bus pipeline and fake source. Current is synthetic data,
    // not evidence that a native broker, guard, engine or fencing protocol has been implemented.
    [Theory]
    [InlineData(VerifiedNetworkState.Stopped)]
    [InlineData(VerifiedNetworkState.Sealed)]
    [InlineData(VerifiedNetworkState.Running)]
    public async Task Received_observation_reaches_the_API_through_the_bus(VerifiedNetworkState state)
    {
        using var factory = new DaemonFactory();
        var at = new DateTimeOffset(2026, 10, 29, 0, 0, 0, TimeSpan.Zero);
        var receipt = EngineLifecycleReceipt.Create(state, 7, 3, at).Value;
        var source = new Source(EngineLifecycleObservation.Current(receipt).Value);
        factory.Watchers.Add(services =>
        {
            services.RemoveAll<IEngineLifecycleSource>();
            services.AddSingleton<IEngineLifecycleSource>(source);
        });
        using var client = await factory.CreateClientAsync(AccessPermissions.Observe);

        var response = await client.GetAsync(Route);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(new EngineLifecycleDto(ProofAvailability.Current,
            new EngineLifecycleReceiptDto(state, 7, 3, at), null), await response.ReadAsync<EngineLifecycleDto>());
        Assert.Equal(1, source.Reads);
        Assert.Empty(factory.Engine.Applied);
    }

    [Fact]
    public async Task Unknown_evidence_remains_unknown_at_the_API()
    {
        using var factory = new DaemonFactory();
        factory.Watchers.Add(services =>
        {
            services.RemoveAll<IEngineLifecycleSource>();
            services.AddSingleton<IEngineLifecycleSource>(new Source(EngineLifecycleObservation.Unknown));
        });
        using var client = await factory.CreateClientAsync(AccessPermissions.Observe);

        var response = await client.GetAsync(Route);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(new EngineLifecycleDto(ProofAvailability.Unknown, null, null), await response.ReadAsync<EngineLifecycleDto>());
    }

    private sealed class Source(EngineLifecycleObservation observation) : IEngineLifecycleSource
    {
        public int Reads { get; private set; }

        public Task<Result<EngineLifecycleObservation, Error>> ReadAsync(CancellationToken cancellationToken)
        {
            Reads++;
            return Task.FromResult(Result.Success<EngineLifecycleObservation, Error>(observation));
        }
    }
}
