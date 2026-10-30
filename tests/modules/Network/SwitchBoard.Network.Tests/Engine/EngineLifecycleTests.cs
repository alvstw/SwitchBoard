using CSharpFunctionalExtensions;
using Microsoft.Extensions.DependencyInjection;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Application;
using SwitchBoard.Network.Application.Engine;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Internal.Engine;

namespace SwitchBoard.Network.Tests.Engine;

public sealed class EngineLifecycleTests
{
    private static readonly DateTimeOffset ObservedAt = new(2026, 10, 29, 0, 0, 0, TimeSpan.Zero);

    [Theory]
    [InlineData(-1, 1, 1)]
    [InlineData(3, 1, 1)]
    [InlineData(0, 0, 1)]
    [InlineData(1, -1, 1)]
    [InlineData(2, 1, 0)]
    [InlineData(2, 1, -1)]
    public void Invalid_received_metadata_cannot_become_a_receipt(int state, long generation, long epoch)
    {
        var receipt = EngineLifecycleReceipt.Create((VerifiedNetworkState)state, generation, epoch, ObservedAt);

        Assert.IsType<InvalidValueError>(receipt.Error);
    }

    [Fact]
    public void Missing_or_non_UTC_observation_time_is_refused()
    {
        Assert.IsType<InvalidValueError>(EngineLifecycleReceipt.Create(VerifiedNetworkState.Stopped, 1, 1, default).Error);
        Assert.IsType<InvalidValueError>(EngineLifecycleReceipt.Create(
            VerifiedNetworkState.Running, 1, 1, ObservedAt.ToOffset(TimeSpan.FromHours(1))).Error);
    }

    [Fact]
    public void Missing_received_evidence_cannot_become_current()
    {
        Assert.IsType<InvalidValueError>(EngineLifecycleObservation.Current(null).Error);
        Assert.False(EngineLifecycleObservation.Unknown.Receipt.HasValue);
        Assert.False(EngineLifecycleObservation.Unavailable.Receipt.HasValue);
    }

    // Synthetic receipts test only received shape and projection. They do not qualify native PF, broker
    // authentication, currentness, process exit or Stop fencing.
    [Theory]
    [InlineData(VerifiedNetworkState.Stopped)]
    [InlineData(VerifiedNetworkState.Sealed)]
    [InlineData(VerifiedNetworkState.Running)]
    public async Task Current_projects_the_received_state_and_metadata_without_substitution(VerifiedNetworkState state)
    {
        var receipt = EngineLifecycleReceipt.Create(state, 12, 4, ObservedAt);
        Assert.True(receipt.IsSuccess);
        var observation = EngineLifecycleObservation.Current(receipt.Value);
        Assert.True(observation.IsSuccess);
        var source = new Source(observation.Value);
        using var cancellation = new CancellationTokenSource();

        var result = await GetEngineLifecycleHandler.Handle(new GetEngineLifecycle(), source, cancellation.Token);

        Assert.True(result.IsSuccess);
        Assert.Equal(new EngineLifecycleDto(ProofAvailability.Current,
            new EngineLifecycleReceiptDto(state, 12, 4, ObservedAt), null), result.Value);
        Assert.Equal(cancellation.Token, source.Cancellation);
        Assert.Equal(1, source.Reads);
    }

    [Fact]
    public async Task Unknown_does_not_invent_a_state_or_receipt()
    {
        var result = await GetEngineLifecycleHandler.Handle(
            new GetEngineLifecycle(), new Source(EngineLifecycleObservation.Unknown), CancellationToken.None);

        Assert.Equal(new EngineLifecycleDto(ProofAvailability.Unknown, null, null), result.Value);
    }

    [Fact]
    public async Task Default_source_is_explicitly_unavailable_without_a_physical_state()
    {
        var services = new ServiceCollection();
        services.AddNetworkModule();
        using var provider = services.BuildServiceProvider();

        var result = await GetEngineLifecycleHandler.Handle(
            new GetEngineLifecycle(), provider.GetRequiredService<IEngineLifecycleSource>(), CancellationToken.None);

        Assert.True(result.IsSuccess);
        Assert.Equal(new EngineLifecycleDto(ProofAvailability.Unavailable, null,
            "Privileged engine lifecycle is not connected."), result.Value);
    }

    [Fact]
    public async Task A_source_failure_stays_a_failure()
    {
        var error = new EngineUnavailableError("Lifecycle evidence could not be read.");
        var result = await GetEngineLifecycleHandler.Handle(new GetEngineLifecycle(), new Source(error), CancellationToken.None);

        Assert.Equal(error, result.Error);
    }

    [Fact]
    public void Default_registration_preserves_an_explicit_source()
    {
        var source = new Source(EngineLifecycleObservation.Unknown);
        var services = new ServiceCollection();
        services.AddSingleton<IEngineLifecycleSource>(source);
        services.AddNetworkModule();
        using var provider = services.BuildServiceProvider();

        Assert.Same(source, provider.GetRequiredService<IEngineLifecycleSource>());
    }

    private sealed class Source(Result<EngineLifecycleObservation, Error> answer) : IEngineLifecycleSource
    {
        public CancellationToken Cancellation { get; private set; }

        public int Reads { get; private set; }

        public Task<Result<EngineLifecycleObservation, Error>> ReadAsync(CancellationToken cancellationToken)
        {
            Cancellation = cancellationToken;
            Reads++;
            return Task.FromResult(answer);
        }
    }
}
