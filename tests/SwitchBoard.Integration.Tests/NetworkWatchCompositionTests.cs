using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Connectivity;
using Wolverine;

namespace SwitchBoard.Integration.Tests;

/// <summary>
/// The network monitor as the composed program has it: the probes every adapter brings, the query through the
/// generated pipeline, and the bus taking up a change of diagnosis. Nothing here asks a probe anything.
/// </summary>
public sealed class NetworkWatchCompositionTests
{
    private sealed record NobodyHandlesThis;

    // Two probes for one question stop the monitor as it starts, and a question nothing answers is left out of
    // every diagnosis without a word. So the list is written down, and adding a probe changes it on purpose.
    [Fact]
    public async Task The_composed_program_has_one_probe_for_each_question_it_can_ask()
    {
        await using var store = await TemporaryStore.CreateAsync(migrate: false);

        var kinds = await store.InScopeAsync<IEnumerable<INetworkProbe>, List<ProbeKind>>(
            probes => Task.FromResult(probes.Select(probe => probe.Kind).Order().ToList()));

        // Not there yet, each for want of something that is not built: the guard's effect and the engine's
        // process, which are the broker's to say, and the monitor's own check of the direct path.
        Assert.Equal(
            [
                ProbeKind.LinkPrimary, ProbeKind.DirectEngine, ProbeKind.EngineController, ProbeKind.EngineTunnel, ProbeKind.EngineDns,
                ProbeKind.ExitSelected, ProbeKind.ExitAny, ProbeKind.ClientProxy, ProbeKind.ClientTunnel,
            ],
            kinds);
    }

    [Fact]
    public async Task Asked_through_the_bus_the_monitor_says_that_it_is_off()
    {
        await using var store = await TemporaryStore.CreateAsync(migrate: false);

        var answer = await store.RequestAsync(new GetNetworkWatch());

        Assert.Equal(RecoveryMode.Off, answer.Value.RecoveryMode);
        Assert.Null(answer.Value.Diagnosis);
        Assert.Empty(answer.Value.Recent);
    }

    // The monitor goes on when a diagnosis cannot be announced, so nothing else would notice a bus that has no
    // one to take it up.
    [Fact]
    public async Task A_change_of_diagnosis_is_taken_up_by_the_bus()
    {
        await using var store = await TemporaryStore.CreateAsync(migrate: false);
        var change = new DiagnosisChange(Previous: null, Diagnosis.Unclear, FollowUp.Burst, Evidence.None, TimeSpan.Zero);

        await store.InScopeAsync<IMessageBus>(bus => bus.InvokeAsync(new NetworkDiagnosed(DateTimeOffset.UnixEpoch, change)));

        await Assert.ThrowsAnyAsync<Exception>(() => store.InScopeAsync<IMessageBus>(bus => bus.InvokeAsync(new NobodyHandlesThis())));
    }
}
