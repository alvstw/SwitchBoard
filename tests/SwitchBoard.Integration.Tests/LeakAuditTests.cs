using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Platform.Contracts.Audit;

namespace SwitchBoard.Integration.Tests;

/// <summary>The leak audit through the started bus: the real composition, the generated pipeline, and no engine.</summary>
public sealed class LeakAuditTests
{
    [Fact]
    public async Task The_leak_audit_is_answered_through_the_bus_by_the_generated_pipeline_and_is_not_a_control_action()
    {
        await using var store = await TemporaryStore.CreateAsync();

        var audit = (await store.RequestAsync(new GetLeakAudit())).Value;

        Assert.Equal("1.19.31", audit.EngineVersion);
        Assert.Equal((LeakFindingKind.RulesNotApplied, LeakSeverity.Now, "mode: global"), (audit.Findings[0].Kind, audit.Findings[0].Severity, audit.Findings[0].EngineSays));
        Assert.Equal([LeakCheck.Tunnel, LeakCheck.InboundPorts], audit.InOrder.Select(inOrder => inOrder.Check));
        Assert.Equal(Enum.GetValues<LeakCheck>().Length, audit.Findings.Count + audit.InOrder.Count + audit.CannotBeTold.Count);

        // A query: nothing of it is in the audit trail.
        Assert.Empty((await store.RequestAsync(new GetRecentControlAudit(10))).Value.Entries);
    }
}
