using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Internal.Engine;

namespace SwitchBoard.Network.Application.Engine;

/// <summary>
/// Answers with the leak audit. It is made when someone asks for it, and at no other time: nothing asks the
/// engine on a timer. What makes it, and shares one audit among those who ask at once, is the
/// <see cref="ILeakAuditor"/>; what this decides is how much of the engine's own detail whoever asked is shown.
/// </summary>
public static class GetLeakAuditHandler
{
    public static Task<Result<LeakAuditDto, Error>> Handle(
        GetLeakAudit query,
        ILeakAuditor auditor,
        CancellationToken cancellation) =>

        // One audit is everyone's who asked for it. Each is told it in the telling they may see.
        auditor.AuditAsync(cancellation).Map(audit => audit.ToDto(query.WithEngineDetail));
}

internal static class LeakAuditMappings
{
    // SECURITY INVARIANT: the engine's own detail, what a rule matches and the addresses and prefixes in the
    // engine's settings, goes into an answer only when the message says the asker may see it. Every one of the
    // engine's words in the answer is taken here, in the one telling, so that no list of the three is left out.
    public static LeakAuditDto ToDto(this LeakAudit audit, bool withEngineDetail) => new(
        audit.EngineVersion,
        [.. audit.Findings.Select(finding => new LeakFindingDto(finding.Kind, finding.Check, finding.Severity, finding.Seen, finding.EngineSays.For(withEngineDetail), finding.Means))],
        [.. audit.InOrder.Select(inOrder => new LeakCheckInOrderDto(inOrder.Check, inOrder.Seen, inOrder.EngineSays.For(withEngineDetail)))],
        [.. audit.CannotBeTold.Select(notTold => new LeakCheckNotToldDto(notTold.Check, notTold.Reason, notTold.Because, notTold.EngineSays.For(withEngineDetail)))]);
}
