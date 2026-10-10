using SwitchBoard.Application.Contracts.Audit;
using SwitchBoard.Application.Contracts.Messaging;
using SwitchBoard.Domain.Shared.Audit;

namespace SwitchBoard.Application.Contracts.Routing;

/// <summary>Lists every proxy group in the order the engine's configuration declares them.</summary>
public sealed record ListProxyGroups : IQuery<IReadOnlyList<ProxyGroupDto>>;

/// <summary>
/// Makes a member the selection of a proxy group. Answers with the group as the engine reports it afterwards.
/// </summary>
public sealed record SelectProxy(string GroupName, string ProxyName, ActorDto Actor)
    : ICommand<ProxyGroupDto>, IControlCommand
{
    ControlActionKind IControlCommand.ActionKind => ControlActionKind.SelectProxy;

    string IControlCommand.AuditTarget => GroupName;

    string? IControlCommand.AuditRequestedValue => ProxyName;
}
