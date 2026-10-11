using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Contracts.Routing;
using SwitchBoard.Network.Domain.Routing;
using SwitchBoard.Network.Internal.Routing;
using SwitchBoard.Platform.Abstractions.Audit;
using Wolverine;

namespace SwitchBoard.Network.Application.Routing;

public static class SelectProxyHandler
{
    public static async Task<(Result<ProxyGroupDto, Error>, OutgoingMessages)> Handle(
        SelectProxy command,
        ControlActionTrace trace,
        IProxyGroupRepository proxyGroups,
        TimeProvider timeProvider,
        CancellationToken cancellation)
    {
        var events = new OutgoingMessages();

        // Decide. Nothing has been sent to the engine yet.
        var decision = await ProxyName.Create(command.GroupName)
            .Bind(groupName => ProxyName.Create(command.ProxyName).Map(proxyName => (GroupName: groupName, ProxyName: proxyName)))

            // SECURITY INVARIANT: a selection reaches the engine only after the engine itself listed both the
            // group and the member. Caller-supplied names are never forwarded on trust.
            .Bind(names => proxyGroups.GetAsync(names.GroupName, cancellation).Map(group => (Group: group, names.ProxyName)))
            .Tap(found => trace.ObservePreviousValue(found.Group.Selected?.Value))
            .Bind(found => found.Group.Select(found.ProxyName).Map(change => (found.Group, Change: change)));

        // Act. Not cancellable: once the change is on its way to the engine, the outcome must be known and
        // recorded even if the caller has gone.
        var outcome = await decision
            .Check(decided => decided.Change.IsNoOp
                ? Task.FromResult(UnitResult.Success<Error>())
                : proxyGroups.ApplyAsync(decided.Change, CancellationToken.None))
            .Tap(decided =>
            {
                if (!decided.Change.IsNoOp)
                {
                    events.Add(decided.Change.ToEvent(timeProvider.GetUtcNow()));
                }
            })

            // Answer with what the engine now reports. If it cannot be read back, the change still happened,
            // so the group as decided is the best available answer.
            .Map(async decided => (await proxyGroups.GetAsync(decided.Group.Name, CancellationToken.None))
                .GetValueOrDefault(decided.Group)
                .ToDto());

        return (trace.Complete(outcome), events);
    }
}
