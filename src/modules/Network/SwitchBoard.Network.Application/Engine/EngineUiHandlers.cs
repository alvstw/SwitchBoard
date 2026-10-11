using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Internal.Engine;
using SwitchBoard.Platform.Abstractions.Audit;
using Wolverine;

namespace SwitchBoard.Network.Application.Engine;

public static class GetEngineUiHandler
{
    public static Result<EngineUiDto, Error> Handle(GetEngineUi query, IEngineUiGateway gateway) =>
        gateway.GetStatus().ToDto();
}

public static class OpenEngineUiHandler
{
    public static async Task<(Result<EngineUiGrantDto, Error>, OutgoingMessages)> Handle(
        OpenEngineUi command,
        ControlActionTrace trace,
        IEngineUiGateway gateway,
        TimeProvider timeProvider,
        CancellationToken cancellation)
    {
        var events = new OutgoingMessages();
        var now = timeProvider.GetUtcNow();
        trace.ObservePreviousValue(gateway.GetStatus().State.ToString());

        var lifetime = command.LifetimeMinutes is { } minutes ? TimeSpan.FromMinutes(minutes) : (TimeSpan?)null;
        var opened = await EngineUiAccess.Grant(now, lifetime)
            .Bind(access => gateway.OpenAsync(access, cancellation).Map(status => (Access: access, Status: status)))
            .Tap(granted => events.Add(new EngineUiOpened(granted.Status.Address!, now, granted.Access.ExpiresAt)))
            .Map(granted => new EngineUiGrantDto(granted.Status.ToDto(), granted.Access.Secret.Value));

        return (trace.Complete(opened), events);
    }
}

public static class CloseEngineUiHandler
{
    public static async Task<(Result<EngineUiDto, Error>, OutgoingMessages)> Handle(
        CloseEngineUi command,
        ControlActionTrace trace,
        IEngineUiGateway gateway,
        TimeProvider timeProvider)
    {
        var events = new OutgoingMessages();
        var before = gateway.GetStatus();
        trace.ObservePreviousValue(before.State.ToString());

        // Not cancellable: a request to close must not be left half done because its caller went away.
        var after = await gateway.CloseAsync(CancellationToken.None);
        if (before.State == EngineUiState.Open)
        {
            events.Add(new EngineUiClosed(timeProvider.GetUtcNow()));
        }

        return (trace.Complete(Result.Success<EngineUiDto, Error>(after.ToDto())), events);
    }
}

internal static class EngineUiMappings
{
    public static EngineUiDto ToDto(this EngineUiStatus status) => new(
        status.State,
        status.Address,
        status.Address is null ? null : status.Address.TrimEnd('/') + "/ui/",
        status.ExpiresAt);
}
