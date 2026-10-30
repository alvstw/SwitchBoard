using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Platform.Contracts.Audit;

namespace SwitchBoard.Network.Application.Engine;

internal static class RestartInput
{
    internal static Result<RestartIntent, Error> Validate(RestartIntentDto? intent, ActorDto? actor)
    {
        // SECURITY INVARIANT: malformed/unknown actor metadata never reaches the gateway. This is shape
        // validation only; the program must derive the actor from its authenticated boundary.
        if (actor is null || !Enum.IsDefined(actor.Kind)
            || (actor.Kind == ActorKind.AccessToken ? actor.TokenId is null || actor.TokenId == Guid.Empty : actor.TokenId is not null)
            || string.IsNullOrWhiteSpace(actor.Name) || actor.Name.Length > ControlAuditConsts.MaxActorNameLength || actor.Name.Any(char.IsControl))
        {
            return new InvalidValueError("Restart requires a known authenticated actor with bounded printable metadata.");
        }

        return intent is null
            ? new InvalidValueError("Restart requires an explicit intent.")
            : RestartIntent.Create(intent.ExpectedState, intent.ExpectedGeneration, intent.ExpectedFencingEpoch);
    }
}
