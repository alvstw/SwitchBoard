using System.Text.Json.Serialization;
using FastEndpoints;
using FluentValidation;
using Microsoft.AspNetCore.Http.HttpResults;
using SwitchBoard.Daemon.Http;
using SwitchBoard.Daemon.Security;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Platform.Abstractions.Messaging;
using SwitchBoard.Platform.Contracts.Access;
using Wolverine;

namespace SwitchBoard.Daemon.Endpoints.Network.Engine;

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed class RestartEngineRequest
{
    // SECURITY INVARIANT: the request key comes only from the route. JSON and query properties cannot
    // redirect a submission/replay to an operation other than the route identifies.
    [RouteParam]
    public Guid RequestId { get; set; }

    [DontBind(BodyOnly.Not)]
    public Guid OperationId { get; set; }

    [DontBind(BodyOnly.Not)]
    public RestartIntentRequest? Intent { get; set; }
}

public sealed class RestartEngineRequestValidator : Validator<RestartEngineRequest>
{
    public RestartEngineRequestValidator()
    {
        RuleFor(request => request.Intent!).NotNull().SetValidator(new RestartIntentRequestValidator());
    }
}

public sealed class RestartEngineEndpoint(IMessageBus bus)
    : Endpoint<RestartEngineRequest, Results<Ok<RestartOperationDto>, Accepted<RestartOperationDto>, ProblemHttpResult>>
{
    public override void Configure()
    {
        Put("/v1/network/engine/restart-operations/{requestId}");
        // SECURITY INVARIANT: submission and every replay require a current Administer grant, including
        // recovery by another administrator. Correlation identifiers are never bearer authorization.
        Permissions(PermissionClaims.For(AccessPermissions.Administer));
    }

    public override async Task<Results<Ok<RestartOperationDto>, Accepted<RestartOperationDto>, ProblemHttpResult>> ExecuteAsync(
        RestartEngineRequest req, CancellationToken ct)
    {
        var result = await bus.RequestAsync(new RestartEngine(req.RequestId, req.OperationId, req.Intent!.ToDto(), User.ToActor()), ct);
        if (!result.TryGetValue(out var operation, out var error))
        {
            return error.ToProblem();
        }

        return operation.State == RestartOperationState.Accepted
            ? TypedResults.Accepted<RestartOperationDto>(uri: (string?)null, value: operation)
            : TypedResults.Ok(operation);
    }
}
