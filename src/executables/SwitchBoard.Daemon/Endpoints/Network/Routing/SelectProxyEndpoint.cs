using FastEndpoints;
using FluentValidation;
using Microsoft.AspNetCore.Http.HttpResults;
using SwitchBoard.Daemon.Http;
using SwitchBoard.Daemon.Security;
using SwitchBoard.Network.Contracts.Routing;
using SwitchBoard.Platform.Abstractions.Messaging;
using SwitchBoard.Platform.Contracts.Access;
using Wolverine;

namespace SwitchBoard.Daemon.Endpoints.Network.Routing;

public sealed class SelectProxyRequest
{
    /// <summary>The proxy group, taken from the route and from nowhere else.</summary>
    [DontBind(Source.QueryParam | Source.FormField)]
    public string GroupName { get; set; } = string.Empty;

    /// <summary>The member to select, taken from the body and from nowhere else.</summary>
    [DontBind(BodyOnly.Not)]
    public string Proxy { get; set; } = string.Empty;
}

public sealed class SelectProxyRequestValidator : Validator<SelectProxyRequest>
{
    public SelectProxyRequestValidator()
    {
        RuleFor(request => request.GroupName).NotEmpty().MaximumLength(ProxyNameConsts.MaxLength);
        RuleFor(request => request.Proxy).NotEmpty().MaximumLength(ProxyNameConsts.MaxLength);
    }
}

public sealed class SelectProxyEndpoint(IMessageBus bus)
    : Endpoint<SelectProxyRequest, Results<Ok<ProxyGroupDto>, ProblemHttpResult>>
{
    public override void Configure()
    {
        Put("/v1/network/routing/proxy-groups/{groupName}/selection");
        Permissions(PermissionClaims.For(AccessPermissions.Control));
    }

    public override Task<Results<Ok<ProxyGroupDto>, ProblemHttpResult>> ExecuteAsync(SelectProxyRequest req, CancellationToken ct) =>
        bus.RequestAsync(new SelectProxy(req.GroupName, req.Proxy, User.ToActor()), ct).ToHttpResult();
}
