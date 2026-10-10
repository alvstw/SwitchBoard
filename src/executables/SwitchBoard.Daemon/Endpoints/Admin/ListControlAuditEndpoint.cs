using CSharpFunctionalExtensions;
using FastEndpoints;
using FluentValidation;
using Microsoft.AspNetCore.Http.HttpResults;
using SwitchBoard.Application.Contracts.Audit;
using SwitchBoard.Application.Messaging;
using SwitchBoard.Daemon.Http;
using SwitchBoard.Daemon.Security;
using SwitchBoard.Domain.Shared.Access;
using SwitchBoard.Domain.Shared.Audit;
using Wolverine;

namespace SwitchBoard.Daemon.Endpoints.Admin;

public sealed class ListControlAuditRequest
{
    public const int DefaultLimit = 50;

    /// <summary>How many entries to return, newest first.</summary>
    [QueryParam]
    public int Limit { get; set; } = DefaultLimit;
}

public sealed class ListControlAuditRequestValidator : Validator<ListControlAuditRequest>
{
    public ListControlAuditRequestValidator()
    {
        RuleFor(request => request.Limit).InclusiveBetween(1, ControlAuditConsts.MaxPageSize);
    }
}

public sealed record ListControlAuditResponse(IReadOnlyList<ControlAuditEntryDto> Entries);

public sealed class ListControlAuditEndpoint(IMessageBus bus)
    : Endpoint<ListControlAuditRequest, Results<Ok<ListControlAuditResponse>, ProblemHttpResult>>
{
    public override void Configure()
    {
        Get("/v1/admin/control-audit");
        Permissions(PermissionClaims.For(AccessPermissions.Administer));
    }

    public override Task<Results<Ok<ListControlAuditResponse>, ProblemHttpResult>> ExecuteAsync(
        ListControlAuditRequest req,
        CancellationToken ct) =>
        bus.RequestAsync(new GetRecentControlAudit(req.Limit), ct)
            .Map(entries => new ListControlAuditResponse(entries))
            .ToHttpResult();
}
