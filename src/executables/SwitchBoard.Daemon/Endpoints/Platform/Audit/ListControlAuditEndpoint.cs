using CSharpFunctionalExtensions;
using FastEndpoints;
using FluentValidation;
using Microsoft.AspNetCore.Http.HttpResults;
using SwitchBoard.Daemon.Http;
using SwitchBoard.Daemon.Security;
using SwitchBoard.Platform.Abstractions.Messaging;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Contracts.Audit;
using Wolverine;

namespace SwitchBoard.Daemon.Endpoints.Platform.Audit;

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

/// <param name="Entries">The most recent entries, newest first.</param>
/// <param name="Dropped">How many entries the trail has dropped since it began, to stay within its window and its cap.</param>
/// <param name="OldestKeptAt">When the oldest entry the trail still holds occurred; <c>null</c> when it holds none.</param>
/// <param name="Integrity">
/// What the daemon's last verification of the trail's chain found: whether it is intact, as of when, how many
/// entries were checked, and the first break when it is not. <c>null</c> until the daemon has reached its
/// first. The daemon verifies as it starts and then once a day, not for this answer.
/// </param>
public sealed record ListControlAuditResponse(
    IReadOnlyList<ControlAuditEntryDto> Entries,
    long Dropped,
    DateTimeOffset? OldestKeptAt,
    AuditIntegrityDto? Integrity);

public sealed class ListControlAuditEndpoint(IMessageBus bus)
    : Endpoint<ListControlAuditRequest, Results<Ok<ListControlAuditResponse>, ProblemHttpResult>>
{
    public override void Configure()
    {
        Get("/v1/platform/audit");
        Permissions(PermissionClaims.For(AccessPermissions.Administer));
    }

    public override Task<Results<Ok<ListControlAuditResponse>, ProblemHttpResult>> ExecuteAsync(
        ListControlAuditRequest req,
        CancellationToken ct) =>
        bus.RequestAsync(new GetRecentControlAudit(req.Limit), ct)
            .Map(trail => new ListControlAuditResponse(trail.Entries, trail.Dropped, trail.OldestKeptAt, trail.Integrity))
            .ToHttpResult();
}
