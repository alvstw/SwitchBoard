using System.Net;
using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using SwitchBoard.Daemon.Endpoints.Platform.Audit;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Internal.Engine;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Contracts.Audit;

namespace SwitchBoard.Daemon.Tests;

/// <summary>Real daemon/API/generated pipeline; the only operation authority here is a counting fake.</summary>
public sealed class RestartEndpointTests
{
    private const string ReserveRoute = "/v1/network/engine/restart-reservations";
    private static readonly DateTimeOffset At = new(2026, 10, 30, 0, 0, 0, TimeSpan.Zero);
    private static readonly Guid Request = Guid.CreateVersion7(At);
    private static readonly Guid Operation = Guid.CreateVersion7(At);
    private static readonly RestartIntentDto Intent = new(VerifiedNetworkState.Running, 8, 3);
    private static string SubmitRoute => $"/v1/network/engine/restart-operations/{Request}";

    [Fact]
    public async Task Default_production_port_refuses_both_calls_and_audits_known_no_effect()
    {
        using var factory = new DaemonFactory();
        using var client = await factory.CreateClientAsync(AccessPermissions.Administer);

        var reservation = await client.PostAsync(ReserveRoute, Json.Body(new { Intent }));
        var submission = await client.PutAsync(SubmitRoute, Submission());

        Assert.Equal(HttpStatusCode.ServiceUnavailable, reservation.StatusCode);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, submission.StatusCode);
        var entries = (await Audit(client)).Where(IsRestart).ToArray();
        Assert.Equal(2, entries.Length);
        Assert.All(entries, entry => Assert.Equal(ControlOutcome.Failed, entry.Outcome));
        Assert.Equal((Request, Operation), (entries[0].RequestId, entries[0].OperationId));
        Assert.Null(entries[1].RequestId);
        Assert.Empty(factory.Engine.Applied);
    }

    [Theory]
    [InlineData(AccessPermissions.Observe)]
    [InlineData(AccessPermissions.Control)]
    [InlineData(AccessPermissions.Observe | AccessPermissions.Control)]
    public async Task Observe_and_Control_cannot_reserve_submit_or_replay(AccessPermissions permission)
    {
        using var factory = new DaemonFactory();
        var gateway = Install(factory);
        using var administrator = await factory.CreateClientAsync(AccessPermissions.Administer);
        Assert.Equal(HttpStatusCode.OK, (await administrator.PostAsync(ReserveRoute, Json.Body(new { Intent }))).StatusCode);
        Assert.Equal(HttpStatusCode.Accepted, (await administrator.PutAsync(SubmitRoute, Submission())).StatusCode);
        using var client = await factory.CreateClientAsync(permission);
        using var nobody = factory.CreateClient();

        Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsync(ReserveRoute, Json.Body(new { Intent }))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.PutAsync(SubmitRoute, Submission())).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await nobody.PostAsync(ReserveRoute, Json.Body(new { Intent }))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await nobody.PutAsync(SubmitRoute, Submission())).StatusCode);
        Assert.Equal(1, gateway.Reservations);
        Assert.Equal(1, gateway.Submissions);
        Assert.Equal(2, (await Audit(administrator)).Count(IsRestart));
        Assert.Empty(factory.Engine.Applied);
    }

    [Theory]
    [InlineData(RestartOperationState.Accepted, HttpStatusCode.Accepted, ControlOutcome.Accepted)]
    [InlineData(RestartOperationState.Completed, HttpStatusCode.OK, ControlOutcome.Succeeded)]
    [InlineData(RestartOperationState.Uncertain, HttpStatusCode.OK, ControlOutcome.Uncertain)]
    [InlineData(RestartOperationState.Failed, HttpStatusCode.OK, ControlOutcome.Failed)]
    public async Task Status_and_audit_follow_observed_disposition(RestartOperationState state, HttpStatusCode status, ControlOutcome outcome)
    {
        using var factory = new DaemonFactory();
        var gateway = Install(factory);
        gateway.State = state;
        using var client = await factory.CreateClientAsync(AccessPermissions.Administer);

        var reservation = await client.PostAsync(ReserveRoute, Json.Body(new { Intent }));
        var response = await client.PutAsync(SubmitRoute, Submission());

        Assert.Equal(HttpStatusCode.OK, reservation.StatusCode);
        var reserved = await reservation.ReadAsync<RestartReservationDto>();
        Assert.Equal((Request, Operation, Intent), (reserved.RequestId, reserved.OperationId, reserved.Intent));
        Assert.True(response.StatusCode == status,
            $"Expected {status}, received {response.StatusCode}: {await response.Content.ReadAsStringAsync()}");
        var observation = await response.ReadAsync<RestartOperationDto>();
        Assert.Equal((Request, Operation, Intent, state), (observation.RequestId, observation.OperationId, observation.Intent, observation.State));
        var entries = (await Audit(client)).Where(IsRestart).ToArray();
        Assert.Equal(outcome, entries[0].Outcome);
        Assert.Equal(ControlOutcome.Succeeded, entries[1].Outcome);
        Assert.Equal(ControlActionKind.ReserveEngineRestart, entries[1].Action);
        Assert.Equal((Request, Operation), (entries[0].RequestId, entries[0].OperationId));
        Assert.Empty(factory.Engine.Applied);
    }

    [Fact]
    public async Task Replay_is_authorized_and_audited_as_the_current_administrator()
    {
        using var factory = new DaemonFactory();
        Install(factory);
        var first = await factory.IssueTokenAsync(AccessPermissions.Administer);
        var second = await factory.IssueTokenAsync(AccessPermissions.Administer);
        using var original = factory.CreateClientWithToken(first.BearerToken);
        using var current = factory.CreateClientWithToken(second.BearerToken);
        Assert.Equal(HttpStatusCode.OK, (await original.PostAsync(ReserveRoute, Json.Body(new { Intent }))).StatusCode);
        Assert.Equal(HttpStatusCode.Accepted, (await original.PutAsync(SubmitRoute, Submission())).StatusCode);
        await factory.RevokeTokenAsync(first.Token.Id);

        Assert.Equal(HttpStatusCode.Unauthorized, (await original.PutAsync(SubmitRoute, Submission())).StatusCode);
        Assert.Equal(HttpStatusCode.Accepted, (await current.PutAsync(SubmitRoute, Submission())).StatusCode);

        var entries = (await Audit(current)).Where(entry => entry.Action == ControlActionKind.RestartEngine).ToArray();
        Assert.Equal(new[] { second.Token.Id, first.Token.Id }, entries.Select(entry => entry.Actor.TokenId!.Value));
        Assert.All(entries, entry => Assert.Equal(ActorKind.AccessToken, entry.Actor.Kind));
    }

    [Fact]
    public async Task Route_identity_and_body_values_cannot_be_replaced_from_other_sources()
    {
        using var factory = new DaemonFactory();
        var gateway = Install(factory);
        var issued = await factory.IssueTokenAsync(AccessPermissions.Administer);
        using var client = factory.CreateClientWithToken(issued.BearerToken);
        var forged = Guid.CreateVersion7(At);

        var response = await client.PutAsync(SubmitRoute + $"?requestId={forged}&operationId={forged}&intent.expectedGeneration=900&actor.kind=LocalOperator&actor.name=forged&source=forged",
            Json.Body(new { RequestId = forged, OperationId = Operation, Intent }));

        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        Assert.Equal((Request, Operation, Intent), gateway.LastSubmission);
        var entry = Assert.Single(await Audit(client), entry => entry.Action == ControlActionKind.RestartEngine);
        Assert.Equal(issued.Token.Id, entry.Actor.TokenId);
        Assert.Equal(Request, entry.RequestId);
    }

    [Theory]
    [InlineData("actor")]
    [InlineData("source")]
    public async Task Forged_actor_or_source_body_properties_are_refused(string property)
    {
        using var factory = new DaemonFactory();
        var gateway = Install(factory);
        using var client = await factory.CreateClientAsync(AccessPermissions.Administer);
        var body = new Dictionary<string, object?> { ["intent"] = Intent, [property] = new { kind = "LocalOperator", name = "forged" } };
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsync(ReserveRoute, Json.Body(body))).StatusCode);
        body["operationId"] = Operation;
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PutAsync(SubmitRoute, Json.Body(body))).StatusCode);
        Assert.Equal(0, gateway.Reservations);
        Assert.Equal(0, gateway.Submissions);
        Assert.DoesNotContain(await Audit(client), IsRestart);
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("""{"intent":null}""")]
    [InlineData("""{"intent":{"expectedState":"Stopped","expectedGeneration":8,"expectedFencingEpoch":3}}""")]
    [InlineData("""{"intent":{"expectedState":"running","expectedGeneration":8,"expectedFencingEpoch":3}}""")]
    [InlineData("""{"intent":{"expectedState":2,"expectedGeneration":8,"expectedFencingEpoch":3}}""")]
    [InlineData("""{"intent":{"expectedState":"Running","expectedGeneration":0,"expectedFencingEpoch":3}}""")]
    [InlineData("""{"intent":{"expectedState":"Running","expectedGeneration":8,"expectedFencingEpoch":-1}}""")]
    [InlineData("""{"intent":{"expectedState":"Running","expectedGeneration":8,"expectedFencingEpoch":3,"yaml":"private"}}""")]
    [InlineData("""{"intent":{"expectedState":"Running","expectedState":"Sealed","expectedGeneration":8,"expectedFencingEpoch":3}}""")]
    [InlineData("""{"intent":{"expectedState":"Running","expectedGeneration":8,"expectedFencingEpoch":3},"intent":null}""")]
    public async Task Malformed_closed_reservation_body_is_refused_before_gateway(string body)
    {
        using var factory = new DaemonFactory();
        var gateway = Install(factory);
        using var client = await factory.CreateClientAsync(AccessPermissions.Administer);

        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsync(ReserveRoute, Raw(body))).StatusCode);
        Assert.Equal(0, gateway.Reservations);
        Assert.Equal(0, gateway.Submissions);
        Assert.Empty(factory.Engine.Applied);
    }

    [Fact]
    public async Task Oversized_or_invalid_identifiers_never_reach_gateway()
    {
        using var factory = new DaemonFactory();
        var gateway = Install(factory);
        using var client = await factory.CreateClientAsync(AccessPermissions.Administer);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsync(ReserveRoute,
            Json.Body(new { intent = new { expectedState = new string('R', 4096), expectedGeneration = 8, expectedFencingEpoch = 3 } }))).StatusCode);
        foreach (var id in new[] { Guid.Empty, Guid.NewGuid() })
        {
            Assert.Equal(HttpStatusCode.BadRequest, (await client.PutAsync(SubmitRoute, Json.Body(new { operationId = id, Intent }))).StatusCode);
            Assert.Equal(HttpStatusCode.BadRequest, (await client.PutAsync($"/v1/network/engine/restart-operations/{id}", Submission())).StatusCode);
        }

        Assert.Equal(HttpStatusCode.BadRequest, (await client.PutAsync(SubmitRoute,
            Raw("""{"operationId":"not-an-id","intent":{"expectedState":"Running","expectedGeneration":8,"expectedFencingEpoch":3}}"""))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PutAsync("/v1/network/engine/restart-operations/not-an-id", Submission())).StatusCode);
        Assert.Equal(0, gateway.Submissions);
        Assert.Equal(0, gateway.Reservations);
    }

    [Fact]
    public async Task Duplicate_submission_properties_and_unknown_nested_values_are_refused()
    {
        using var factory = new DaemonFactory();
        var gateway = Install(factory);
        using var client = await factory.CreateClientAsync(AccessPermissions.Administer);
        var duplicate = $$"""
            {
                "operationId":"{{Operation}}", "operationId":"{{Guid.CreateVersion7(At)}}",
                "intent":{"expectedState":"Running","expectedGeneration":8,"expectedFencingEpoch":3}
            }
            """;
        var unknown = $$"""
            {
                "operationId":"{{Operation}}",
                "intent":{"expectedState":"Running","expectedGeneration":8,"expectedFencingEpoch":3,"path":"private"}
            }
            """;

        Assert.Equal(HttpStatusCode.BadRequest, (await client.PutAsync(SubmitRoute, Raw(duplicate))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PutAsync(SubmitRoute, Raw(unknown))).StatusCode);
        Assert.Equal(0, gateway.Submissions);
        Assert.Empty(factory.Engine.Applied);
    }

    [Fact]
    public async Task Conclusive_refusal_is_conflict_and_lost_reply_is_uncertain()
    {
        using var factory = new DaemonFactory();
        var gateway = Install(factory);
        using var client = await factory.CreateClientAsync(AccessPermissions.Administer);
        gateway.Refuse = true;
        Assert.Equal(HttpStatusCode.Conflict, (await client.PutAsync(SubmitRoute, Submission())).StatusCode);
        gateway.Refuse = false;
        gateway.LoseReply = true;

        var response = await client.PutAsync(SubmitRoute, Submission());

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(RestartOperationState.Uncertain, (await response.ReadAsync<RestartOperationDto>()).State);
        var entries = (await Audit(client)).Where(entry => entry.Action == ControlActionKind.RestartEngine).ToArray();
        Assert.Equal(new[] { ControlOutcome.Uncertain, ControlOutcome.Rejected }, entries.Select(entry => entry.Outcome));
        Assert.DoesNotContain("private wire error", await response.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        Assert.Empty(factory.Engine.Applied);
    }

    private static Gateway Install(DaemonFactory factory)
    {
        var gateway = new Gateway();
        factory.Watchers.Add(services =>
        {
            services.RemoveAll<IRestartOperationGateway>();
            services.AddSingleton<IRestartOperationGateway>(gateway);
        });
        return gateway;
    }

    private static bool IsRestart(ControlAuditEntryDto entry) => entry.Action is ControlActionKind.RestartEngine or ControlActionKind.ReserveEngineRestart;

    private static async Task<IReadOnlyList<ControlAuditEntryDto>> Audit(HttpClient client) =>
        (await (await client.GetAsync("/v1/platform/audit")).ReadAsync<ListControlAuditResponse>()).Entries;

    private static HttpContent Submission() => Json.Body(new { OperationId = Operation, Intent });

    private static StringContent Raw(string body) => new(body, Encoding.UTF8, "application/json");

    private sealed record UnknownReservationError() : BusinessRuleError("The Restart reservation is unknown or retired.");

    private sealed class Gateway : IRestartOperationGateway
    {
        public int Reservations { get; private set; }
        public int Submissions { get; private set; }
        public RestartOperationState State { get; set; } = RestartOperationState.Accepted;
        public bool Refuse { get; set; }
        public bool LoseReply { get; set; }
        public (Guid Request, Guid Operation, RestartIntentDto Intent)? LastSubmission { get; private set; }

        public Task<RestartReservationReply> ReserveAsync(RestartIntent intent, CancellationToken cancellationToken)
        {
            Reservations++;
            return Task.FromResult<RestartReservationReply>(new RestartReservationReply.Received(RestartReservation.Create(
                RestartRequestId.Create(Request).Value, RestartOperationId.Create(Operation).Value, intent, At, At.AddMinutes(1)).Value));
        }

        public Task<RestartSubmissionReply> SubmitOrReadAsync(RestartRequestId requestId, RestartOperationId operationId,
            RestartIntent intent, CancellationToken cancellationToken)
        {
            Submissions++;
            LastSubmission = (requestId.Value, operationId.Value, new RestartIntentDto(intent.ExpectedState, intent.ExpectedGeneration, intent.ExpectedFencingEpoch));
            if (Refuse)
            {
                return Task.FromResult<RestartSubmissionReply>(new RestartSubmissionReply.KnownNotSubmitted(new UnknownReservationError()));
            }

            if (LoseReply)
            {
                throw new TimeoutException("private wire error");
            }

            return Task.FromResult<RestartSubmissionReply>(new RestartSubmissionReply.Received(RestartOperationObservation.Create(
                requestId, operationId, intent, State, At, State == RestartOperationState.Failed ? RestartOperationReason.ExecutionFailed
                    : State == RestartOperationState.Uncertain ? RestartOperationReason.ObservationUnavailable : null).Value));
        }
    }
}
