using System.Globalization;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Internal.Engine;
using SwitchBoard.Platform.Abstractions.Audit;
using SwitchBoard.Platform.Contracts.Audit;

namespace SwitchBoard.Integration.Tests;

/// <summary>
/// Temporary SQLite protocol authority and counting effects only. These cases exercise the real generated
/// message/audit pipeline; they prove no broker authentication, native restart, guard or retention policy.
/// All fake authority tables live in their own test file, never the product store.
/// </summary>
public sealed class RestartOperationProtocolTests
{
    private static readonly DateTimeOffset At = new(2026, 10, 30, 0, 0, 0, TimeSpan.Zero);
    private static readonly ActorDto First = new(ActorKind.LocalOperator, null, "first-operator");
    private static readonly ActorDto Current = new(ActorKind.LocalOperator, null, "current-operator");
    private static readonly RestartIntentDto Intent = new(VerifiedNetworkState.Running, 8, 3);

    [Fact]
    public async Task Reserve_submit_complete_and_exact_replay_have_one_counting_effect()
    {
        await using var fixture = await ProtocolFixture.CreateAsync();
        var gateway = fixture.Open();
        await using var store = await Store(gateway);

        var reserved = (await store.RequestAsync(new ReserveEngineRestart(Intent, First))).Value;
        Assert.Equal(0, await fixture.Effects());
        var submitted = (await store.RequestAsync(Submit(reserved, First))).Value;
        Assert.Equal(RestartOperationState.Accepted, submitted.State);
        Assert.Equal(ControlOutcome.Accepted, (await Audit(store))[0].Outcome);
        await fixture.Complete(reserved.RequestId);
        var completed = (await store.RequestAsync(Submit(reserved, Current))).Value;
        var replay = (await store.RequestAsync(Submit(reserved, First))).Value;

        Assert.Equal(RestartOperationState.Completed, completed.State);
        Assert.Equal(completed, replay);
        Assert.Equal(1, await fixture.Effects());
        var audit = await Audit(store);
        Assert.Equal(new[] { ControlOutcome.Succeeded, ControlOutcome.Succeeded, ControlOutcome.Accepted, ControlOutcome.Succeeded },
            audit.Select(entry => entry.Outcome));
        Assert.Equal(new[] { First, Current, First, First }, audit.Select(entry => entry.Actor));
        Assert.All(audit, entry =>
        {
            Assert.Equal(reserved.RequestId, entry.RequestId);
            Assert.Equal(reserved.OperationId, entry.OperationId);
        });
        Assert.Empty(store.Engine.Applied);
    }

    [Fact]
    public async Task Lost_acceptance_and_completion_replies_reconcile_after_reopen_without_another_effect()
    {
        await using var fixture = await ProtocolFixture.CreateAsync();
        var gateway = fixture.Open();
        await using var store = await Store(gateway);
        var reserved = (await store.RequestAsync(new ReserveEngineRestart(Intent, First))).Value;
        gateway.LoseNextReply = true;

        var lostAcceptance = (await store.RequestAsync(Submit(reserved, First))).Value;
        Assert.Equal(RestartOperationState.Uncertain, lostAcceptance.State);
        Assert.Equal(1, await fixture.Effects());

        // A new fake connection and a second started composition read persisted custody, not memory.
        var secondGateway = fixture.Open();
        await using var reopened = await TemporaryStore.OpenAsync(store.DataDirectory,
            services => services.AddSingleton<IRestartOperationGateway>(secondGateway));
        var accepted = (await reopened.RequestAsync(Submit(reserved, Current))).Value;
        Assert.Equal(RestartOperationState.Accepted, accepted.State);
        await fixture.Complete(reserved.RequestId);
        secondGateway.LoseNextReply = true;
        var lostCompletion = (await reopened.RequestAsync(Submit(reserved, Current))).Value;
        Assert.Equal(RestartOperationState.Uncertain, lostCompletion.State);
        var completed = (await reopened.RequestAsync(Submit(reserved, Current))).Value;

        Assert.Equal(RestartOperationState.Completed, completed.State);
        Assert.Equal((reserved.RequestId, reserved.OperationId, reserved.Intent), (completed.RequestId, completed.OperationId, completed.Intent));
        Assert.Equal(1, await fixture.Effects());
        Assert.Equal(new[] { ControlOutcome.Succeeded, ControlOutcome.Uncertain, ControlOutcome.Accepted, ControlOutcome.Uncertain, ControlOutcome.Succeeded },
            (await Audit(reopened)).Select(entry => entry.Outcome));
    }

    [Fact]
    public async Task Changed_intent_or_ids_refuse_before_effect_and_do_not_rebind_the_reservation()
    {
        await using var fixture = await ProtocolFixture.CreateAsync();
        await using var store = await Store(fixture.Open());
        var reserved = (await store.RequestAsync(new ReserveEngineRestart(Intent, First))).Value;
        var original = Submit(reserved, First);
        foreach (var changed in new[]
        {
            original with { RequestId = Guid.CreateVersion7(At) },
            original with { OperationId = Guid.CreateVersion7(At) },
            original with { Intent = Intent with { ExpectedState = VerifiedNetworkState.Sealed } },
            original with { Intent = Intent with { ExpectedGeneration = 9 } },
            original with { Intent = Intent with { ExpectedFencingEpoch = 4 } },
        })
        {
            var refusal = await store.RequestAsync(changed);
            Assert.IsType<ReservationRefusedError>(refusal.Error);
            Assert.Equal(ControlOutcome.Rejected, (await Audit(store))[0].Outcome);
        }

        Assert.Equal(0, await fixture.Effects());
        Assert.Equal(RestartOperationState.Accepted, (await store.RequestAsync(original)).Value.State);
        Assert.IsType<ReservationRefusedError>((await store.RequestAsync(original with
        {
            Intent = Intent with { ExpectedGeneration = 9 },
        })).Error);
        Assert.Equal(1, await fixture.Effects());
    }

    [Fact]
    public async Task Concurrent_duplicate_submissions_are_arbitrated_by_SQLite_and_count_once()
    {
        await using var fixture = await ProtocolFixture.CreateAsync();
        var firstGateway = fixture.Open();
        var secondGateway = fixture.Open();
        await using var store = await Store(firstGateway);
        var reserved = (await store.RequestAsync(new ReserveEngineRestart(Intent, First))).Value;
        var request = RestartRequestId.Create(reserved.RequestId).Value;
        var operation = RestartOperationId.Create(reserved.OperationId).Value;
        var intent = RestartIntent.Create(Intent.ExpectedState, Intent.ExpectedGeneration, Intent.ExpectedFencingEpoch).Value;
        var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var contenders = new[] { firstGateway, secondGateway }.Select(gateway => Task.Run(async () =>
        {
            await start.Task;
            return await gateway.SubmitOrReadAsync(request, operation, intent, CancellationToken.None);
        })).ToArray();
        start.SetResult();

        var answers = await Task.WhenAll(contenders).WaitAsync(TimeSpan.FromSeconds(10));

        Assert.All(answers, answer => Assert.Equal(RestartOperationState.Accepted,
            Assert.IsType<RestartSubmissionReply.Received>(answer).Observation.State));
        Assert.Equal(1, await fixture.Effects());
        Assert.Equal(1, await fixture.Reservations());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Deleting_or_retiring_a_key_never_recreates_it_on_submission(bool acceptedBeforeRetiring)
    {
        await using var fixture = await ProtocolFixture.CreateAsync();
        await using var store = await Store(fixture.Open());
        var reserved = (await store.RequestAsync(new ReserveEngineRestart(Intent, First))).Value;
        if (acceptedBeforeRetiring)
        {
            Assert.True((await store.RequestAsync(Submit(reserved, First))).IsSuccess);
            await fixture.Complete(reserved.RequestId);
        }

        await fixture.Retire(reserved.RequestId);
        var refused = await store.RequestAsync(Submit(reserved, Current));

        Assert.IsType<ReservationRefusedError>(refused.Error);
        Assert.Equal(0, await fixture.Reservations());
        Assert.Equal(acceptedBeforeRetiring ? 1 : 0, await fixture.Effects());
        Assert.Equal(ControlOutcome.Rejected, (await Audit(store))[0].Outcome);
    }

    [Fact]
    public async Task Caller_disconnect_does_not_cancel_committed_custody_and_reopen_recovers_completion()
    {
        await using var fixture = await ProtocolFixture.CreateAsync();
        var gateway = fixture.Open();
        await using var store = await Store(gateway);
        var reserved = (await store.RequestAsync(new ReserveEngineRestart(Intent, First))).Value;
        using var caller = new CancellationTokenSource();
        gateway.AfterCommit = caller.Cancel;
        gateway.CancelWaitAfterCommit = true;

        await Record.ExceptionAsync(() => store.RequestAsync(Submit(reserved, First), caller.Token));

        Assert.True(caller.IsCancellationRequested);
        Assert.Equal(1, await fixture.Effects());
        Assert.Equal(ControlOutcome.Uncertain, (await Audit(store))[0].Outcome);
        await fixture.Complete(reserved.RequestId);
        await using var reopened = await TemporaryStore.OpenAsync(store.DataDirectory,
            services => services.AddSingleton<IRestartOperationGateway>(fixture.Open()));
        var recovered = await reopened.RequestAsync(Submit(reserved, Current));
        Assert.Equal(RestartOperationState.Completed, recovered.Value.State);
        Assert.Equal(1, await fixture.Effects());
        Assert.Equal(ControlOutcome.Succeeded, (await Audit(reopened))[0].Outcome);
    }

    [Fact]
    public async Task Unexpected_after_commit_defect_is_audited_uncertain_and_propagates_without_private_text()
    {
        await using var fixture = await ProtocolFixture.CreateAsync();
        var gateway = fixture.Open();
        await using var store = await Store(gateway);
        var reserved = (await store.RequestAsync(new ReserveEngineRestart(Intent, First))).Value;
        gateway.DefectAfterCommit = new InvalidOperationException("private wire/engine detail");

        Assert.Same(gateway.DefectAfterCommit, await Assert.ThrowsAsync<InvalidOperationException>(() => store.RequestAsync(Submit(reserved, First))));

        var entry = (await Audit(store))[0];
        Assert.Equal(ControlOutcome.Uncertain, entry.Outcome);
        Assert.Equal(ControlActionTrace.OperationUncertainReason, entry.Reason);
        Assert.Equal((reserved.RequestId, reserved.OperationId), (entry.RequestId, entry.OperationId));
        Assert.Equal(1, await fixture.Effects());
    }

    [Fact]
    public async Task Lost_reservation_reply_audits_uncertain_without_ids_and_never_submits_an_effect()
    {
        await using var fixture = await ProtocolFixture.CreateAsync();
        var gateway = fixture.Open();
        gateway.LoseReservationReply = true;
        await using var store = await Store(gateway);

        var lost = await store.RequestAsync(new ReserveEngineRestart(Intent, First));

        Assert.IsAssignableFrom<UnavailableError>(lost.Error);
        Assert.Equal(1, await fixture.Reservations());
        Assert.Equal(0, await fixture.Effects());
        var entry = Assert.Single(await Audit(store));
        Assert.Equal(ControlOutcome.Uncertain, entry.Outcome);
        Assert.Null(entry.RequestId);
        Assert.Null(entry.OperationId);
    }

    private static Task<TemporaryStore> Store(IRestartOperationGateway gateway) =>
        TemporaryStore.CreateAsync(services: services => services.AddSingleton(gateway));

    private static RestartEngine Submit(RestartReservationDto reservation, ActorDto actor) =>
        new(reservation.RequestId, reservation.OperationId, reservation.Intent, actor);

    private static async Task<IReadOnlyList<ControlAuditEntryDto>> Audit(TemporaryStore store) =>
        (await store.RequestAsync(new GetRecentControlAudit(50))).Value.Entries;

    private sealed record ReservationRefusedError() : BusinessRuleError("The Restart reservation is unknown, retired or does not match the retained intent.");

    private sealed class ProtocolFixture : IAsyncDisposable
    {
        private readonly string _directory = Directory.CreateTempSubdirectory("switchboard-restart-protocol-").FullName;
        private string DatabasePath => Path.Combine(_directory, "counting-broker.sqlite");

        public static async Task<ProtocolFixture> CreateAsync()
        {
            var fixture = new ProtocolFixture();
            await using var connection = await fixture.Connect();
            await using var command = connection.CreateCommand();
            command.CommandText = """
                CREATE TABLE reservations (
                    request_id TEXT NOT NULL PRIMARY KEY,
                    operation_id TEXT NOT NULL UNIQUE,
                    expected_state INTEGER NOT NULL CHECK(expected_state IN (1,2)),
                    generation INTEGER NOT NULL CHECK(generation > 0),
                    epoch INTEGER NOT NULL CHECK(epoch > 0),
                    state INTEGER NOT NULL CHECK(state IN (0,1,2)));
                CREATE TABLE counting_effects (request_id TEXT NOT NULL PRIMARY KEY);
                """;
            await command.ExecuteNonQueryAsync();
            return fixture;
        }

        public SqliteGateway Open() => new(DatabasePath);

        private async Task<SqliteConnection> Connect()
        {
            var connection = new SqliteConnection($"Data Source={DatabasePath};Pooling=False;Default Timeout=5");
            await connection.OpenAsync();
            return connection;
        }

        public async Task<long> Effects() => await Count("SELECT count(*) FROM counting_effects");

        public async Task<long> Reservations() => await Count("SELECT count(*) FROM reservations");

        private async Task<long> Count(string sql)
        {
            await using var connection = await Connect();
            await using var command = connection.CreateCommand();
            command.CommandText = sql;
            return Convert.ToInt64(await command.ExecuteScalarAsync(), CultureInfo.InvariantCulture);
        }

        public async Task Complete(Guid request)
        {
            await using var connection = await Connect();
            await using var command = connection.CreateCommand();
            command.CommandText = "UPDATE reservations SET state=2 WHERE request_id=$request AND state=1";
            command.Parameters.AddWithValue("$request", request.ToString("D"));
            Assert.Equal(1, await command.ExecuteNonQueryAsync());
        }

        public async Task Retire(Guid request)
        {
            await using var connection = await Connect();
            await using var command = connection.CreateCommand();
            command.CommandText = "DELETE FROM reservations WHERE request_id=$request";
            command.Parameters.AddWithValue("$request", request.ToString("D"));
            Assert.Equal(1, await command.ExecuteNonQueryAsync());
        }

        public ValueTask DisposeAsync()
        {
            Directory.Delete(_directory, recursive: true);
            return ValueTask.CompletedTask;
        }
    }

    private sealed class SqliteGateway(string databasePath) : IRestartOperationGateway
    {
        public bool LoseNextReply { get; set; }
        public bool LoseReservationReply { get; set; }
        public bool CancelWaitAfterCommit { get; set; }
        public Action? AfterCommit { get; set; }
        public InvalidOperationException? DefectAfterCommit { get; set; }

        private async Task<SqliteConnection> Connect()
        {
            var connection = new SqliteConnection($"Data Source={databasePath};Pooling=False;Default Timeout=5");
            await connection.OpenAsync();
            return connection;
        }

        public async Task<RestartReservationReply> ReserveAsync(RestartIntent intent, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var request = RestartRequestId.Create(Guid.CreateVersion7(At)).Value;
            var operation = RestartOperationId.Create(Guid.CreateVersion7(At)).Value;
            await using var connection = await Connect();
            await using var command = connection.CreateCommand();
            command.CommandText = """
                INSERT INTO reservations(request_id,operation_id,expected_state,generation,epoch,state)
                VALUES($request,$operation,$expected,$generation,$epoch,0)
                """;
            Bind(command, request, operation, intent);
            await command.ExecuteNonQueryAsync(CancellationToken.None);
            if (LoseReservationReply)
            {
                return new RestartReservationReply.Uncertain();
            }

            return new RestartReservationReply.Received(RestartReservation.Create(request, operation, intent, At, At.AddMinutes(1)).Value);
        }

        public async Task<RestartSubmissionReply> SubmitOrReadAsync(RestartRequestId requestId, RestartOperationId operationId,
            RestartIntent intent, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            await using var connection = await Connect();
            using var transaction = connection.BeginTransaction(deferred: false);
            int state;
            await using (var read = connection.CreateCommand())
            {
                read.Transaction = transaction;
                read.CommandText = """
                    SELECT state FROM reservations WHERE request_id=$request AND operation_id=$operation
                    AND expected_state=$expected AND generation=$generation AND epoch=$epoch
                    """;
                Bind(read, requestId, operationId, intent);
                var found = await read.ExecuteScalarAsync(CancellationToken.None);
                // Submission only reads existing reserved identity. An unknown/deleted key never inserts.
                if (found is null)
                {
                    return new RestartSubmissionReply.KnownNotSubmitted(new ReservationRefusedError());
                }

                state = Convert.ToInt32(found, CultureInfo.InvariantCulture);
            }

            if (state == 0)
            {
                await using var accept = connection.CreateCommand();
                accept.Transaction = transaction;
                // Only the test's counting effect is represented here. The same SQLite transaction
                // arbitrates competing fake acceptances; this is no protocol for an external effect.
                accept.CommandText = """
                    UPDATE reservations SET state=1 WHERE request_id=$request AND state=0;
                    INSERT INTO counting_effects(request_id) VALUES($request);
                    """;
                accept.Parameters.AddWithValue("$request", requestId.Value.ToString("D"));
                await accept.ExecuteNonQueryAsync(CancellationToken.None);
                state = 1;
            }

            transaction.Commit();
            AfterCommit?.Invoke();
            if (DefectAfterCommit is { } defect)
            {
                throw defect;
            }

            if (CancelWaitAfterCommit)
            {
                throw new OperationCanceledException(cancellationToken);
            }

            if (LoseNextReply)
            {
                LoseNextReply = false;
                throw new TimeoutException("private synthetic transport detail");
            }

            return new RestartSubmissionReply.Received(RestartOperationObservation.Create(requestId, operationId, intent,
                state == 2 ? RestartOperationState.Completed : RestartOperationState.Accepted, At.AddSeconds(state)).Value);
        }

        private static void Bind(SqliteCommand command, RestartRequestId request, RestartOperationId operation, RestartIntent intent)
        {
            command.Parameters.AddWithValue("$request", request.Value.ToString("D"));
            command.Parameters.AddWithValue("$operation", operation.Value.ToString("D"));
            command.Parameters.AddWithValue("$expected", (int)intent.ExpectedState);
            command.Parameters.AddWithValue("$generation", intent.ExpectedGeneration);
            command.Parameters.AddWithValue("$epoch", intent.ExpectedFencingEpoch);
        }
    }
}
