using CSharpFunctionalExtensions;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.DependencyInjection;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Platform.Abstractions.Storage;
using SwitchBoard.Platform.Application;
using SwitchBoard.Platform.Application.Audit;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Domain.Audit;
using SwitchBoard.Platform.Internal.Audit;
using SwitchBoard.Platform.Persistence;
using SwitchBoard.Platform.Persistence.Storage;

namespace SwitchBoard.Integration.Tests;

/// <summary>Only the Platform store, on a test-owned SQLite file: no host, Network, engine or native source.</summary>
public sealed class OperationAuditPersistenceTests
{
    private const string LegacyMigration = "20261011120110_CreateAccessTokensAndAuditTrail";
    private const string LegacyLink = "4a8b149f2c91b5ea5cd9066d31e001cd2260cb2be1b1c69e5249f698868f32a2";
    private static readonly Guid RequestId = Guid.Parse("0192f0c1-a2b3-7c4d-8e5f-60718293a4b6");
    private static readonly Guid OperationId = Guid.Parse("0192f0c1-a2b3-7c4d-8e5f-60718293a4b7");
    private static readonly DateTimeOffset Now = new(2026, 12, 10, 8, 0, 0, TimeSpan.Zero);

    private static ControlAuditEntry Entry(ControlOutcome outcome = ControlOutcome.Accepted) => ControlAuditEntry.Record(
        ControlAuditEntryId.New(Now), Now, Actor.ForLocalOperator("operator").Value,
        new ControlAction(ControlActionKind.RestartEngine, "engine", "restart"), outcome,
        "The operation was accepted; completion has not been observed.", RequestId, OperationId);

    // SECURITY INVARIANT: migration never re-encodes historical entries. New v2 entries follow their exact
    // retained v1 links, including across close/reopen and retention of the mixed-version trail.
    [Fact]
    public async Task Migration_preserves_v1_bytes_and_v2_survives_reopen_and_retention()
    {
        await using var store = new AuditStore();
        await store.WithContextAsync(db => db.GetService<IMigrator>().MigrateAsync(LegacyMigration));
        await store.ExecuteAsync("""
            INSERT INTO control_audit_entries
                (id, sequence, occurred_at, actor_kind, actor_name, action, target, previous_value, requested_value, outcome, link)
            VALUES ('0192f0c1-a2b3-7c4d-8e5f-60718293a4b5', 1, 1791619200123, 2, 'operator', 6,
                'recovery mode', 'Off', 'Watch', 1, @link);
            INSERT INTO control_audit_chain_end (id, sequence) VALUES (1, 1);
            """, ("@link", Convert.FromHexString(LegacyLink)));

        await store.WithContextAsync(db => db.Database.MigrateAsync());
        await store.WithContextAsync(db =>
        {
            Assert.False(db.Database.HasPendingModelChanges());
            return Task.CompletedTask;
        });
        await store.WithAuditAsync(repository => repository.AppendAsync(Entry(), CancellationToken.None));
        Assert.True((await store.VerifyAsync()).Intact);
        Assert.Equal(LegacyLink, await store.ScalarAsync("SELECT lower(hex(link)) FROM control_audit_entries WHERE sequence = 1"));

        // Every call has a fresh provider/context; close this file's pools as well to force physical reopen.
        StorePools.CloseFor(store.DatabasePath);
        var held = await store.WithAuditAsync(repository => repository.GetRecentAsync(10, CancellationToken.None));
        Assert.Equal(2, held.Count);
        Assert.Equal((RequestId, OperationId, 2), (held[0].RequestId, held[0].OperationId, held[0].EncodingVersion));
        Assert.Equal(ControlOutcome.Accepted, held[0].Outcome);
        Assert.Equal(1, held[1].EncodingVersion);
        Assert.Null(held[1].RequestId);
        Assert.Null(held[1].OperationId);
        Assert.Equal(2, (await store.VerifyAsync()).EntriesChecked);

        var retention = AuditRetention.Create(ControlAuditConsts.LowestRetentionDays, ControlAuditConsts.LowestCap).Value;
        var trimmed = await store.WithAuditAsync(repository => repository.TrimAsync(retention, Now, CancellationToken.None));
        Assert.Equal(1, trimmed.Value);
        var integrity = await store.VerifyAsync();
        Assert.True(integrity.Intact);
        Assert.Equal(1, integrity.EntriesChecked);
        Assert.Equal(LegacyLink, await store.ScalarAsync("SELECT lower(hex(link)) FROM control_audit_chain_start"));
        Assert.Equal(1, (await store.WithAuditAsync(repository => repository.GetExtentAsync(CancellationToken.None))).Dropped);
        Assert.Equal(RequestId, Assert.Single(await store.WithAuditAsync(repository => repository.GetRecentAsync(10, CancellationToken.None))).RequestId);
    }

    // SECURITY INVARIANT: all new DTO-visible fields are chained; altered or malformed stored identifiers
    // and unknown/incoherent versions are a break, never an intact legacy trail or an exception.
    [Theory]
    [InlineData("request_id", "0192f0c1-a2b3-7c4d-8e5f-60718293a4b8")]
    [InlineData("operation_id", "0192f0c1-a2b3-7c4d-8e5f-60718293a4b8")]
    [InlineData("request_id", "not-an-identifier")]
    [InlineData("operation_id", "00000000-0000-0000-0000-000000000000")]
    [InlineData("request_id", "0192f0c1-a2b3-4c4d-8e5f-60718293a4b8")]
    [InlineData("operation_id", null)]
    [InlineData("encoding_version", 1)]
    [InlineData("encoding_version", 3)]
    [InlineData("encoding_version", "unknown")]
    public async Task Correlation_and_encoding_tampering_is_detected(string column, object? changed)
    {
        await using var store = new AuditStore();
        await store.WithContextAsync(db => db.Database.MigrateAsync());
        await store.WithAuditAsync(repository => repository.AppendAsync(Entry(), CancellationToken.None));
        Assert.True((await store.VerifyAsync()).Intact);
        await store.ExecuteAsync($"UPDATE control_audit_entries SET {column} = @value WHERE sequence = 1", ("@value", changed ?? DBNull.Value));
        var integrity = await store.VerifyAsync();
        Assert.False(integrity.Intact);
        Assert.Equal(new AuditBreak(1, AuditBreakKind.Altered), integrity.FirstBreak);
    }

    [Fact]
    public async Task Every_new_outcome_and_correlation_is_returned_by_the_audit_query()
    {
        await using var store = new AuditStore();
        await store.WithContextAsync(db => db.Database.MigrateAsync());
        foreach (var outcome in new[] { ControlOutcome.Accepted, ControlOutcome.Uncertain, ControlOutcome.Succeeded, ControlOutcome.Failed })
        {
            await store.WithAuditAsync(repository => repository.AppendAsync(Entry(outcome), CancellationToken.None));
        }

        var trail = await store.ReadAsync();
        Assert.Equal(new[] { ControlOutcome.Failed, ControlOutcome.Succeeded, ControlOutcome.Uncertain, ControlOutcome.Accepted }, trail.Value.Entries.Select(entry => entry.Outcome));
        Assert.All(trail.Value.Entries, dto => Assert.Equal((RequestId, OperationId, 2), (dto.RequestId, dto.OperationId, dto.EncodingVersion)));
        Assert.True((await store.VerifyAsync()).Intact);
    }

    private sealed class AuditStore : IAsyncDisposable
    {
        private readonly string _root = Directory.CreateTempSubdirectory("switchboard-operation-audit-tests-").FullName;
        public AuditStore() => Directory.CreateDirectory(Path.Combine(_root, "data"));

        public string DatabasePath => Path.Combine(_root, "data", SwitchBoardStorage.DatabaseFileName);

        private ServiceProvider Services()
        {
            var services = new ServiceCollection();
            services.AddLogging();
            services.AddPlatformModule();
            services.AddPlatformPersistence();
            services.Configure<StorageOptions>(options => options.DataDirectory = Path.Combine(_root, "data"));
            return services.BuildServiceProvider();
        }

        public async Task WithContextAsync(Func<SwitchBoardDbContext, Task> work)
        {
            await using var services = Services();
            await using var scope = services.CreateAsyncScope();
            await work(scope.ServiceProvider.GetRequiredService<SwitchBoardDbContext>());
        }

        public async Task WithAuditAsync(Func<IControlAuditRepository, Task> work)
        {
            await using var services = Services();
            await using var scope = services.CreateAsyncScope();
            await work(scope.ServiceProvider.GetRequiredService<IControlAuditRepository>());
        }

        public async Task<T> WithAuditAsync<T>(Func<IControlAuditRepository, Task<T>> work)
        {
            await using var services = Services();
            await using var scope = services.CreateAsyncScope();
            return await work(scope.ServiceProvider.GetRequiredService<IControlAuditRepository>());
        }

        public async Task<Result<ControlAuditTrailDto, Error>> ReadAsync()
        {
            await using var services = Services();
            await using var scope = services.CreateAsyncScope();
            return await GetRecentControlAuditHandler.Handle(new GetRecentControlAudit(10),
                scope.ServiceProvider.GetRequiredService<IControlAuditRepository>(),
                scope.ServiceProvider.GetRequiredService<IAuditIntegrityRecord>(), CancellationToken.None);
        }

        public async Task<AuditTrailIntegrity> VerifyAsync()
        {
            Result<AuditTrailIntegrity, Error> result = await WithAuditAsync(repository => repository.VerifyAsync(CancellationToken.None));
            Assert.True(result.IsSuccess);
            return result.Value;
        }

        public async Task ExecuteAsync(string sql, params (string Name, object Value)[] parameters)
        {
            await using var connection = new SqliteConnection($"Data Source={DatabasePath};Pooling=False");
            await connection.OpenAsync();
            await using var command = connection.CreateCommand();
            command.CommandText = sql;
            foreach (var (name, value) in parameters)
            {
                command.Parameters.AddWithValue(name, value);
            }

            await command.ExecuteNonQueryAsync();
        }

        public async Task<string?> ScalarAsync(string sql)
        {
            await using var connection = new SqliteConnection($"Data Source={DatabasePath};Pooling=False");
            await connection.OpenAsync();
            await using var command = connection.CreateCommand();
            command.CommandText = sql;
            return (string?)await command.ExecuteScalarAsync();
        }

        public ValueTask DisposeAsync()
        {
            StorePools.CloseFor(DatabasePath);
            Directory.Delete(_root, recursive: true);
            return ValueTask.CompletedTask;
        }
    }
}
