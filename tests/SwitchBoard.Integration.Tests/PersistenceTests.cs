using CSharpFunctionalExtensions;
using Microsoft.Data.Sqlite;
using SwitchBoard.Domain.Access;
using SwitchBoard.Domain.Audit;
using SwitchBoard.Domain.Shared.Access;
using SwitchBoard.Domain.Shared.Audit;

namespace SwitchBoard.Integration.Tests;

public sealed class PersistenceTests
{
    private static readonly DateTimeOffset Now = new(2026, 10, 10, 8, 0, 0, 123, TimeSpan.Zero);

    private static (AccessToken Token, AccessTokenCredential Credential) NewToken(TimeSpan? lifetime = null)
    {
        var id = AccessTokenId.New(Now);
        var credential = AccessTokenCredential.Create(id);
        var token = AccessToken.Issue(
            id,
            AccessTokenName.Create("dashboard").Value,
            AccessPermissions.Observe | AccessPermissions.Control,
            credential.Secret.ComputeDigest(),
            Now,
            lifetime);
        return (token.Value, credential);
    }

    [Fact]
    public async Task Migrating_creates_the_schema_once_and_is_repeatable()
    {
        await using var store = await TemporaryStore.CreateAsync(migrate: false);

        var first = await store.MigrateAsync();
        var second = await store.MigrateAsync();

        Assert.Single(first);
        Assert.EndsWith("_InitialCreate", first[0], StringComparison.Ordinal);
        Assert.Empty(second);
    }

    [Fact]
    public async Task The_store_creates_its_directory_and_files_owner_only()
    {
        await using var store = await TemporaryStore.CreateAsync();
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        Assert.Equal(
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute,
            File.GetUnixFileMode(store.DataDirectory));
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(store.DatabasePath));
    }

    [Fact]
    public async Task A_directory_that_was_opened_up_is_closed_again_on_the_next_start()
    {
        await using var store = await TemporaryStore.CreateAsync();
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        File.SetUnixFileMode(store.DataDirectory, (UnixFileMode)0b111_101_101);
        File.SetUnixFileMode(store.DatabasePath, (UnixFileMode)0b110_100_100);

        await store.MigrateAsync();

        Assert.Equal((UnixFileMode)0b111_000_000, File.GetUnixFileMode(store.DataDirectory));
        Assert.Equal((UnixFileMode)0b110_000_000, File.GetUnixFileMode(store.DatabasePath));
    }

    [Fact]
    public async Task An_access_token_round_trips_with_every_field()
    {
        await using var store = await TemporaryStore.CreateAsync();
        var (token, credential) = NewToken(TimeSpan.FromDays(90));
        token.RecordUse(Now.AddMinutes(7));

        await store.InScopeAsync<IAccessTokenRepository>(repository => repository.AddAsync(token, CancellationToken.None));
        var found = await store.InScopeAsync<IAccessTokenRepository, Maybe<AccessToken>>(
            repository => repository.FindAsync(token.Id, CancellationToken.None));

        Assert.True(found.HasValue);
        var loaded = found.Value;
        Assert.NotSame(token, loaded);
        Assert.Equal(token.Id, loaded.Id);
        Assert.Equal(AccessTokenName.Create("dashboard").Value, loaded.Name);
        Assert.Equal(AccessPermissions.Observe | AccessPermissions.Control, loaded.Permissions);
        Assert.Equal(Now, loaded.IssuedAt);
        Assert.Equal(Now.AddDays(90), loaded.ExpiresAt);
        Assert.Equal(Now.AddMinutes(7), loaded.LastUsedAt);
        Assert.Null(loaded.RevokedAt);
        Assert.True(loaded.Authenticates(credential.Secret, Now));
    }

    [Fact]
    public async Task A_revocation_is_persisted()
    {
        await using var store = await TemporaryStore.CreateAsync();
        var (token, credential) = NewToken();
        await store.InScopeAsync<IAccessTokenRepository>(repository => repository.AddAsync(token, CancellationToken.None));

        await store.InScopeAsync<IAccessTokenRepository>(async repository =>
        {
            var found = (await repository.FindAsync(token.Id, CancellationToken.None)).Value;
            Assert.True(found.Revoke(Now.AddHours(1)).HasValue);
            await repository.UpdateAsync(found, CancellationToken.None);
        });

        var list = await store.InScopeAsync<IAccessTokenRepository, IReadOnlyList<AccessToken>>(
            repository => repository.GetListAsync(CancellationToken.None));
        var loaded = Assert.Single(list);
        Assert.Equal(Now.AddHours(1), loaded.RevokedAt);
        Assert.False(loaded.Authenticates(credential.Secret, Now.AddHours(2)));
    }

    [Fact]
    public async Task A_token_that_was_never_stored_is_absent_rather_than_null()
    {
        await using var store = await TemporaryStore.CreateAsync();

        var found = await store.InScopeAsync<IAccessTokenRepository, Maybe<AccessToken>>(
            repository => repository.FindAsync(AccessTokenId.New(Now), CancellationToken.None));

        Assert.True(found.HasNoValue);
    }

    // SECURITY INVARIANT: reading the database must never yield a usable token.
    [Fact]
    public async Task The_database_holds_a_digest_and_never_the_secret()
    {
        await using var store = await TemporaryStore.CreateAsync();
        var (token, credential) = NewToken();
        await store.InScopeAsync<IAccessTokenRepository>(repository => repository.AddAsync(token, CancellationToken.None));
        SqliteConnection.ClearAllPools();

        await using var connection = new SqliteConnection($"Data Source={store.DatabasePath};Mode=ReadOnly");
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT secret_digest FROM access_tokens";
        var stored = (byte[])(await command.ExecuteScalarAsync())!;

        Assert.Equal(credential.Secret.ComputeDigest().ToArray(), stored);

        var secret = credential.Reveal()[36..];
        var secretBytes = System.Buffers.Text.Base64Url.DecodeFromChars(secret);
        foreach (var file in Directory.EnumerateFiles(store.DataDirectory))
        {
            var content = await File.ReadAllBytesAsync(file);
            Assert.Equal(-1, content.AsSpan().IndexOf(secretBytes));
            Assert.Equal(-1, content.AsSpan().IndexOf(System.Text.Encoding.UTF8.GetBytes(secret)));
        }
    }

    [Fact]
    public async Task Audit_entries_come_back_in_append_order_newest_first_even_within_one_instant()
    {
        await using var store = await TemporaryStore.CreateAsync();
        var actor = Actor.ForAccessToken(AccessTokenId.New(Now), "dashboard").Value;

        // Every entry shares one instant, so only the store's own sequence can order them.
        for (var index = 1; index <= 25; index++)
        {
            var action = new ControlAction(ControlActionKind.SelectProxy, "Exit", $"proxy-{index}").WithPreviousValue($"proxy-{index - 1}");
            var entry = ControlAuditEntry.Record(ControlAuditEntryId.New(Now), Now, actor, action, ControlOutcome.Succeeded, null);
            await store.InScopeAsync<IControlAuditRepository>(repository => repository.AppendAsync(entry, CancellationToken.None));
        }

        var recent = await store.InScopeAsync<IControlAuditRepository, IReadOnlyList<ControlAuditEntry>>(
            repository => repository.GetRecentAsync(10, CancellationToken.None));

        Assert.Equal(Enumerable.Range(16, 10).Reverse().Select(index => $"proxy-{index}"), recent.Select(entry => entry.RequestedValue));
        Assert.Equal(actor.TokenId, recent[0].ActorTokenId);
        Assert.Equal(ActorKind.AccessToken, recent[0].ActorKind);
        Assert.Equal("proxy-24", recent[0].PreviousValue);
        Assert.Equal(Now, recent[0].OccurredAt);
    }

    [Fact]
    public async Task A_local_operator_entry_round_trips_without_a_token()
    {
        await using var store = await TemporaryStore.CreateAsync();
        var action = new ControlAction(ControlActionKind.RevokeAccessToken, "0192", null);
        var entry = ControlAuditEntry.Record(
            ControlAuditEntryId.New(Now), Now, Actor.ForLocalOperator("operator").Value, action, ControlOutcome.Rejected, "not found");

        await store.InScopeAsync<IControlAuditRepository>(repository => repository.AppendAsync(entry, CancellationToken.None));
        var loaded = Assert.Single(await store.InScopeAsync<IControlAuditRepository, IReadOnlyList<ControlAuditEntry>>(
            repository => repository.GetRecentAsync(5, CancellationToken.None)));

        Assert.Equal(entry.Id, loaded.Id);
        Assert.Equal(ActorKind.LocalOperator, loaded.ActorKind);
        Assert.Null(loaded.ActorTokenId);
        Assert.Equal(ControlOutcome.Rejected, loaded.Outcome);
        Assert.Equal("not found", loaded.Reason);
        Assert.Null(loaded.RequestedValue);
    }
}
