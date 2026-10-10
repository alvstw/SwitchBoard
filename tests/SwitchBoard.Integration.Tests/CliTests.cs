using System.Text.RegularExpressions;
using SwitchBoard.Application.Contracts.Access;
using SwitchBoard.Application.Contracts.Audit;
using SwitchBoard.Cli;
using SwitchBoard.Domain.Shared.Access;
using SwitchBoard.Domain.Shared.Audit;
using SwitchBoard.Shared.Results;

namespace SwitchBoard.Integration.Tests;

public sealed partial class CliTests
{
    [GeneratedRegex(@"^sb_[0-9a-f]{32}_[A-Za-z0-9_-]{43}$", RegexOptions.Multiline)]
    private static partial Regex BearerToken();

    private static async Task<(int ExitCode, string Output, string Error)> RunAsync(TemporaryStore store, params string[] args)
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        var exitCode = await SwitchBoardCli.RunAsync(["--data-dir", store.DataDirectory, .. args], output, error);
        return (exitCode, output.ToString(), error.ToString());
    }

    [Fact]
    public async Task The_first_token_can_be_issued_on_a_machine_with_no_database_yet()
    {
        await using var store = await TemporaryStore.CreateAsync(migrate: false);

        var (exitCode, output, _) = await RunAsync(store, "token", "issue", "--name", "dashboard", "--permission", "Observe", "--permission", "Control");

        Assert.Equal(0, exitCode);
        var bearer = BearerToken().Match(output).Value.Trim();
        Assert.NotEmpty(bearer);

        var grant = await store.RequestAsync(new AuthenticateAccessToken(bearer));
        Assert.Equal("dashboard", grant.Value.Name);
        Assert.Equal(AccessPermissions.Observe | AccessPermissions.Control, grant.Value.Permissions);

        var token = Assert.Single((await store.RequestAsync(new ListAccessTokens())).Value);
        Assert.NotNull(token.ExpiresAt);
        Assert.InRange(token.ExpiresAt.Value - token.IssuedAt, TimeSpan.FromDays(90) - TimeSpan.FromSeconds(1), TimeSpan.FromDays(90));
    }

    [Fact]
    public async Task Listing_never_shows_a_secret_and_revoking_ends_access()
    {
        await using var store = await TemporaryStore.CreateAsync();
        var (_, issueOutput, _) = await RunAsync(store, "token", "issue", "--name", "dashboard", "--permission", "Administer", "--never-expires");
        var bearer = BearerToken().Match(issueOutput).Value.Trim();
        var id = bearer.Substring(3, 32);

        var (listExit, listOutput, _) = await RunAsync(store, "token", "list");
        var (revokeExit, _, _) = await RunAsync(store, "token", "revoke", id);
        var (_, listAfter, _) = await RunAsync(store, "token", "list");

        Assert.Equal(0, listExit);
        Assert.Contains(id, listOutput, StringComparison.Ordinal);
        Assert.Contains("Active", listOutput, StringComparison.Ordinal);
        Assert.Contains("never", listOutput, StringComparison.Ordinal);
        Assert.DoesNotContain(bearer[36..], listOutput, StringComparison.Ordinal);
        Assert.Equal(0, revokeExit);
        Assert.Contains("Revoked", listAfter, StringComparison.Ordinal);
        Assert.Equal(new UnauthenticatedError(), (await store.RequestAsync(new AuthenticateAccessToken(bearer))).Error);
    }

    [Fact]
    public async Task Token_administration_is_audited_as_the_local_operator()
    {
        await using var store = await TemporaryStore.CreateAsync();
        var (_, issueOutput, _) = await RunAsync(store, "token", "issue", "--name", "dashboard", "--permission", "Observe");
        await RunAsync(store, "token", "revoke", BearerToken().Match(issueOutput).Value.Trim().Substring(3, 32));

        var entries = (await store.RequestAsync(new GetRecentControlAudit(10))).Value;

        Assert.Equal([ControlActionKind.RevokeAccessToken, ControlActionKind.IssueAccessToken], entries.Select(entry => entry.Action));
        Assert.All(entries, entry =>
        {
            Assert.Equal(ActorKind.LocalOperator, entry.Actor.Kind);
            Assert.Equal(Environment.UserName, entry.Actor.Name);
            Assert.Equal(ControlOutcome.Succeeded, entry.Outcome);
        });
    }

    [Theory]
    [InlineData("token", "issue", "--name", "x", "--permission", "None")]
    [InlineData("token", "issue", "--name", "x", "--permission", "7")]
    [InlineData("token", "issue", "--name", "x", "--permission", "Observe,Control")]
    [InlineData("token", "issue", "--name", "x", "--permission", "Observe", "--expires-in-days", "0")]
    [InlineData("token", "issue", "--name", "x")]
    [InlineData("token", "issue", "--permission", "Observe")]
    [InlineData("token", "revoke", "not-an-id")]
    public async Task Input_the_command_line_does_not_define_is_refused_before_anything_is_stored(params string[] args)
    {
        await using var store = await TemporaryStore.CreateAsync();

        var (exitCode, output, _) = await RunAsync(store, args);

        Assert.NotEqual(0, exitCode);
        Assert.DoesNotMatch(BearerToken(), output);
        Assert.Empty((await store.RequestAsync(new ListAccessTokens())).Value);
    }

    [Fact]
    public async Task A_refusal_by_the_model_is_reported_with_its_own_exit_code()
    {
        await using var store = await TemporaryStore.CreateAsync();

        var blankName = await RunAsync(store, "token", "issue", "--name", "   ", "--permission", "Observe");
        var unknownToken = await RunAsync(store, "token", "revoke", Guid.CreateVersion7().ToString("N"));

        Assert.Equal(2, blankName.ExitCode);
        Assert.Contains("name", blankName.Error, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(2, unknownToken.ExitCode);
        Assert.Contains("not found", unknownToken.Error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Db_migrate_reports_where_the_database_is()
    {
        await using var store = await TemporaryStore.CreateAsync(migrate: false);

        var (exitCode, output, _) = await RunAsync(store, "db", "migrate");

        Assert.Equal(0, exitCode);
        Assert.Contains(store.DatabasePath, output, StringComparison.Ordinal);
        Assert.True(File.Exists(store.DatabasePath));
    }
}
