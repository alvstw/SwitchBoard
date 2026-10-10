using System.CommandLine;
using System.Globalization;
using CSharpFunctionalExtensions;
using SwitchBoard.Application.Contracts.Access;
using SwitchBoard.Application.Messaging;
using SwitchBoard.Domain.Shared.Access;

namespace SwitchBoard.Cli.Commands;

internal static class TokenCommands
{
    private const int DefaultLifetimeDays = 90;

    public static Command Create(Option<DirectoryInfo?> dataDirectory)
    {
        var token = new Command("token", "Issue, list, and revoke the access tokens that guard the API.");
        token.Subcommands.Add(CreateIssue(dataDirectory));
        token.Subcommands.Add(CreateList(dataDirectory));
        token.Subcommands.Add(CreateRevoke(dataDirectory));
        return token;
    }

    private static Command CreateIssue(Option<DirectoryInfo?> dataDirectory)
    {
        var name = new Option<string>("--name")
        {
            Description = "Label that identifies the token in listings and the audit trail.",
            Required = true,
        };
        var permissions = new Option<AccessPermissions[]>("--permission")
        {
            Description = "Permission to grant: Observe, Control, or Administer. Repeat to grant several.",
            Required = true,
            AllowMultipleArgumentsPerToken = true,
        };
        var expiresInDays = new Option<int>("--expires-in-days")
        {
            Description = "Days until the token expires.",
            DefaultValueFactory = _ => DefaultLifetimeDays,
        };
        var neverExpires = new Option<bool>("--never-expires")
        {
            Description = "Issue a token without an expiry. Prefer an expiring token.",
        };

        var issue = new Command("issue", "Issue a new access token. The token is shown once.");
        issue.Options.Add(name);
        issue.Options.Add(permissions);
        issue.Options.Add(expiresInDays);
        issue.Options.Add(neverExpires);
        // Only the three named permissions are accepted; numeric or combined enum text is not.
        permissions.AcceptOnlyFromAmong(
            nameof(AccessPermissions.Observe),
            nameof(AccessPermissions.Control),
            nameof(AccessPermissions.Administer));
        expiresInDays.Validators.Add(result =>
        {
            if (result.GetValueOrDefault<int>() < 1)
            {
                result.AddError("--expires-in-days must be at least 1.");
            }
        });

        issue.SetAction((parseResult, cancellationToken) => CliHost.RunAsync(
            parseResult,
            dataDirectory,
            (bus, _, output, ct) =>
            {
                var granted = (parseResult.GetValue(permissions) ?? [])
                    .Aggregate(AccessPermissions.None, (all, permission) => all | permission);
                TimeSpan? lifetime = parseResult.GetValue(neverExpires)
                    ? null
                    : TimeSpan.FromDays(parseResult.GetValue(expiresInDays));

                return bus
                    .RequestAsync(new IssueAccessToken(parseResult.GetValue(name)!, granted, lifetime, CliHost.LocalOperator), ct)
                    .Tap(async issued =>
                    {
                        await output.WriteLineAsync($"Issued access token '{issued.Token.Name}'.");
                        await output.WriteLineAsync($"  Id:          {issued.Token.Id:N}");
                        await output.WriteLineAsync($"  Permissions: {issued.Token.Permissions}");
                        await output.WriteLineAsync($"  Expires:     {Format(issued.Token.ExpiresAt)}");
                        await output.WriteLineAsync();
                        await output.WriteLineAsync(issued.BearerToken);
                        await output.WriteLineAsync();
                        await output.WriteLineAsync("This is the only time the token is shown. Store it now; it cannot be recovered.");
                    })
                    .ToUnitResult();
            },
            cancellationToken));

        return issue;
    }

    private static Command CreateList(Option<DirectoryInfo?> dataDirectory)
    {
        var list = new Command("list", "List access tokens. Secrets are never stored, so none are shown.");
        list.SetAction((parseResult, cancellationToken) => CliHost.RunAsync(
            parseResult,
            dataDirectory,
            (bus, _, output, ct) => bus
                .RequestAsync(new ListAccessTokens(), ct)
                .Tap(async tokens =>
                {
                    if (tokens.Count == 0)
                    {
                        await output.WriteLineAsync("No access tokens have been issued.");
                    }

                    foreach (var token in tokens)
                    {
                        await output.WriteLineAsync(
                            $"{token.Id:N}  {token.Status,-7}  {token.Permissions,-28}  expires {Format(token.ExpiresAt),-20}  last used {Format(token.LastUsedAt),-20}  {token.Name}");
                    }
                })
                .ToUnitResult(),
            cancellationToken));

        return list;
    }

    private static Command CreateRevoke(Option<DirectoryInfo?> dataDirectory)
    {
        var id = new Argument<Guid>("id") { Description = "Id of the token to revoke, as shown by 'token list'." };

        var revoke = new Command("revoke", "Revoke an access token. It stops working immediately.");
        revoke.Arguments.Add(id);
        revoke.SetAction((parseResult, cancellationToken) => CliHost.RunAsync(
            parseResult,
            dataDirectory,
            (bus, _, output, ct) => bus
                .RequestAsync(new RevokeAccessToken(parseResult.GetValue(id), CliHost.LocalOperator), ct)
                .Tap(revoked => output.WriteLineAsync($"Access token '{revoked.Name}' ({revoked.Id:N}) is revoked."))
                .ToUnitResult(),
            cancellationToken));

        return revoke;
    }

    private static string Format(DateTimeOffset? instant) =>
        instant?.ToString("yyyy-MM-dd HH:mm'Z'", CultureInfo.InvariantCulture) ?? "never";
}
