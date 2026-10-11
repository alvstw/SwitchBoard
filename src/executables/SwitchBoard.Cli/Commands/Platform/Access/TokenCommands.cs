using System.CommandLine;
using System.Globalization;
using CSharpFunctionalExtensions;
using SwitchBoard.Output;
using SwitchBoard.Platform.Abstractions.Messaging;
using SwitchBoard.Platform.Contracts.Access;

namespace SwitchBoard.Cli.Commands.Platform.Access;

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
                    .Tap(issued =>
                    {
                        output.Success($"Issued access token '{issued.Token.Name}'.");
                        output.Fields(
                            ("Id", $"{issued.Token.Id:N}"),
                            ("Permissions", issued.Token.Permissions.ToString()),
                            ("Expires", Format(issued.Token.ExpiresAt)));
                        output.Blank();

                        // The token is on a line of its own, exactly as issued: it is copied by hand and read
                        // by programs, so nothing may style it or fold it.
                        output.Verbatim(issued.BearerToken);
                        output.Blank();
                        output.Warning("This is the only time the token is shown. Store it now; it cannot be recovered.");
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
                .Tap(tokens =>
                {
                    if (tokens.Count == 0)
                    {
                        output.Line("No access tokens have been issued.");
                        return;
                    }

                    output.Listing(
                        ["Id", "Status", "Permissions", "Expires", "Last used", "Name"],
                        tokens.Select(token => new[]
                        {
                            Cell.Of($"{token.Id:N}"),
                            Cell.Of(token.Status.ToString(), ToneOf(token.Status)),
                            Cell.Of(token.Permissions.ToString()),
                            Cell.Of(Format(token.ExpiresAt)),
                            Cell.Of(Format(token.LastUsedAt)),
                            Cell.Of(token.Name),
                        }));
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
                .Tap(revoked => output.Line($"Access token '{revoked.Name}' ({revoked.Id:N}) is revoked."))
                .ToUnitResult(),
            cancellationToken));

        return revoke;
    }

    private static Tone ToneOf(AccessTokenStatus status) => status switch
    {
        AccessTokenStatus.Active => Tone.Good,
        AccessTokenStatus.Revoked => Tone.Bad,
        _ => Tone.Caution,
    };

    private static string Format(DateTimeOffset? instant) =>
        instant?.ToString("yyyy-MM-dd HH:mm'Z'", CultureInfo.InvariantCulture) ?? "never";
}
