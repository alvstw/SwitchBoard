using System.Net;
using Microsoft.Extensions.Options;
using SwitchBoard.Network.Internal.Connectivity;

namespace SwitchBoard.Network.Application.Connectivity;

internal sealed class MonitorOptionsValidator : IValidateOptions<MonitorOptions>
{
    public ValidateOptionsResult Validate(string? name, MonitorOptions options)
    {
        var failures = new List<string>();

        if (options.Pages.Count > MonitorOptions.MostPages)
        {
            failures.Add($"{MonitorOptions.SectionName}:{nameof(MonitorOptions.Pages)} names {options.Pages.Count} pages; at most {MonitorOptions.MostPages} are asked.");
        }

        // SECURITY INVARIANT: a probe never sends a request in the clear to another machine. A page is asked for
        // over TLS, where the certificate proves who answered, which is also what tells a sign-in page from the
        // Internet. Plain HTTP is allowed to this machine alone, for a stand-in server in a trial.
        failures.AddRange(options.Pages
            .Where(page => !IsAnAcceptablePage(page))
            .Select(page => $"{MonitorOptions.SectionName}:{nameof(MonitorOptions.Pages)} names '{page}', which is not an https address, or an http address on this machine."));

        if (options.PageDeadlineSeconds is < MonitorOptions.LowestDeadlineSeconds or > MonitorOptions.HighestDeadlineSeconds)
        {
            failures.Add($"{MonitorOptions.SectionName}:{nameof(MonitorOptions.PageDeadlineSeconds)} must be between {MonitorOptions.LowestDeadlineSeconds} and {MonitorOptions.HighestDeadlineSeconds}.");
        }

        if (options.ResolvedName is { Length: > 0 } resolved && Uri.CheckHostName(resolved) != UriHostNameType.Dns)
        {
            failures.Add($"{MonitorOptions.SectionName}:{nameof(MonitorOptions.ResolvedName)} must be a host name.");
        }

        return failures.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(failures);
    }

    internal static bool IsAnAcceptablePage(string page) =>
        Uri.TryCreate(page, UriKind.Absolute, out var address)
        && string.IsNullOrEmpty(address.UserInfo)
        && (address.Scheme == Uri.UriSchemeHttps || (address.Scheme == Uri.UriSchemeHttp && IsThisMachine(address)));

    private static bool IsThisMachine(Uri address) =>
        address.IsLoopback && (address.HostNameType != UriHostNameType.Dns || address.Host == "localhost") && (!IPAddress.TryParse(address.Host.Trim('[', ']'), out var literal) || IPAddress.IsLoopback(literal));
}
