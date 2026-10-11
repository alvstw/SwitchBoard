using CSharpFunctionalExtensions;
using SwitchBoard.Network.Internal.Connectivity;
using SwitchBoard.Network.Mihomo.Payloads;

namespace SwitchBoard.Network.Mihomo.Connectivity;

/// <summary>
/// The exits as the engine lists them, and the one question the probes put to each: does a page come back
/// through it? Only the engine can answer that, because only the engine can send through an exit of its choosing.
/// </summary>
internal sealed class EngineExits(MihomoApiClient engine, Microsoft.Extensions.Options.IOptions<MonitorOptions> options)
{
    /// <summary>The engine's own name for leaving directly, around every exit.</summary>
    public const string Direct = "DIRECT";

    /// <summary>The group the engine always has and uses only in global mode. Its selection is not an exit in use.</summary>
    private const string Global = "GLOBAL";

    // Ways out that are not exits: leaving directly, refusing, and the engine's own placeholders, among them
    // the two that hand a connection back to the rules. Asking a page through one of those would test nothing
    // that leaves through another machine, and would be read as an exit that works or does not.
    private static readonly HashSet<string> NotExits = new(StringComparer.OrdinalIgnoreCase)
    {
        "Direct", "Reject", "RejectDrop", "Pass", "PassRule", "Rematch", "Compatible", "Dns",
    };

    /// <summary>
    /// The exits the groups end at now, and the others they could end at, each list in the engine's order and
    /// without repeats. Null when the engine could not be asked.
    /// </summary>
    public async Task<(IReadOnlyList<string> InUse, IReadOnlyList<string> Others)?> ListAsync(CancellationToken cancellationToken)
    {
        if (!(await engine.GetProxiesAsync(cancellationToken)).TryGetValue(out var listed) || listed.Proxies == null)
        {
            return null;
        }

        var proxies = listed.Proxies;

        var inUse = new List<string>();
        var others = new List<string>();
        foreach (var (name, group) in proxies.Where(entry => entry.Value.All is not null && entry.Key != Global))
        {
            if (EndsAt(proxies, group.Now) is { } exit && !inUse.Contains(exit))
            {
                inUse.Add(exit);
            }

            others.AddRange(group.All!.Select(member => EndsAt(proxies, member)).OfType<string>());
        }

        return (inUse, [.. others.Distinct().Except(inUse)]);
    }

    /// <summary>
    /// Whether a page comes back through one proxy: true, false, or null when the engine could not be asked.
    /// The first page is tried alone. Only when it does not come back are the others tried, together, so a
    /// working exit costs one request and a dead one is known after two waits, not one for each page.
    /// </summary>
    public async Task<bool?> AnswersAsync(string proxy, CancellationToken cancellationToken)
    {
        var settings = options.Value;
        var pages = settings.PagesInUse.Select(page => new Uri(page)).ToList();

        if (!(await engine.TestDelayAsync(proxy, pages[0], settings.PageDeadline, cancellationToken)).TryGetValue(out var cameBack))
        {
            return null;
        }

        if (cameBack || pages.Count == 1)
        {
            return cameBack;
        }

        var rest = await Task.WhenAll(pages.Skip(1).Select(page => engine.TestDelayAsync(proxy, page, settings.PageDeadline, cancellationToken)));
        return rest.Any(tried => tried.GetValueOrDefault()) ? true : rest.All(tried => tried.IsFailure) ? null : false;
    }

    // Follows a group's selection through any groups inside it to the proxy it ends at. A name that is not
    // listed, a selection that goes round in a circle, and a way out that is not an exit all end at nothing.
    private static string? EndsAt(Dictionary<string, ProxyPayload> proxies, string? name)
    {
        for (var hops = 0; hops < 16 && name is not null && proxies.TryGetValue(name, out var proxy); hops++)
        {
            if (proxy.All is null)
            {
                return proxy.Type is { } type && NotExits.Contains(type) ? null : name;
            }

            name = proxy.Now;
        }

        return null;
    }
}
