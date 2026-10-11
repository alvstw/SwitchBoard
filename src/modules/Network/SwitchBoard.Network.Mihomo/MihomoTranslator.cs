using CSharpFunctionalExtensions;
using SwitchBoard.Network.Contracts.Routing;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Domain.Routing;
using SwitchBoard.Network.Mihomo.Payloads;

namespace SwitchBoard.Network.Mihomo;

/// <summary>
/// Turns mihomo's vocabulary into SwitchBoard's. This is the only place mihomo's strings are interpreted; the
/// engine is the source of truth, so anything it reports that the model cannot represent is skipped, not fatal.
/// </summary>
internal static partial class MihomoTranslator
{
    // mihomo always defines this group, and its member list is the one place that preserves configuration order.
    private const string GlobalGroupName = "GLOBAL";

    public static EngineStatus ToEngineStatus(VersionPayload version, ConfigPayload config, ControllerStatus controller) => new(
        string.IsNullOrWhiteSpace(version.Version) ? "unknown" : version.Version,
        ToRoutingMode(config.Mode),
        new TunnelStatus(config.Tun?.Enable ?? false, NullIfEmpty(config.Tun?.Device), NullIfEmpty(config.Tun?.Stack)),
        new InboundStatus(config.MixedPort, config.AllowLan),
        controller,
        NullIfEmpty(config.InterfaceName),
        config.Ipv6);

    public static IReadOnlyList<ProxyGroup> ToProxyGroups(ProxiesPayload payload)
    {
        var proxies = payload.Proxies;
        if (proxies is null || proxies.Count == 0)
        {
            return [];
        }

        var declaredOrder = new Dictionary<string, int>(StringComparer.Ordinal);
        if (proxies.TryGetValue(GlobalGroupName, out var global) && global.All is { } globalMembers)
        {
            for (var index = 0; index < globalMembers.Count; index++)
            {
                declaredOrder.TryAdd(globalMembers[index], index);
            }
        }

        // Declared order first, then the global group, then anything the global group did not list.
        int Rank(string name) => name == GlobalGroupName
            ? int.MaxValue - 1
            : declaredOrder.GetValueOrDefault(name, int.MaxValue);

        return
        [
            .. proxies
                .Where(entry => entry.Value.All is not null)
                .OrderBy(entry => Rank(entry.Key))
                .ThenBy(entry => entry.Key, StringComparer.Ordinal)
                .Select(entry => ToProxyGroup(entry.Key, entry.Value))
                .Choose(),
        ];
    }

    public static RoutingMode ToRoutingMode(string? mode) => mode?.ToLowerInvariant() switch
    {
        "rule" => RoutingMode.Rule,
        "global" => RoutingMode.Global,
        "direct" => RoutingMode.Direct,
        _ => RoutingMode.Unknown,
    };

    public static ProxyGroupKind ToProxyGroupKind(string? type) => type switch
    {
        "Selector" => ProxyGroupKind.Selector,
        "Fallback" => ProxyGroupKind.Fallback,
        "URLTest" => ProxyGroupKind.UrlTest,
        "LoadBalance" => ProxyGroupKind.LoadBalance,
        "Relay" => ProxyGroupKind.Relay,
        _ => ProxyGroupKind.Unknown,
    };

    // A group the model cannot represent, because its own name or one of its members is not a valid proxy name,
    // yields nothing and is left out of the listing.
    private static Maybe<ProxyGroup> ToProxyGroup(string name, ProxyPayload payload)
    {
        var members = new List<ProxyName>();
        foreach (var member in payload.All ?? [])
        {
            if (!ProxyName.Create(member).TryGetValue(out var memberName))
            {
                return Maybe<ProxyGroup>.None;
            }

            members.Add(memberName);
        }

        ProxyName? selected = null;
        if (!string.IsNullOrEmpty(payload.Now) && !ProxyName.Create(payload.Now).TryGetValue(out selected))
        {
            return Maybe<ProxyGroup>.None;
        }

        return ProxyName.Create(name).TryGetValue(out var groupName)
            ? new ProxyGroup(groupName, ToProxyGroupKind(payload.Type), members, selected)
            : Maybe<ProxyGroup>.None;
    }

    private static string? NullIfEmpty(string? value) => string.IsNullOrWhiteSpace(value) ? null : value;
}
