using System.Text.Json;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Contracts.Routing;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Mihomo.Payloads;

namespace SwitchBoard.Network.Mihomo.Tests;

public sealed class MihomoTranslatorTests
{
    // Shaped like a real /proxies response from mihomo 1.19: an unordered map that mixes proxies and groups,
    // carries many fields SwitchBoard ignores, and keeps configuration order only inside GLOBAL.all.
    private const string ProxiesJson = """
        {
          "proxies": {
            "Work": { "type": "Selector", "name": "Work", "now": "office", "all": ["office", "DIRECT"], "hidden": false, "icon": "" },
            "DIRECT": { "type": "Direct", "name": "DIRECT", "alive": true, "history": [], "udp": true },
            "GLOBAL": { "type": "Selector", "name": "GLOBAL", "now": "DIRECT", "all": ["DIRECT", "REJECT", "tokyo", "seattle", "office", "Exit", "Auto", "Fast", "Work"] },
            "tokyo": { "type": "WireGuard", "name": "tokyo", "alive": true, "history": [{ "time": "2026-10-10T08:00:00Z", "delay": 42 }] },
            "Auto": { "type": "Fallback", "name": "Auto", "now": "tokyo", "all": ["tokyo", "seattle"], "fixed": "", "testUrl": "https://example.test/204" },
            "Exit": { "type": "Selector", "name": "Exit", "now": "tokyo", "all": ["tokyo", "seattle", "DIRECT"] },
            "Fast": { "type": "URLTest", "name": "Fast", "now": "seattle", "all": ["tokyo", "seattle"] },
            "Later": { "type": "Smart", "name": "Later", "now": "", "all": [] },
            "REJECT": { "type": "Reject", "name": "REJECT" },
            "seattle": { "type": "WireGuard", "name": "seattle" },
            "office": { "type": "WireGuard", "name": "office" }
          }
        }
        """;

    private static ProxiesPayload Proxies(string json = ProxiesJson) =>
        JsonSerializer.Deserialize(json, MihomoJsonContext.Default.ProxiesPayload)!;

    [Fact]
    public void Only_groups_are_returned_in_configuration_order_with_the_global_group_last()
    {
        var groups = MihomoTranslator.ToProxyGroups(Proxies());

        Assert.Equal(["Exit", "Auto", "Fast", "Work", "GLOBAL", "Later"], groups.Select(group => group.Name.Value));
    }

    [Fact]
    public void Group_kinds_selection_and_members_are_translated()
    {
        var groups = MihomoTranslator.ToProxyGroups(Proxies()).ToDictionary(group => group.Name.Value);

        Assert.Equal(ProxyGroupKind.Selector, groups["Exit"].Kind);
        Assert.Equal(ProxyGroupKind.Fallback, groups["Auto"].Kind);
        Assert.Equal(ProxyGroupKind.UrlTest, groups["Fast"].Kind);
        Assert.Equal(ProxyGroupKind.Unknown, groups["Later"].Kind);

        Assert.Equal("tokyo", groups["Exit"].Selected!.Value);
        Assert.Equal(["tokyo", "seattle", "DIRECT"], groups["Exit"].Members.Select(member => member.Value));
        Assert.Null(groups["Later"].Selected);
        Assert.Empty(groups["Later"].Members);
        Assert.False(groups["Later"].AcceptsManualSelection);
    }

    [Fact]
    public void A_group_the_model_cannot_represent_is_skipped_without_losing_the_rest()
    {
        var json = """
            {
              "proxies": {
                "Good": { "type": "Selector", "now": "a", "all": ["a"] },
                "Bad\u0000Name": { "type": "Selector", "now": "a", "all": ["a"] },
                "BadMember": { "type": "Selector", "now": "a", "all": ["a", "line\nbreak"] }
              }
            }
            """;

        var groups = MihomoTranslator.ToProxyGroups(Proxies(json));

        Assert.Equal("Good", Assert.Single(groups).Name.Value);
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("""{ "proxies": {} }""")]
    [InlineData("""{ "proxies": null }""")]
    public void An_engine_without_proxies_yields_no_groups(string json)
    {
        Assert.Empty(MihomoTranslator.ToProxyGroups(Proxies(json)));
    }

    [Fact]
    public void Engine_status_is_translated_into_the_domains_terms()
    {
        var version = JsonSerializer.Deserialize("""{ "meta": true, "version": "1.19.31" }""", MihomoJsonContext.Default.VersionPayload)!;
        var config = JsonSerializer.Deserialize(
            """
            {
              "port": 0, "mixed-port": 7890, "allow-lan": true, "mode": "rule", "log-level": "info", "ipv6": false,
              "interface-name": "en0",
              "tun": { "enable": true, "device": "utun8", "stack": "gVisor", "dns-hijack": ["any:53"], "auto-route": true }
            }
            """,
            MihomoJsonContext.Default.ConfigPayload)!;

        var controller = new ControllerStatus(ControllerTransport.UnixSocket, ControllerExposure.Closed);
        var status = MihomoTranslator.ToEngineStatus(version, config, controller);

        Assert.Equal("1.19.31", status.Version);
        Assert.Equal(RoutingMode.Rule, status.Mode);
        Assert.True(status.Tunnel.Enabled);
        Assert.Equal("utun8", status.Tunnel.Device);
        Assert.Equal("gVisor", status.Tunnel.Stack);
        Assert.Equal(7890, status.Inbound.ProxyPort);
        Assert.True(status.Inbound.AllowLan);
        Assert.Equal("en0", status.OutboundInterface);
        Assert.False(status.Ipv6Enabled);
        Assert.Same(controller, status.Controller);
        Assert.True(status.Controller.IsExclusive);
    }

    [Fact]
    public void Missing_or_unfamiliar_status_fields_degrade_instead_of_failing()
    {
        var status = MihomoTranslator.ToEngineStatus(
            new VersionPayload(),
            new ConfigPayload { Mode = "script" },
            new ControllerStatus(ControllerTransport.Unknown, ControllerExposure.Unknown));

        Assert.Equal("unknown", status.Version);
        Assert.Equal(RoutingMode.Unknown, status.Mode);
        Assert.False(status.Tunnel.Enabled);
        Assert.Null(status.Tunnel.Device);
        Assert.Null(status.OutboundInterface);
    }

    [Theory]
    [InlineData("rule", RoutingMode.Rule)]
    [InlineData("Global", RoutingMode.Global)]
    [InlineData("DIRECT", RoutingMode.Direct)]
    [InlineData(null, RoutingMode.Unknown)]
    public void Routing_modes_are_translated_case_insensitively(string? mode, RoutingMode expected)
    {
        Assert.Equal(expected, MihomoTranslator.ToRoutingMode(mode));
    }
}
