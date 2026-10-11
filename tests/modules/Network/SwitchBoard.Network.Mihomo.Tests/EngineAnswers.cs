using System.Text.Json;
using System.Text.Json.Nodes;

namespace SwitchBoard.Network.Mihomo.Tests;

/// <summary>
/// What mihomo v1.19.31 answers on the four reads the leak audit makes, written out from its source and not
/// taken from a running engine: every field the structures have, in the order and the spelling Go gives them,
/// including the many SwitchBoard does not read. Every name, address, and key is made up.
/// </summary>
internal static class EngineAnswers
{
    public const string Version = """{"meta":true,"version":"v1.19.31"}""";

    // hub/route/configs.go, getConfigs(): config.General with config.Inbound inlined, fields in declaration
    // order. A slice that was never set is null, and a tun field with omitempty is left out while it is zero.
    public const string Configs = """
        {
          "port": 0, "socks-port": 0, "redir-port": 0, "tproxy-port": 0, "mixed-port": 7890,
          "tun": {
            "enable": true, "device": "utun8", "stack": "gVisor", "dns-hijack": ["any:53", "tcp://any:53"],
            "auto-route": true, "auto-detect-interface": true, "mtu": 9000,
            "inet4-address": ["198.18.0.1/30"], "inet6-address": ["fdfe:dcba:9876::1/126"],
            "disable-icmp-forwarding": true, "file-descriptor": 0
          },
          "tuic-server": { "enable": false, "listen": "", "certificate": "", "private-key": "", "ech-key": "", "mux-option": { "brutal": { "enabled": false } } },
          "ss-config": "", "vmess-config": "",
          "authentication": null, "skip-auth-prefixes": null,
          "lan-allowed-ips": ["0.0.0.0/0", "::/0"], "lan-disallowed-ips": null,
          "allow-lan": false, "bind-address": "*", "inbound-tfo": false, "inbound-mptcp": false,
          "mode": "rule", "unified-delay": false, "log-level": "info", "ipv6": true, "interface-name": "en0", "routing-mark": 0,
          "geox-url": { "geo-ip": "https://geo.example.test/geoip.dat", "mmdb": "https://geo.example.test/geoip.metadb", "asn": "https://geo.example.test/asn.mmdb", "geo-site": "https://geo.example.test/geosite.dat" },
          "geo-auto-update": false, "geo-update-interval": 24, "geodata-mode": false, "geodata-loader": "memconservative",
          "geosite-matcher": "succinct", "tcp-concurrent": false, "find-process-mode": "strict", "sniffing": false,
          "global-ua": "clash.meta/v1.19.31", "etag-support": true, "keep-alive-idle": 0, "keep-alive-interval": 0, "disable-keep-alive": false
        }
        """;

    // hub/route/rules.go, getRules(). A rule that was never hit shows the zero of rules/wrapper's clock.
    public const string Rules = """
        {
          "rules": [
            { "index": 0, "type": "DomainSuffix", "payload": "corp.example", "proxy": "Work", "size": -1, "extra": { "disabled": false, "hitCount": 12, "hitAt": "2026-10-11T08:00:00.123456+08:00", "missCount": 340, "missAt": "2026-10-11T08:01:00.5+08:00" } },
            { "index": 1, "type": "GeoIP", "payload": "LAN", "proxy": "DIRECT", "size": 14, "extra": { "disabled": false, "hitCount": 0, "hitAt": "1970-01-01T08:00:00+08:00", "missCount": 352, "missAt": "2026-10-11T08:01:00.5+08:00" } },
            { "index": 2, "type": "AND", "payload": "((Network,udp) && (DstPort,443))", "proxy": "REJECT", "size": -1, "extra": { "disabled": false, "hitCount": 3, "hitAt": "2026-10-11T08:00:30+08:00", "missCount": 349, "missAt": "2026-10-11T08:01:00.5+08:00" } },
            { "index": 3, "type": "Network", "payload": "tcp", "proxy": "Exit", "size": -1, "extra": { "disabled": false, "hitCount": 300, "hitAt": "2026-10-11T08:01:00+08:00", "missCount": 49, "missAt": "2026-10-11T08:01:00.5+08:00" } },
            { "index": 4, "type": "Match", "payload": "", "proxy": "Exit", "size": -1, "extra": { "disabled": false, "hitCount": 49, "hitAt": "2026-10-11T08:01:00.5+08:00", "missCount": 0, "missAt": "1970-01-01T08:00:00+08:00" } }
          ]
        }
        """;

    // hub/route/proxies.go, getProxies(): a map, so in no order that means anything. adapter/adapter.go adds the
    // same fields to every proxy; a group adds "all", "now", and "emptyFallback", and Go writes a map's keys in
    // the order of the alphabet.
    public const string Proxies = """
        {
          "proxies": {
            "COMPATIBLE": { "alive": true, "dialer-proxy": "", "extra": {}, "history": [], "id": "0b0d1f6e-0001-4000-8000-000000000001", "interface": "", "mptcp": false, "name": "COMPATIBLE", "provider-name": "", "routing-mark": 0, "smux": false, "tfo": false, "type": "Compatible", "udp": true, "uot": false, "xudp": false },
            "DIRECT": { "alive": true, "dialer-proxy": "", "extra": {}, "history": [], "id": "0b0d1f6e-0001-4000-8000-000000000002", "interface": "", "mptcp": false, "name": "DIRECT", "provider-name": "", "routing-mark": 0, "smux": false, "tfo": false, "type": "Direct", "udp": true, "uot": false, "xudp": false },
            "Exit": { "alive": true, "all": ["tokyo", "seattle", "DIRECT"], "dialer-proxy": "", "emptyFallback": "COMPATIBLE", "extra": {}, "hidden": false, "history": [], "icon": "", "interface": "", "mptcp": false, "name": "Exit", "now": "tokyo", "provider-name": "", "routing-mark": 0, "smux": false, "testUrl": "", "tfo": false, "type": "Selector", "udp": true, "uot": false, "xudp": false },
            "GLOBAL": { "alive": true, "all": ["DIRECT", "REJECT", "tokyo", "seattle", "office", "Exit", "Work"], "dialer-proxy": "", "emptyFallback": "COMPATIBLE", "extra": {}, "hidden": false, "history": [], "icon": "", "interface": "", "mptcp": false, "name": "GLOBAL", "now": "DIRECT", "provider-name": "", "routing-mark": 0, "smux": false, "testUrl": "", "tfo": false, "type": "Selector", "udp": true, "uot": false, "xudp": false },
            "PASS": { "alive": true, "dialer-proxy": "", "extra": {}, "history": [], "id": "0b0d1f6e-0001-4000-8000-000000000003", "interface": "", "mptcp": false, "name": "PASS", "provider-name": "", "routing-mark": 0, "smux": false, "tfo": false, "type": "Pass", "udp": true, "uot": false, "xudp": false },
            "PASS-RULE": { "alive": true, "dialer-proxy": "", "extra": {}, "history": [], "id": "0b0d1f6e-0001-4000-8000-000000000004", "interface": "", "mptcp": false, "name": "PASS-RULE", "provider-name": "", "routing-mark": 0, "smux": false, "tfo": false, "type": "PassRule", "udp": true, "uot": false, "xudp": false },
            "REJECT": { "alive": true, "dialer-proxy": "", "extra": {}, "history": [], "id": "0b0d1f6e-0001-4000-8000-000000000005", "interface": "", "mptcp": false, "name": "REJECT", "provider-name": "", "routing-mark": 0, "smux": false, "tfo": false, "type": "Reject", "udp": true, "uot": false, "xudp": false },
            "REJECT-DROP": { "alive": true, "dialer-proxy": "", "extra": {}, "history": [], "id": "0b0d1f6e-0001-4000-8000-000000000006", "interface": "", "mptcp": false, "name": "REJECT-DROP", "provider-name": "", "routing-mark": 0, "smux": false, "tfo": false, "type": "RejectDrop", "udp": true, "uot": false, "xudp": false },
            "Work": { "alive": true, "all": ["office", "DIRECT"], "dialer-proxy": "", "emptyFallback": "COMPATIBLE", "expectedStatus": "*", "extra": {}, "fixed": "", "hidden": false, "history": [], "icon": "", "interface": "", "mptcp": false, "name": "Work", "now": "office", "provider-name": "", "routing-mark": 0, "smux": false, "testUrl": "https://probe.example.test/generate_204", "tfo": false, "type": "Fallback", "udp": true, "uot": false, "xudp": false },
            "office": { "alive": true, "dialer-proxy": "", "extra": {}, "history": [{ "time": "2026-10-11T08:00:00.1+08:00", "delay": 61 }], "id": "0b0d1f6e-0001-4000-8000-000000000007", "interface": "", "mptcp": false, "name": "office", "provider-name": "", "routing-mark": 0, "smux": false, "tfo": false, "type": "WireGuard", "udp": true, "uot": false, "xudp": false },
            "seattle": { "alive": false, "dialer-proxy": "", "extra": {}, "history": [{ "time": "2026-10-11T08:00:00.1+08:00", "delay": 0 }], "id": "0b0d1f6e-0001-4000-8000-000000000008", "interface": "", "mptcp": false, "name": "seattle", "provider-name": "", "routing-mark": 0, "smux": false, "tfo": true, "type": "Trojan", "udp": true, "uot": false, "xudp": false },
            "tokyo": { "alive": true, "dialer-proxy": "", "extra": {}, "history": [{ "time": "2026-10-11T08:00:00.1+08:00", "delay": 42 }], "id": "0b0d1f6e-0001-4000-8000-000000000009", "interface": "", "mptcp": false, "name": "tokyo", "provider-name": "", "routing-mark": 0, "smux": false, "tfo": false, "type": "Shadowsocks", "udp": true, "uot": false, "xudp": false }
          }
        }
        """;

    public static JsonElement Parse(string json)
    {
        using var document = JsonDocument.Parse(json);
        return document.RootElement.Clone();
    }

    /// <summary>One of the answers above with something in it changed, as another configuration would have it.</summary>
    public static JsonElement Changed(string json, Action<JsonObject> change)
    {
        var root = JsonNode.Parse(json)!.AsObject();
        change(root);
        return Parse(root.ToJsonString());
    }

    public static JsonObject Tun(this JsonObject settings) => settings["tun"]!.AsObject();

    public static JsonArray RuleList(this JsonObject rules) => rules["rules"]!.AsArray();

    public static JsonObject ProxyMap(this JsonObject proxies) => proxies["proxies"]!.AsObject();

    /// <summary>A proxy that is not a group, as adapter/adapter.go writes one.</summary>
    public static JsonObject Proxy(string name, string type, bool? udp = true)
    {
        var proxy = new JsonObject
        {
            ["alive"] = true,
            ["extra"] = new JsonObject(),
            ["history"] = new JsonArray(),
            ["name"] = name,
            ["type"] = type,
            ["uot"] = false,
            ["xudp"] = false,
        };
        if (udp is { } carries)
        {
            proxy["udp"] = carries;
        }

        return proxy;
    }

    /// <summary>A group, as adapter/outboundgroup writes one. One without a member lists its empty fallback.</summary>
    public static JsonObject Group(string name, string type, string now, bool udp, params string[] all) => new()
    {
        ["alive"] = true,
        ["all"] = new JsonArray([.. all.Select(member => (JsonNode?)member)]),
        ["emptyFallback"] = "COMPATIBLE",
        ["hidden"] = false,
        ["name"] = name,
        ["now"] = now,
        ["type"] = type,
        ["udp"] = udp,
    };

    /// <summary>A rule, as hub/route/rules.go writes one.</summary>
    public static JsonObject Rule(string type, string payload, string proxy, bool? disabled = false)
    {
        var rule = new JsonObject { ["index"] = 0, ["type"] = type, ["payload"] = payload, ["proxy"] = proxy, ["size"] = -1 };
        if (disabled is { } off)
        {
            rule["extra"] = new JsonObject { ["disabled"] = off, ["hitCount"] = 0, ["hitAt"] = "1970-01-01T08:00:00+08:00", ["missCount"] = 0, ["missAt"] = "1970-01-01T08:00:00+08:00" };
        }

        return rule;
    }
}
