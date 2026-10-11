using System.Buffers;
using System.Text.Json;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Domain.Routing;

namespace SwitchBoard.Network.Mihomo;

// GET /proxies. hub/route/proxies.go, getProxies(): {"proxies": {name: proxy}}. adapter/adapter.go,
// Proxy.MarshalJSON(), adds "udp", the engine's own SupportUDP() at that moment, which is what tunnel/tunnel.go,
// match(), goes by when it passes over a rule. adapter/outbound/base.go gives "type". The groups in
// adapter/outboundgroup add "all" and "now"; a group whose members are gone lists its empty fallback as its one
// member (groupbase.go, GetProxies()), which is the built-in "COMPATIBLE", of the type "Compatible", unless the
// configuration names another.
//
// Like the rules, the answer is read from its first byte to its last, once, and no document is made of it. A
// proxy's history of delays, which is most of the answer, is passed over without being kept.
internal static partial class MihomoTranslator
{
    // constant/adapters.go: AdapterType.String(), the kinds that leave through another machine. It is a list of
    // what counts: a kind that is not on it, a new protocol or a new built-in, is unknown, and nothing is
    // concluded from it. "Rematch" and "PassRule" are left off on purpose: neither is followed here.
    private static readonly HashSet<string> ExitKinds = new(StringComparer.Ordinal)
    {
        "Shadowsocks", "ShadowsocksR", "Snell", "Socks5", "Http", "Vmess", "Vless", "Trojan", "Hysteria", "Hysteria2",
        "WireGuard", "Tuic", "Ssh", "Mieru", "AnyTLS", "Sudoku", "Masque", "TrustTunnel", "ShadowQuic", "OpenVPN",
        "Tailscale", "ZeroTier", "EasyTier", "GostRelay",
    };

    // constant/adapters.go: AdapterType.String(), the kinds that are groups. adapter/outboundgroup: every one of
    // them writes "all", and none writes it empty.
    private static readonly HashSet<string> GroupKinds = new(StringComparer.Ordinal)
    {
        "Selector", "Fallback", "URLTest", "LoadBalance", "Relay",
    };

    private static Told<RunningProxies> ToProxies(ReadOnlySequence<byte> answer, Names names)
    {
        var reader = new Utf8JsonReader(answer);
        reader.Read();
        if (reader.TokenType != JsonTokenType.StartObject)
        {
            ReadToTheEnd(ref reader);
            return Told<RunningProxies>.Not(NotAnswered, Said("proxies: absent"));
        }

        Told<RunningProxies>? proxies = null;
        var understood = true;
        while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
        {
            var named = NameOf(ref reader, "proxies"u8);
            reader.Read();
            if (named == Named.This && proxies is null)
            {
                proxies = ToProxyMap(ref reader, names);
                continue;
            }

            understood &= named == Named.Another;
            reader.Skip();
        }

        ReadToTheEnd(ref reader);
        return understood
            ? proxies ?? Told<RunningProxies>.Not(NotAnswered, Said("proxies: absent"))
            : Told<RunningProxies>.Not(NotUnderstood, Said("proxies: not an answer SwitchBoard can read"));
    }

    private static Told<RunningProxies> ToProxyMap(ref Utf8JsonReader reader, Names names)
    {
        if (reader.TokenType != JsonTokenType.StartObject)
        {
            reader.Skip();
            return Told<RunningProxies>.Not(NotUnderstood, Said("proxies: not an object"));
        }

        // One proxy that cannot be read leaves the proxies not told: a rule may name it, and a group may be it.
        // What comes after it, or beyond the cap, is passed over.
        var byName = new Dictionary<ProxyName, RunningProxy>();
        Told<RunningProxies>? unread = null;
        while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
        {
            if (unread is not null)
            {
                reader.Read();
                reader.Skip();
                continue;
            }

            if (byName.Count >= MaxProxies)
            {
                unread = Told<RunningProxies>.Not(LeakNotToldReason.TooMuch, Said($"proxies: more than {MaxProxies}"));
                reader.Read();
                reader.Skip();
                continue;
            }

            // A proxy's name is what a configuration calls it, so it is read as text, escapes and all. A name
            // that cannot be read, that the model cannot hold, or that the engine listed already is no proxy.
            var name = names.Of(ref reader);
            reader.Read();
            if (name is null || byName.ContainsKey(name))
            {
                reader.Skip();
                unread = CannotBeRead(byName.Count);
                continue;
            }

            unread = ToProxy(ref reader, name, names, byName.Count, out var proxy);
            if (proxy is not null)
            {
                byName[name] = proxy;
            }
        }

        return unread ?? Told<RunningProxies>.Of(new RunningProxies(byName), Said($"proxies: {byName.Count}"));
    }

    private static Told<RunningProxies> CannotBeRead(int read) =>
        Told<RunningProxies>.Not(NotUnderstood, Said($"proxies: {read} read, and then one SwitchBoard cannot read"));

    /// <summary>One proxy, read from the token it begins at to the token it ends at. Null, and the proxy, when it was read; why the proxies are not told when it was not.</summary>
    private static Told<RunningProxies>? ToProxy(ref Utf8JsonReader reader, ProxyName name, Names names, int read, out RunningProxy? proxy)
    {
        proxy = null;
        if (reader.TokenType != JsonTokenType.StartObject)
        {
            reader.Skip();
            return CannotBeRead(read);
        }

        var type = default(TextField);
        var now = default(TextField);
        bool? carriesUdp = null;
        List<ProxyName>? members = null;
        var (udpSaid, allSaid, tooMany, understood) = (false, false, false, true);
        while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
        {
            if (reader.ValueIsEscaped)
            {
                understood = false;
                reader.Read();
                reader.Skip();
            }
            else if (reader.ValueTextEquals("type"u8))
            {
                reader.Read();
                type.Read(ref reader);
            }
            else if (reader.ValueTextEquals("udp"u8))
            {
                // No word on UDP is no word: a value that is neither true nor false says nothing either way.
                reader.Read();
                understood &= !udpSaid;
                udpSaid = true;
                carriesUdp = reader.TokenType switch
                {
                    JsonTokenType.True => true,
                    JsonTokenType.False => false,
                    _ => null,
                };
                reader.Skip();
            }
            else if (reader.ValueTextEquals("all"u8))
            {
                // "all" is there only for a group, which is how a group is told from any other proxy.
                reader.Read();
                understood &= !allSaid;
                allSaid = true;
                if (reader.TokenType != JsonTokenType.Null)
                {
                    understood &= ToMembers(ref reader, names, out members, out tooMany);
                }
            }
            else if (reader.ValueTextEquals("now"u8))
            {
                // A group that uses no one member says so with an empty name, or with none.
                reader.Read();
                if (reader.TokenType != JsonTokenType.Null)
                {
                    now.Read(ref reader);
                }
            }
            else
            {
                reader.Read();
                reader.Skip();
            }
        }

        if (tooMany)
        {
            return Told<RunningProxies>.Not(LeakNotToldReason.TooMuch, Said($"proxies.{Shown(name.Value)}: more than {MaxMembers} members"));
        }

        // A kind that is not text, or cannot be read, is no kind SwitchBoard knows: nothing is concluded from
        // the proxy. A selection of another kind than a name is not a proxy SwitchBoard can read.
        var kind = type.Text ?? string.Empty;
        if (!understood || now.NotText)
        {
            return CannotBeRead(read);
        }

        var says = $"proxies.{Shown(name.Value)}: {(kind.Length == 0 ? "no type" : Shown(kind))}, udp: {(carriesUdp is { } carries ? (carries ? "true" : "false") : "absent")}";
        if (members is null)
        {
            // SECURITY INVARIANT: a proxy of a group's kind that does not list its members is not a proxy that
            // is no group. Taken for one, an engine whose groups are all written so would have no group, and
            // none of them could be found empty.
            if (GroupKinds.Contains(kind))
            {
                return CannotBeRead(read);
            }

            proxy = new RunningProxy(name, ToProxyKind(kind), carriesUdp, [], null, Said(says));
            return null;
        }

        // "now" is empty for a group that spreads connections over its members (loadbalance.go, Now()).
        ProxyName? selected = null;
        if (now.Text is { Length: > 0 } uses && (selected = names.Of(uses)) is null)
        {
            return CannotBeRead(read);
        }

        var all = members.Count == 0
            ? "none"
            : string.Join(", ", members.Take(MaxListed).Select(member => Shown(member.Value))) + (members.Count > MaxListed ? $", and {members.Count - MaxListed} more" : string.Empty);
        proxy = new RunningProxy(name, ProxyKind.Group, carriesUdp, members, selected, Said($"{says}, all: {all}, now: {(selected is null ? "none" : Shown(selected.Value))}"));
        return null;
    }

    /// <summary>
    /// A group's members, read from the token the list begins at to the token it ends at. False when it is no
    /// list of names the model can hold. Beyond the cap the members are passed over, and that is said.
    /// </summary>
    private static bool ToMembers(ref Utf8JsonReader reader, Names names, out List<ProxyName>? members, out bool tooMany)
    {
        members = null;
        tooMany = false;
        if (reader.TokenType != JsonTokenType.StartArray)
        {
            reader.Skip();
            return false;
        }

        var listed = new List<ProxyName>();
        var understood = true;
        while (reader.Read() && reader.TokenType != JsonTokenType.EndArray)
        {
            if (!understood || tooMany)
            {
                reader.Skip();
            }
            else if (listed.Count >= MaxMembers)
            {
                tooMany = true;
                reader.Skip();
            }
            else if (names.Of(ref reader) is { } member)
            {
                listed.Add(member);
            }
            else
            {
                understood = false;
                reader.Skip();
            }
        }

        members = listed;
        return understood;
    }

    // constant/adapters.go: AdapterType.String().
    private static ProxyKind ToProxyKind(string type) => type switch
    {
        "Direct" => ProxyKind.Direct,
        "Reject" or "RejectDrop" => ProxyKind.Refusal,
        "Pass" => ProxyKind.PassesOn,
        "Compatible" => ProxyKind.EmptyGroupStandIn,
        "Dns" => ProxyKind.AnswersItself,
        _ => ExitKinds.Contains(type) ? ProxyKind.Exit : ProxyKind.Unknown,
    };
}
