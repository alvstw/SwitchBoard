using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Unicode;
using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Contracts.Routing;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Domain.Routing;
using SwitchBoard.Network.Mihomo.Payloads;

namespace SwitchBoard.Network.Mihomo;

// What the leak audit reads of mihomo, turned into the model's words. Every field was read in mihomo's source
// at tag v1.19.31, and each reader below names the file that showed it. Nothing here was learned from a
// running engine. The settings are read here; the rules and the proxies each have a file of their own.
//
// SECURITY INVARIANT: what the engine answers is input. Each field is read by itself, for its presence and its
// kind as well as its value. A field that is missing, of another kind, or of a value this code does not know is
// "not told", with the reason, and never a default: a default would let the audit say "in order" of something
// it did not see. A field that is left out counts as off only where the engine's source was read. Nothing here
// throws for what an answer holds: an answer that is not JSON is an engine that is unavailable, and text that
// cannot be read is not understood.
internal static partial class MihomoTranslator
{
    /// <summary>
    /// The versions of the engine whose source these readers were checked against, as the engine names them
    /// without the leading "v". mihomo leaves some settings out of an answer when they are off. What an absent
    /// field means is known for these versions and for no other, so on any other it is not told.
    /// </summary>
    internal static readonly string[] VerifiedVersions = ["1.19.31"];

    /// <summary>How many rules are read. An answer with more is not read in part: the rules are then not told.</summary>
    internal const int MaxRules = 100_000;

    /// <summary>How many proxies are read. An answer with more is not read in part: the proxies are then not told.</summary>
    internal const int MaxProxies = 16_384;

    /// <summary>
    /// How many members of one group are read. The engine's own group of everything lists every proxy there is,
    /// so a group may list as many as there may be proxies, and none can list more of them than that. An answer
    /// with a longer list is not read in part: the proxies are then not told.
    /// </summary>
    internal const int MaxMembers = MaxProxies;

    /// <summary>How much of one value of the engine's is shown beside a finding.</summary>
    internal const int MaxShown = 96;

    /// <summary>How many items of a list of the engine's are shown beside a finding.</summary>
    internal const int MaxListed = 4;

    private const LeakNotToldReason NotAnswered = LeakNotToldReason.NotAnswered;
    private const LeakNotToldReason NotUnderstood = LeakNotToldReason.NotUnderstood;

    // hub/route/configs.go: the inbound ports of config.Inbound, in the order they are shown here. The first is
    // the one SwitchBoard calls the proxy port.
    private static readonly string[] InboundPortNames = ["mixed-port", "port", "socks-port", "redir-port", "tproxy-port"];

    // listener/listener.go, GetPorts(): the two servers whose answer is their address with their key in it.
    private static readonly (string Name, string Protocol)[] ServersWithTheirKeyInTheirAddress =
    [
        ("ss-config", "Shadowsocks"),
        ("vmess-config", "VMess"),
    ];

    // log/level.go: LogLevel.String().
    private static readonly string[] LogLevels = ["debug", "info", "warning", "error", "silent"];

    /// <summary>
    /// One reading of the engine for the leak audit, from the four answers it is made of: <c>GET /version</c>,
    /// <c>GET /configs</c>, <c>GET /rules</c>, and <c>GET /proxies</c>, the last three as the bytes that came.
    /// An answer among them that is not JSON is an engine that is unavailable.
    /// </summary>
    public static Result<RunningEngine, Error> ToRunningEngine(
        VersionPayload version,
        ReadOnlySequence<byte> settings,
        ReadOnlySequence<byte> rules,
        ReadOnlySequence<byte> proxies)
    {
        // hub/route/server.go, version(): {"meta": ..., "version": constant.Version}. A release is built as
        // "v1.19.31", and a package may build the same source as "1.19.31".
        var named = string.IsNullOrWhiteSpace(version.Version) ? null : version.Version.Trim();
        var verified = named is not null && VerifiedVersions.Contains(named.StartsWith('v') ? named[1..] : named, StringComparer.Ordinal);

        try
        {
            // The settings are small, and are looked into field by field. The document is given back when the
            // reading is made: nothing of it is kept, and no value in the reading points into it.
            using var inForce = JsonDocument.Parse(settings);
            var names = new Names();
            return new RunningEngine(
                named is null ? "unknown" : Shown(named),
                ToMode(inForce.RootElement),
                ToTunnel(inForce.RootElement, verified),
                ToInbound(inForce.RootElement, verified),
                Flag(inForce.RootElement, "ipv6", "ipv6"),
                ToDebugLogLevel(inForce.RootElement),
                ToRules(rules, verified, names),
                ToProxies(proxies, names));
        }
        catch (JsonException)
        {
            return new EngineUnavailableError(MihomoApiClient.CouldNotBeRead);
        }
    }

    // ---- GET /configs ----------------------------------------------------------------------------------------
    // hub/route/configs.go, getConfigs(): the answer is executor.GetGeneral(), a config.General with its
    // config.Inbound inlined (config/config.go). Its fields are what is in force now, not what the file says.

    // "mode": tunnel/mode.go, TunnelMode.MarshalText(): "rule", "global", or "direct".
    private static Told<RoutingMode> ToMode(JsonElement settings) => Text(settings, "mode", "mode").Then(text =>
        ToRoutingMode(text) is var mode and not RoutingMode.Unknown
            ? Told<RoutingMode>.Of(mode, Said($"mode: {Shown(text)}"))
            : Told<RoutingMode>.Not(NotUnderstood, Said($"mode: {Shown(text)}")));

    // "log-level": log/level.go. hub/hub.go mounts the controller's debug route when the level is debug as the
    // controller starts, and hub/route/server.go mounts it outside the group that asks for the secret.
    private static Told<bool> ToDebugLogLevel(JsonElement settings) => Text(settings, "log-level", "log-level").Then(text =>
        LogLevels.Contains(text, StringComparer.Ordinal)
            ? Told<bool>.Of(text == "debug", Said($"log-level: {text}"))
            : Told<bool>.Not(NotUnderstood, Said($"log-level: {Shown(text)}")));

    // "tun": listener/config/tun.go, the Tun structure, as listener.GetTunConf() gives it: the settings the
    // tunnel was made with.
    private static RunningTunnel ToTunnel(JsonElement settings, bool verified)
    {
        if (!Property(settings, "tun", out var tun) || tun.ValueKind == JsonValueKind.Null)
        {
            var absent = Told<bool>.Not(NotAnswered, Said("tun: absent"));
            return new RunningTunnel(absent, absent, absent, absent);
        }

        if (tun.ValueKind != JsonValueKind.Object)
        {
            var other = Told<bool>.Not(NotUnderstood, Said("tun: not an object"));
            return new RunningTunnel(other, other, other, other);
        }

        return new RunningTunnel(
            Flag(tun, "enable", "tun.enable"),
            Flag(tun, "auto-route", "tun.auto-route"),
            ToTunnelHasIpv6Address(tun, verified),
            ToForwardsIcmpEcho(tun, verified));
    }

    // "tun.inet6-address", a list of prefixes written with omitempty. config/config.go, parseIPV6(): the engine
    // empties it when its "ipv6" is off, and when config/utils.go, verifyIP6(), finds no global IPv6 address on
    // this machine as the configuration is read. So a tunnel that carries IPv6 shows its address here, and one
    // that does not shows nothing.
    private static Told<bool> ToTunnelHasIpv6Address(JsonElement tun, bool verified)
    {
        const string path = "tun.inet6-address";
        if (!Property(tun, "inet6-address", out var addresses) || addresses.ValueKind == JsonValueKind.Null)
        {
            return OffWhenLeftOut(verified, value: false, path);
        }

        if (addresses.ValueKind != JsonValueKind.Array)
        {
            return Told<bool>.Not(NotUnderstood, Said($"{path}: not a list"));
        }

        // SECURITY INVARIANT: that the list holds something is not that the tunnel has an IPv6 address. Every
        // item has to be an IPv6 prefix, as the engine writes one, or the list is not understood.
        foreach (var item in addresses.EnumerateArray())
        {
            if (!TryString(item, out var written) || !TryPrefix(written, out var address, out _) || address.AddressFamily != AddressFamily.InterNetworkV6)
            {
                return Told<bool>.Not(NotUnderstood, Said($"{path}: not a list of IPv6 prefixes"));
            }
        }

        return addresses.GetArrayLength() == 0
            ? Told<bool>.Of(false, Said($"{path}: none"))
            : Told<bool>.Of(true, EngineWords.Of($"{path}: {Items(addresses)}", $"{path}: {HowMany(addresses)}"));
    }

    // "tun.disable-icmp-forwarding", written with omitempty, so it is in the answer only when it is true.
    // listener/sing_tun/prepare.go, PrepareConnection(): unless it is set, an ICMP echo to an address outside the
    // tunnel's own ranges is sent on directly.
    private static Told<bool> ToForwardsIcmpEcho(JsonElement tun, bool verified)
    {
        const string path = "tun.disable-icmp-forwarding";
        if (!Property(tun, "disable-icmp-forwarding", out var disabled))
        {
            return OffWhenLeftOut(verified, value: true, path);
        }

        return disabled.ValueKind switch
        {
            JsonValueKind.True => Told<bool>.Of(false, Said($"{path}: true")),
            JsonValueKind.False => Told<bool>.Of(true, Said($"{path}: false")),
            _ => Told<bool>.Not(NotUnderstood, Said($"{path}: not true or false")),
        };
    }

    /// <summary>
    /// A setting the engine leaves out of its answer when it is off. That is its answer on a version whose source
    /// was read, and on any other it is nothing that can be built on.
    /// </summary>
    private static Told<bool> OffWhenLeftOut(bool verified, bool value, string path) => verified
        ? Told<bool>.Of(value, Said($"{path}: absent"))
        : Told<bool>.Not(LeakNotToldReason.EngineNotVerified, Said($"{path}: absent"));

    private static RunningInbound ToInbound(JsonElement settings, bool verified) => new(
        ToOpenPorts(settings),
        ToOtherMachinesMayConnect(settings),
        ToEveryOtherMachineAuthenticates(settings, verified),
        ToOtherServers(settings));

    // "mixed-port", "port", "socks-port", "redir-port", "tproxy-port": config.Inbound, as listener.GetPorts()
    // gives them. 0 is a port that is not open.
    private static Told<IReadOnlyList<int>> ToOpenPorts(JsonElement settings)
    {
        var open = new List<int>();
        var says = new List<string>();
        foreach (var name in InboundPortNames)
        {
            if (!Property(settings, name, out var port))
            {
                return Told<IReadOnlyList<int>>.Not(NotAnswered, Said($"{name}: absent"));
            }

            if (port.ValueKind != JsonValueKind.Number || !port.TryGetInt32(out var number) || number is < 0 or > 65535)
            {
                return Told<IReadOnlyList<int>>.Not(NotUnderstood, Said($"{name}: not a port"));
            }

            says.Add($"{name}: {number}");
            if (number != 0)
            {
                open.Add(number);
            }
        }

        return Told<IReadOnlyList<int>>.Of(open, Said(string.Join(", ", says)));
    }

    // "allow-lan" and "bind-address": listener/listener.go, genAddr(). Without allow-lan every inbound port is
    // bound to 127.0.0.1 whatever the bind address says. With it, "*" is every address and anything else is
    // that one address.
    private static Told<bool> ToOtherMachinesMayConnect(JsonElement settings)
    {
        var allowLan = Flag(settings, "allow-lan", "allow-lan");
        if (!allowLan.TryGet(out var allowed) || !allowed)
        {
            return allowLan;
        }

        // SECURITY INVARIANT: the address and the prefixes are the engine's own detail. Told plainly, the address
        // is what it is, this Mac only, every address, or another address, and a list is how many prefixes it has.
        return Text(settings, "bind-address", $"{allowLan.EngineSays.InDetail}, bind-address").Then(address =>
        {
            var (allowed, refused) = (ToSourceFilter(settings, "lan-allowed-ips", ifNone: ", lan-allowed-ips: none"), ToSourceFilter(settings, "lan-disallowed-ips", ifNone: string.Empty));
            return Told<bool>.Of(!IsThisMacOnly(address), EngineWords.Of(
                $"{allowLan.EngineSays.InDetail}, bind-address: {Shown(address)}{allowed.InDetail}{refused.InDetail}",
                $"{allowLan.EngineSays.Plainly}, bind-address: {WhatItIs(address)}{allowed.Plainly}{refused.Plainly}"));
        });
    }

    // "lan-allowed-ips" and "lan-disallowed-ips": adapter/inbound/ipfilter.go. They narrow which sources an
    // inbound port lets in. They are shown beside the finding and not weighed: config/config.go allows every
    // address unless told otherwise, which is then not said, and neither is that no source is refused.
    private static EngineWords ToSourceFilter(JsonElement settings, string name, string ifNone)
    {
        if (!Property(settings, name, out var sources) || sources.ValueKind != JsonValueKind.Array)
        {
            return EngineWords.None;
        }

        if (sources.GetArrayLength() == 0)
        {
            return Said(ifNone);
        }

        var items = Items(sources);
        return items == "0.0.0.0/0, ::/0" ? EngineWords.None : EngineWords.Of($", {name}: {items}", $", {name}: {HowMany(sources)}");
    }

    // "authentication": hub/executor/executor.go, GetGeneral(), gives the user names and no passwords, and null
    // when there is no user. "skip-auth-prefixes": adapter/inbound/auth.go, the sources that are let in without
    // one, written without omitempty and so null while there are none. The names are counted and never shown.
    private static Told<bool> ToEveryOtherMachineAuthenticates(JsonElement settings, bool verified)
    {
        if (!Property(settings, "authentication", out var users))
        {
            return Told<bool>.Not(NotAnswered, Said("authentication: absent"));
        }

        if (users.ValueKind is not (JsonValueKind.Array or JsonValueKind.Null))
        {
            return Told<bool>.Not(NotUnderstood, Said("authentication: not a list"));
        }

        var count = users.ValueKind == JsonValueKind.Array ? users.GetArrayLength() : 0;
        if (count == 0)
        {
            return Told<bool>.Of(false, Said("authentication: none"));
        }

        // SECURITY INVARIANT: users are counted only when each is a name. A list that holds anything else is
        // not understood: counted, it would turn ports that are open to other machines into ports that ask
        // each of them for a password.
        foreach (var user in users.EnumerateArray())
        {
            if (!TryString(user, out var name) || name.Length == 0)
            {
                return Told<bool>.Not(NotUnderstood, Said("authentication: not a list of user names"));
            }
        }

        var says = $"authentication: {count} {(count == 1 ? "user" : "users")}";
        if (!Property(settings, "skip-auth-prefixes", out var skipped) || skipped.ValueKind == JsonValueKind.Null)
        {
            // SECURITY INVARIANT: that no source is let in without a password is the good answer, and it is
            // taken from a field that is left out, or null, only where the engine's source was read.
            return verified
                ? Told<bool>.Of(true, Said(says))
                : Told<bool>.Not(LeakNotToldReason.EngineNotVerified, Said($"{says}, skip-auth-prefixes: {(skipped.ValueKind == JsonValueKind.Null ? "null" : "absent")}"));
        }

        if (skipped.ValueKind != JsonValueKind.Array)
        {
            return Told<bool>.Not(NotUnderstood, Said($"{says}, skip-auth-prefixes: not a list"));
        }

        // A source range that is not this Mac itself is let in without a password. One that cannot be read is
        // taken for such a range: it is not known to be this Mac's.
        var onlyThisMac = true;
        foreach (var prefix in skipped.EnumerateArray())
        {
            if (!TryString(prefix, out var range) || !IsThisMacOnlyRange(range))
            {
                onlyThisMac = false;
                break;
            }
        }

        return Told<bool>.Of(onlyThisMac, skipped.GetArrayLength() == 0
            ? Said(says)
            : EngineWords.Of($"{says}, skip-auth-prefixes: {Items(skipped)}", $"{says}, skip-auth-prefixes: {HowMany(skipped)}"));
    }

    // "ss-config" and "vmess-config": listener/listener.go, GetPorts(), the address of a Shadowsocks or VMess
    // server the engine runs, with its key in the same text. "tuic-server": listener/config/tuic.go, with its
    // tokens, its users' passwords, and its private key beside "enable".
    //
    // SECURITY INVARIANT: these values hold keys. They are read for whether they are set and for nothing else:
    // no part of one is kept, shown beside a finding, or written anywhere. Not even a string is made of one:
    // whether it is set is seen in how long it is written.
    private static Told<IReadOnlyList<string>> ToOtherServers(JsonElement settings)
    {
        var running = new List<string>();
        var says = new List<string>();
        Told<IReadOnlyList<string>>? unread = null;

        foreach (var (name, protocol) in ServersWithTheirKeyInTheirAddress)
        {
            if (!Property(settings, name, out var server))
            {
                unread ??= Told<IReadOnlyList<string>>.Not(NotAnswered, Said($"{name}: absent"));
            }
            else if (server.ValueKind != JsonValueKind.String)
            {
                unread ??= Told<IReadOnlyList<string>>.Not(NotUnderstood, Said($"{name}: not text"));
            }
            else if (IsWrittenEmpty(server))
            {
                says.Add($"{name}: empty");
            }
            else
            {
                running.Add(protocol);
                says.Add($"{name}: set");
            }
        }

        Told<bool> tuic;
        if (!Property(settings, "tuic-server", out var tuicServer))
        {
            tuic = Told<bool>.Not(NotAnswered, Said("tuic-server: absent"));
        }
        else if (tuicServer.ValueKind != JsonValueKind.Object)
        {
            tuic = Told<bool>.Not(NotUnderstood, Said("tuic-server: not an object"));
        }
        else
        {
            tuic = Flag(tuicServer, "enable", "tuic-server.enable");
        }

        if (!tuic.TryGet(out var enabled))
        {
            unread ??= Told<IReadOnlyList<string>>.Not(tuic.Why ?? NotAnswered, tuic.EngineSays);
        }
        else
        {
            says.Add(tuic.EngineSays.InDetail);
            if (enabled)
            {
                running.Add("TUIC");
            }
        }

        // A server that is seen to run is said, whatever else could not be read. That none runs is said only
        // when all three were read.
        return running.Count == 0 && unread is not null
            ? unread
            : Told<IReadOnlyList<string>>.Of(running, Said(string.Join(", ", says)));
    }

    // ---- reading one field of the settings -----------------------------------------------------------------

    /// <summary>
    /// A field of an object, by its name. JSON lets an object hold a name that cannot be read as text, and the
    /// library throws when it meets one while it looks. Such a name is the name of no field SwitchBoard reads,
    /// so the field is then looked for among the names that are written without an escape, where the last one
    /// counts, as it does for the library.
    /// </summary>
    private static bool Property(JsonElement parent, string name, out JsonElement value)
    {
        value = default;
        if (parent.ValueKind != JsonValueKind.Object)
        {
            return false;
        }

        try
        {
            return parent.TryGetProperty(name, out value);
        }
        catch (InvalidOperationException)
        {
            var found = false;
            foreach (var field in parent.EnumerateObject())
            {
                if (!JsonMarshal.GetRawUtf8PropertyName(field).Contains((byte)'\\') && field.NameEquals(name))
                {
                    value = field.Value;
                    found = true;
                }
            }

            return found;
        }
    }

    private static Told<bool> Flag(JsonElement parent, string name, string path)
    {
        if (!Property(parent, name, out var value))
        {
            return Told<bool>.Not(NotAnswered, Said($"{path}: absent"));
        }

        return value.ValueKind switch
        {
            JsonValueKind.True => Told<bool>.Of(true, Said($"{path}: true")),
            JsonValueKind.False => Told<bool>.Of(false, Said($"{path}: false")),
            _ => Told<bool>.Not(NotUnderstood, Said($"{path}: not true or false")),
        };
    }

    private static Told<string> Text(JsonElement parent, string name, string path)
    {
        if (!Property(parent, name, out var value))
        {
            return Told<string>.Not(NotAnswered, Said($"{path}: absent"));
        }

        if (value.ValueKind != JsonValueKind.String)
        {
            return Told<string>.Not(NotUnderstood, Said($"{path}: not text"));
        }

        return TryString(value, out var text)
            ? Told<string>.Of(text, Said(path))
            : Told<string>.Not(NotUnderstood, Said($"{path}: text that cannot be read"));
    }

    private static Told<TOut> Then<TIn, TOut>(this Told<TIn> told, Func<TIn, Told<TOut>> then) =>
        told.TryGet(out var value) ? then(value) : Told<TOut>.Not(told.Why ?? NotAnswered, told.EngineSays);

    // ---- reading text ----------------------------------------------------------------------------------------

    // SECURITY INVARIANT: these three are the one place where text of an answer is read. JSON lets an answer
    // hold half of a pair of surrogates, and bytes that are no UTF-8, and the library throws when either is asked
    // for as text. Here that is caught and said as text that could not be read, which every caller takes for
    // "not understood". Nothing else in this adapter asks an answer for its text.

    /// <summary>The text of a value that is a string, when it can be read as text.</summary>
    private static bool TryString(JsonElement value, [NotNullWhen(true)] out string? text)
    {
        text = null;
        if (value.ValueKind != JsonValueKind.String)
        {
            return false;
        }

        try
        {
            text = value.GetString();
            return text is not null;
        }
        catch (InvalidOperationException)
        {
            return false;
        }
    }

    /// <summary>The text of the string or the name the reader stands on, when it can be read as text.</summary>
    private static bool TryString(ref Utf8JsonReader reader, [NotNullWhen(true)] out string? text)
    {
        text = null;
        if (!MayBeText(ref reader))
        {
            return false;
        }

        try
        {
            text = reader.GetString();
            return text is not null;
        }
        catch (InvalidOperationException)
        {
            return false;
        }
    }

    /// <summary>
    /// The text of the string or the name the reader stands on, written into a buffer of the caller's, when it
    /// can be read as text and is no longer than the buffer. No string is made of it.
    /// </summary>
    private static bool TryText(ref Utf8JsonReader reader, Span<char> into, out int written)
    {
        // Text is never longer, counted as a string counts, than the bytes it is written in.
        written = 0;
        if (!MayBeText(ref reader) || (reader.HasValueSequence ? reader.ValueSequence.Length : reader.ValueSpan.Length) > into.Length)
        {
            return false;
        }

        try
        {
            written = reader.CopyString(into);
            return true;
        }
        catch (InvalidOperationException)
        {
            return false;
        }
    }

    // Bytes that are no UTF-8 are seen without asking for the text, which is the common way to be unreadable.
    // Text that lies across two parts of an answer, or is written with an escape, is found out by asking.
    private static bool MayBeText(ref Utf8JsonReader reader) =>
        reader.TokenType is JsonTokenType.String or JsonTokenType.PropertyName
        && (reader.HasValueSequence || reader.ValueIsEscaped || Utf8.IsValid(reader.ValueSpan));

    /// <summary>Whether a value that is a string is written as the empty one. Nothing of the value is read.</summary>
    private static bool IsWrittenEmpty(JsonElement text) => JsonMarshal.GetRawUtf8Value(text).Length == 2;

    // ---- what is shown ---------------------------------------------------------------------------------------

    /// <summary>
    /// A value of the engine's as it is shown beside a finding: on one line, with nothing in it that a terminal
    /// or a page would act on, and no longer than <see cref="MaxShown"/>.
    /// </summary>
    internal static string Shown(string text) => EngineText.OnOneLine(text, MaxShown);

    /// <summary>Words of the engine's that hold nothing an observer may not see.</summary>
    private static EngineWords Said(string words) => EngineWords.ForAll(words);

    /// <summary>The first few items of a list of the engine's, and how many more there are.</summary>
    private static string Items(JsonElement list)
    {
        var count = list.GetArrayLength();
        var shown = list.EnumerateArray()
            .Take(MaxListed)
            .Select(item => TryString(item, out var text) ? Shown(text) : "?");
        return count == 0 ? "none" : string.Join(", ", shown) + (count > MaxListed ? $", and {count - MaxListed} more" : string.Empty);
    }

    /// <summary>How many prefixes a list of the engine's holds, which is what an observer is told of it.</summary>
    private static string HowMany(JsonElement list) => list.GetArrayLength() == 1 ? "1 prefix" : $"{list.GetArrayLength()} prefixes";

    /// <summary>
    /// What a bind address is, which is what an observer is told of it. listener/listener.go, genAddr(): "*" is
    /// every address, and so is an address that is empty, or is the one that stands for all of them.
    /// </summary>
    private static string WhatItIs(string address)
    {
        if (IsThisMacOnly(address))
        {
            return "this Mac only";
        }

        return address is "" or "*" || (IPAddress.TryParse(address.AsSpan().Trim("[]"), out var parsed) && (parsed.Equals(IPAddress.Any) || parsed.Equals(IPAddress.IPv6Any)))
            ? "every address"
            : "another address";
    }

    /// <summary>Whether a bind address is this Mac's own loopback, so that nothing else can connect to it.</summary>
    private static bool IsThisMacOnly(string address) =>
        address.Equals("localhost", StringComparison.OrdinalIgnoreCase)
        || (IPAddress.TryParse(address.AsSpan().Trim("[]"), out var parsed) && IPAddress.IsLoopback(parsed));

    /// <summary>
    /// Whether a range of source addresses, written as an address and a prefix length, holds nothing but this
    /// Mac's own loopback: within 127.0.0.0/8, or ::1 alone.
    /// </summary>
    private static bool IsThisMacOnlyRange(string range) =>
        TryPrefix(range, out var address, out var bits)
        && IPAddress.IsLoopback(address)
        && (address.AddressFamily == AddressFamily.InterNetwork ? bits >= 8 : bits == 128);

    /// <summary>
    /// A prefix as the engine writes one: an address, a stroke, and how many of its bits count, with nothing
    /// before, between, or after. An address with brackets, a zone, or an IPv4 address inside an IPv6 one is none.
    /// </summary>
    private static bool TryPrefix(string written, [NotNullWhen(true)] out IPAddress? address, out int bits)
    {
        address = null;
        bits = 0;
        if (written.Split('/') is not [var host, var length]
            || host.AsSpan().IndexOfAny("[]% ") >= 0
            || !IPAddress.TryParse(host, out var parsed)
            || parsed.IsIPv4MappedToIPv6
            || !int.TryParse(length, NumberStyles.None, CultureInfo.InvariantCulture, out bits)
            || bits > (parsed.AddressFamily == AddressFamily.InterNetwork ? 32 : 128))
        {
            return false;
        }

        address = parsed;
        return true;
    }

    /// <summary>
    /// The names met in one reading, each made once. Thousands of rules name the same few proxies, and every
    /// group lists names the engine listed already: a name that was met before costs a look, and no string.
    /// </summary>
    private sealed class Names
    {
        /// <summary>
        /// How long a name may be written, in bytes: each character of a name the model can hold, written as
        /// the escape JSON has for any character. Whatever is written longer is no name.
        /// </summary>
        private const int MaxWritten = ProxyNameConsts.MaxLength * 6;

        private readonly Dictionary<string, ProxyName> _met = new(StringComparer.Ordinal);

        // Where a name is written to be looked up. One for the reading, and not one made for each name.
        private readonly char[] _written = new char[MaxWritten];

        /// <summary>The name, or null when the model cannot hold it.</summary>
        public ProxyName? Of(string text)
        {
            if (_met.TryGetValue(text, out var met))
            {
                return met;
            }

            if (!ProxyName.Create(text).TryGetValue(out var name))
            {
                return null;
            }

            _met[text] = name;
            return name;
        }

        /// <summary>The name the reader stands on, or null when it cannot be read as text or the model cannot hold it.</summary>
        public ProxyName? Of(ref Utf8JsonReader reader)
        {
            if (!TryText(ref reader, _written, out var length))
            {
                return null;
            }

            var written = _written.AsSpan(0, length);
            return _met.GetAlternateLookup<ReadOnlySpan<char>>().TryGetValue(written, out var met) ? met : Of(written.ToString());
        }
    }
}
