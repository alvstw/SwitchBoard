using System.Buffers;
using System.Text.Json;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Domain.Routing;

namespace SwitchBoard.Network.Mihomo;

// GET /rules. hub/route/rules.go, getRules(): {"rules": [{"index", "type", "payload", "proxy", "size", "extra"}]},
// the top-level rules in the order tunnel/tunnel.go, match(), tries them. "type" is constant/rule.go,
// RuleType.String(). "extra" is written with omitempty for a rule the engine can switch off, which at v1.19.31
// is every top-level rule (config/config.go, parseRules()), and "extra.disabled" is rules/wrapper/wrapper.go: a
// rule that is disabled never matches.
//
// The answer is read from its first byte to its last, once, and no document is made of it: an engine may have a
// hundred thousand rules, and what is kept of each is what the audit goes by. What is not a field read here is
// passed over without being kept, so an answer costs what its rules cost and not what its size would.
internal static partial class MihomoTranslator
{
    private static Told<IReadOnlyList<RunningRule>> ToRules(ReadOnlySequence<byte> answer, bool verified, Names names)
    {
        var reader = new Utf8JsonReader(answer);
        reader.Read();
        if (reader.TokenType != JsonTokenType.StartObject)
        {
            ReadToTheEnd(ref reader);
            return Told<IReadOnlyList<RunningRule>>.Not(NotAnswered, Said("rules: absent"));
        }

        Told<IReadOnlyList<RunningRule>>? rules = null;
        var understood = true;
        while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
        {
            var named = NameOf(ref reader, "rules"u8);
            reader.Read();
            if (named == Named.This && rules is null)
            {
                rules = ToRuleList(ref reader, verified, names);
                continue;
            }

            // A name that cannot be compared, or the rules said twice, is no answer SwitchBoard understands.
            understood &= named == Named.Another;
            reader.Skip();
        }

        ReadToTheEnd(ref reader);
        return understood
            ? rules ?? Told<IReadOnlyList<RunningRule>>.Not(NotAnswered, Said("rules: absent"))
            : Told<IReadOnlyList<RunningRule>>.Not(NotUnderstood, Said("rules: not an answer SwitchBoard can read"));
    }

    private static Told<IReadOnlyList<RunningRule>> ToRuleList(ref Utf8JsonReader reader, bool verified, Names names)
    {
        if (reader.TokenType != JsonTokenType.StartArray)
        {
            reader.Skip();
            return Told<IReadOnlyList<RunningRule>>.Not(NotUnderstood, Said("rules: not a list"));
        }

        // One rule that cannot be read leaves the rules not told: it could be the rule everything turns on.
        // The rules after it, and the rules beyond the cap, are counted and not read.
        var rules = new List<RunningRule>();
        Told<IReadOnlyList<RunningRule>>? unread = null;
        var count = 0;
        while (reader.Read() && reader.TokenType != JsonTokenType.EndArray)
        {
            var index = count++;
            if (unread is not null || index >= MaxRules)
            {
                reader.Skip();
                continue;
            }

            unread = ToRule(ref reader, index, verified, names, out var rule);
            if (rule is not null)
            {
                rules.Add(rule);
            }
        }

        if (count > MaxRules)
        {
            return Told<IReadOnlyList<RunningRule>>.Not(LeakNotToldReason.TooMuch, Said($"rules: {count}"));
        }

        return unread ?? Told<IReadOnlyList<RunningRule>>.Of(rules, Said($"rules: {count}"));
    }

    /// <summary>One rule, read from the token it begins at to the token it ends at. Null, and the rule, when it was read; why the rules are not told when it was not.</summary>
    private static Told<IReadOnlyList<RunningRule>>? ToRule(ref Utf8JsonReader reader, int index, bool verified, Names names, out RunningRule? rule)
    {
        rule = null;
        var notARule = Told<IReadOnlyList<RunningRule>>.Not(NotUnderstood, Said($"rules[{index}]: not a rule SwitchBoard can read"));
        if (reader.TokenType != JsonTokenType.StartObject)
        {
            reader.Skip();
            return notARule;
        }

        var type = default(TextField);
        var payload = default(TextField);
        var proxy = default(TextField);
        var extra = SwitchedOff.LeftOut;
        var extraSaid = false;
        var understood = true;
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
            else if (reader.ValueTextEquals("payload"u8))
            {
                reader.Read();
                payload.Read(ref reader);
            }
            else if (reader.ValueTextEquals("proxy"u8))
            {
                reader.Read();
                proxy.Read(ref reader);
            }
            else if (reader.ValueTextEquals("extra"u8))
            {
                reader.Read();
                understood &= !extraSaid;
                extraSaid = true;
                extra = ToSwitchedOff(ref reader);
            }
            else
            {
                reader.Read();
                reader.Skip();
            }
        }

        // A rule has a kind and names a proxy, each as text that can be read. What it matches is text when it is
        // there, and a rule that says anything twice, or of another kind than it has, is not a rule.
        if (!understood || type.Text is null || proxy.Text is null || payload.NotText || extra == SwitchedOff.NotUnderstood)
        {
            return notARule;
        }

        // SECURITY INVARIANT: a rule that does not say whether it is switched off is in force only where the
        // engine's source was read: there it is a rule the engine cannot switch off. On any other version it is
        // not known what leaving that out means, and no rule is said to be in force.
        if (extra is SwitchedOff.LeftOut or SwitchedOff.Null && !verified)
        {
            return Told<IReadOnlyList<RunningRule>>.Not(
                LeakNotToldReason.EngineNotVerified,
                Said($"rules[{index}].extra: {(extra == SwitchedOff.Null ? "null" : "absent")}"));
        }

        var matches = payload.Text ?? string.Empty;
        var switchedOff = extra == SwitchedOff.Yes;

        // rules/common/final.go: "Match" matches everything. rules/common/network_type.go: "Network" matches by
        // "tcp" or "udp" alone. A rule that says the same through AND, OR, or NOT is not recognised as either:
        // it is a rule that matches some connections.
        var reach = type.Text switch
        {
            "Match" => RuleReach.Everything,
            "SubRules" => RuleReach.ThroughSubRules,
            "Network" when matches.Equals("udp", StringComparison.OrdinalIgnoreCase) => RuleReach.AllUdp,
            "Network" when matches.Equals("tcp", StringComparison.OrdinalIgnoreCase) => RuleReach.NoUdp,
            _ => RuleReach.SomeConnections,
        };

        // For sub-rules "proxy" is the name of the set, not of a proxy.
        ProxyName? target = null;
        if (reach != RuleReach.ThroughSubRules && (target = names.Of(proxy.Text)) is null)
        {
            return notARule;
        }

        rule = new RunningRule(index, reach, target, switchedOff, ToRuleWords(index, type.Text, matches, proxy.Text, switchedOff));
        return null;
    }

    // rules/common/in_user.go: the payload of an "InUser" rule is the names of inbound users, with a stroke
    // between them. rules/logic/logic.go: a rule made of others writes each of them into its payload by its
    // kind, "InUser" among them, and sub-rules keep the payload as the configuration wrote it, "IN-USER". Both
    // spellings are looked for in any case, in a rule's kind and in what it matches.
    private static bool IsOfUsers(string kind) =>
        kind.Equals("InUser", StringComparison.OrdinalIgnoreCase) || kind.Equals("IN-USER", StringComparison.OrdinalIgnoreCase);

    private static bool NamesUsers(string payload) =>
        payload.Contains("InUser", StringComparison.OrdinalIgnoreCase) || payload.Contains("IN-USER", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// A rule in the engine's words, told twice. In the engine's own detail it is its kind, what it matches, and
    /// the proxy it names. Plainly it is its kind and the proxy it names, with what it matches only where that
    /// is the kind's own word and can hold nothing else: nothing for a final match, and "tcp" or "udp" for a
    /// rule that goes by the network.
    /// </summary>
    private static EngineWords ToRuleWords(int index, string type, string matches, string proxy, bool switchedOff)
    {
        // SECURITY INVARIANT: a user name is shown to nobody, an administrator included. The users a rule names
        // are counted, as the engine's users are, and a rule that names users inside another rule shows no
        // payload at all.
        var inDetail = matches;
        if (IsOfUsers(type))
        {
            var users = matches.Split('/').Length;
            inDetail = users == 1 ? "1 user" : $"{users} users";
        }
        else if (NamesUsers(matches))
        {
            inDetail = "user names not shown";
        }

        // SECURITY INVARIANT: what a rule matches is the engine's own detail: an address, a path, a name. It is
        // in the plain telling only for the two kinds whose payload is a word of the engine's own, and only when
        // it is that word.
        var plainly = type switch
        {
            "Network" when matches.Equals("tcp", StringComparison.OrdinalIgnoreCase) || matches.Equals("udp", StringComparison.OrdinalIgnoreCase) => matches,
            _ => string.Empty,
        };

        var disabled = switchedOff ? ", disabled" : string.Empty;
        string With(string payload) => $"rules[{index}]: {Shown(payload.Length == 0 ? $"{type},{proxy}" : $"{type},{payload},{proxy}")}{disabled}";
        return inDetail == plainly ? Said(With(inDetail)) : EngineWords.Of(With(inDetail), With(plainly));
    }

    /// <summary>What a rule says of being switched off, read from "extra" to the token it ends at.</summary>
    private static SwitchedOff ToSwitchedOff(ref Utf8JsonReader reader)
    {
        if (reader.TokenType == JsonTokenType.Null)
        {
            return SwitchedOff.Null;
        }

        if (reader.TokenType != JsonTokenType.StartObject)
        {
            reader.Skip();
            return SwitchedOff.NotUnderstood;
        }

        SwitchedOff? said = null;
        var understood = true;
        while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
        {
            var named = NameOf(ref reader, "disabled"u8);
            reader.Read();
            if (named == Named.This && said is null)
            {
                said = reader.TokenType switch
                {
                    JsonTokenType.True => SwitchedOff.Yes,
                    JsonTokenType.False => SwitchedOff.No,
                    _ => SwitchedOff.NotUnderstood,
                };
            }
            else
            {
                understood &= named == Named.Another;
            }

            reader.Skip();
        }

        // "extra" that says nothing of being switched off is not what the engine writes for a rule.
        return understood ? said ?? SwitchedOff.NotUnderstood : SwitchedOff.NotUnderstood;
    }

    private enum SwitchedOff
    {
        /// <summary>The rule has no "extra".</summary>
        LeftOut,

        /// <summary>The rule's "extra" is null.</summary>
        Null,
        No,
        Yes,
        NotUnderstood,
    }

    // ---- reading an answer from first byte to last -----------------------------------------------------------

    /// <summary>How the name the reader stands on compares with the name of a field SwitchBoard reads.</summary>
    private enum Named
    {
        /// <summary>It is that name.</summary>
        This,

        /// <summary>It is another name, of a field SwitchBoard does not read.</summary>
        Another,

        /// <summary>It is written with an escape, and is not compared.</summary>
        NotCompared,
    }

    // SECURITY INVARIANT: the name of a field is compared as it is written, byte for byte. The engine writes
    // none of the names read here with an escape, so a name that has one is not undone to see what it spells:
    // what holds it is not understood. No field hides behind another spelling of its name, and nothing is asked
    // of a name that could throw.
    private static Named NameOf(ref Utf8JsonReader reader, ReadOnlySpan<byte> name) =>
        reader.ValueIsEscaped ? Named.NotCompared : reader.ValueTextEquals(name) ? Named.This : Named.Another;

    /// <summary>
    /// Reads on to the end of the answer. Whatever follows what was read is passed over, and has to be JSON: an
    /// answer that is not, anywhere, is no answer, and the reader says so by throwing what the reading catches.
    /// </summary>
    private static void ReadToTheEnd(ref Utf8JsonReader reader)
    {
        while (reader.Read())
        {
        }
    }

    /// <summary>A field of an answer that is text when it is there: whether it was said, and what it said.</summary>
    private struct TextField
    {
        private bool _said;

        /// <summary>The text, when the field was said once, as text that can be read.</summary>
        public string? Text { get; private set; }

        /// <summary>Whether the field was said and is not that: of another kind, unreadable, or said twice.</summary>
        public bool NotText { get; private set; }

        /// <summary>Reads the value the reader stands on, to the token it ends at.</summary>
        public void Read(ref Utf8JsonReader reader)
        {
            if (!_said && TryString(ref reader, out var text))
            {
                Text = text;
            }
            else
            {
                Text = null;
                NotText = true;
                reader.Skip();
            }

            _said = true;
        }
    }
}
