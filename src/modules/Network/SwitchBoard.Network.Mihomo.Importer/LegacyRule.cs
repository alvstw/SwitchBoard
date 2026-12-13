using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Domain.Configuration;

namespace SwitchBoard.Network.Mihomo.Importer;

/// <summary>Consumes the compiler's rule syntax once, without splitting nested expressions on commas.</summary>
internal ref struct LegacyRule
{
    private ReadOnlySpan<char> _rest;

    public static Result<RoutingRule> Parse(string text)
    {
        var input = new LegacyRule { _rest = text };
        var kind = input.Kind();
        if (kind == default || !input.Take(','))
        {
            return new InvalidValueError("Expected a routing rule keyword.");
        }

        if (IsCompound(kind))
        {
            var conditions = input.Conditions(1);
            if (conditions is null || !input.Take(',') || !input.Target(out var name) || !input._rest.IsEmpty)
            {
                return new InvalidValueError("Invalid compound rule.");
            }

            return CompoundRoutingRule.Create(kind, conditions, name);
        }

        string? value = null;
        if (kind != RuleKind.Match)
        {
            value = input.Token(topLevel: true).ToString();
            if (!input.Take(','))
            {
                return new InvalidValueError("Missing rule target.");
            }
        }

        if (!input.Target(out var target))
        {
            return new InvalidValueError("Invalid rule target.");
        }

        var noResolve = input.Take(',');
        if ((noResolve && input.Token() is not "no-resolve") || !input._rest.IsEmpty)
        {
            return new InvalidValueError("Invalid rule suffix.");
        }

        return LeafRoutingRule.Create(kind, value, target, noResolve);
    }

    private bool Target(out ProxyName target) =>
        ProxyName.Create(Token(topLevel: true).ToString()).TryGetValue(out target!);

    private List<RuleCondition>? Conditions(int depth)
    {
        // SECURITY INVARIANT: INV-RULE-DEPTH
        // Check before descending, independently of validation on the completed domain tree.
        if (depth > NetworkLimits.MaxRuleDepth || !Take('('))
        {
            return null;
        }

        var conditions = new List<RuleCondition>();
        do
        {
            if (!Take('('))
            {
                return null;
            }

            var kind = Kind();
            if (kind == default || !Take(','))
            {
                return null;
            }

            if (IsCompound(kind))
            {
                var nested = Conditions(depth + 1);
                if (nested is null || !CompoundRuleCondition.Create(kind, nested).TryGetValue(out var compound))
                {
                    return null;
                }

                conditions.Add(compound);
            }
            else
            {
                var value = Token().ToString();
                var noResolve = Take(',');
                if ((noResolve && Token() is not "no-resolve")
                    || !LeafRuleCondition.Create(kind, value, noResolve).TryGetValue(out var leaf))
                {
                    return null;
                }

                conditions.Add(leaf);
            }

            if (!Take(')'))
            {
                return null;
            }
        }
        while (Take(','));

        return Take(')') ? conditions : null;
    }

    private bool Take(char delimiter)
    {
        _rest = _rest.TrimStart(' ');
        if (_rest.IsEmpty || _rest[0] != delimiter)
        {
            return false;
        }

        _rest = _rest[1..];
        return true;
    }

    private ReadOnlySpan<char> Token(bool topLevel = false)
    {
        // Outside compound conditions parentheses are ordinary text, for example in an exit name.
        var length = topLevel ? _rest.IndexOf(',') : _rest.IndexOfAny(',', '(', ')');
        if (length < 0)
        {
            length = _rest.Length;
        }

        var token = _rest[..length].Trim(' ');
        _rest = _rest[length..];
        return token;
    }

    private static bool IsCompound(RuleKind kind) => kind is RuleKind.And or RuleKind.Or or RuleKind.Not;

    private RuleKind Kind() => Token() switch
    {
        "DOMAIN" => RuleKind.Domain,
        "DOMAIN-SUFFIX" => RuleKind.DomainSuffix,
        "DOMAIN-KEYWORD" => RuleKind.DomainKeyword,
        "IP-CIDR" => RuleKind.IpCidr,
        "IP-CIDR6" => RuleKind.IpCidr6,
        "GEOIP" => RuleKind.GeoIp,
        "GEOSITE" => RuleKind.GeoSite,
        "RULE-SET" => RuleKind.RuleSet,
        "PROCESS-NAME" => RuleKind.ProcessName,
        "NETWORK" => RuleKind.Network,
        "DST-PORT" => RuleKind.DstPort,
        "MATCH" => RuleKind.Match,
        "AND" => RuleKind.And,
        "OR" => RuleKind.Or,
        "NOT" => RuleKind.Not,
        _ => default,
    };
}
