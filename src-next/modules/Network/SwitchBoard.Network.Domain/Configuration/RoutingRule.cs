using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;

namespace SwitchBoard.Network.Domain.Configuration;

/// <summary>
/// Closed hierarchy of conditions inside a <see cref="CompoundRoutingRule"/>.
/// </summary>
public abstract record RuleCondition
{
    private protected RuleCondition()
    {
    }

    internal abstract int CompoundDepth { get; }
}

/// <summary>
/// Validated leaf matcher inside a compound routing rule (<see cref="RuleKind.Match"/> is forbidden).
/// </summary>
public sealed record LeafRuleCondition : RuleCondition
{
    public RuleKind Kind { get; }

    public string Value { get; }

    public bool NoResolve { get; }

    internal override int CompoundDepth => 0;

    private LeafRuleCondition(RuleKind kind, string value, bool noResolve)
    {
        Kind = kind;
        Value = value;
        NoResolve = noResolve;
    }

    public static Result<LeafRuleCondition> Create(RuleKind kind, string? value, bool noResolve = false)
    {
        if (RoutingRule.ValidateLeafMatcher(kind, value, noResolve, allowMatch: false) is { } error)
        {
            return error;
        }

        return new LeafRuleCondition(kind, value!, noResolve);
    }
}

/// <summary>
/// Validated nested logical combinator (<c>And</c>, <c>Or</c>, or <c>Not</c>) inside a compound rule.
/// </summary>
// SECURITY INVARIANT: INV-RULE-DEPTH
// Compound rule nesting is strictly bounded to depth <= 8, enforces AND/OR >= 2 and NOT == 1,
// and forbids MATCH inside compound expressions.
public sealed record CompoundRuleCondition : RuleCondition
{
    private readonly int _compoundDepth;

    public RuleKind Operator { get; }

    public IReadOnlyList<RuleCondition> Conditions { get; }

    internal override int CompoundDepth => _compoundDepth;

    private CompoundRuleCondition(RuleKind op, IReadOnlyList<RuleCondition> conditions, int compoundDepth)
    {
        Operator = op;
        Conditions = conditions;
        _compoundDepth = compoundDepth;
    }

    public static Result<CompoundRuleCondition> Create(RuleKind op, IReadOnlyList<RuleCondition>? conditions)
    {
        var validated = RoutingRule.ValidateCompoundArguments(op, conditions);
        if (validated.IsFailure)
        {
            return validated.Error;
        }

        return new CompoundRuleCondition(op, validated.Value.Conditions, validated.Value.Depth);
    }

    public bool Equals(CompoundRuleCondition? other) =>
        other is not null
        && base.Equals(other)
        && Operator == other.Operator
        && DomainTextRules.SequenceEquals(Conditions, other.Conditions);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(base.GetHashCode());
        hash.Add(Operator);
        DomainTextRules.AddSequenceHash(ref hash, Conditions);
        return hash.ToHashCode();
    }
}

/// <summary>
/// Closed hierarchy of validated routing rules mapping traffic matchers to a <see cref="ProxyName"/> target.
/// </summary>
public abstract record RoutingRule
{
    private const int MaxRuleValueLength = 512;

    private protected RoutingRule(ProxyName target) => Target = target;

    public ProxyName Target { get; }

    internal static Error? ValidateLeafMatcher(RuleKind kind, string? value, bool noResolve, bool allowMatch)
    {
        if (!Enum.IsDefined(kind))
        {
            return new InvalidValueError("Unsupported routing rule kind.", nameof(kind));
        }

        if (kind is RuleKind.And or RuleKind.Or or RuleKind.Not)
        {
            return new InvalidValueError(
                $"Compound operator '{kind}' cannot be used as a leaf matcher.",
                nameof(kind));
        }

        if (kind == RuleKind.Match)
        {
            if (!allowMatch)
            {
                return new MatchInsideCompoundError();
            }

            if (value is not null)
            {
                return new InvalidValueError("MATCH rule must have Value == null.", nameof(value));
            }

            if (noResolve)
            {
                return new InvalidValueError(
                    "NoResolve is only allowed on IpCidr, IpCidr6, and GeoIp rules.",
                    nameof(noResolve));
            }

            return null;
        }

        if (noResolve && kind is not (RuleKind.IpCidr or RuleKind.IpCidr6 or RuleKind.GeoIp))
        {
            return new InvalidValueError(
                "NoResolve is only allowed on IpCidr, IpCidr6, and GeoIp rules.",
                nameof(noResolve));
        }

        if (!DomainTextRules.IsBoundedVisibleText(value, MaxRuleValueLength) || value.Contains(','))
        {
            return new InvalidValueError(
                $"Rule '{kind}' requires a non-empty value (1..{MaxRuleValueLength} chars) without control/Bidi characters or commas.",
                nameof(value));
        }

        switch (kind)
        {
            case RuleKind.IpCidr:
                var v4 = NetworkCidr.Create(value);
                if (v4.IsFailure || !v4.Value.IsIpv4)
                {
                    return new InvalidValueError($"Invalid IPv4 CIDR '{value}'.", nameof(value));
                }

                break;

            case RuleKind.IpCidr6:
                var v6 = NetworkCidr.Create(value);
                if (v6.IsFailure || !v6.Value.IsIpv6)
                {
                    return new InvalidValueError($"Invalid IPv6 CIDR '{value}'.", nameof(value));
                }

                break;

            case RuleKind.Network:
                if (!string.Equals(value, "TCP", StringComparison.OrdinalIgnoreCase)
                    && !string.Equals(value, "UDP", StringComparison.OrdinalIgnoreCase))
                {
                    return new InvalidValueError("NETWORK rule value must be TCP or UDP.", nameof(value));
                }

                break;

            case RuleKind.DstPort:
                if (!DomainTextRules.IsValidPortOrRange(value))
                {
                    return new InvalidValueError(
                        "DST-PORT rule value must be N (1..65535) or A-B (1 <= A < B <= 65535).",
                        nameof(value));
                }

                break;

            case RuleKind.RuleSet:
                var providerName = ProviderName.Create(value);
                if (providerName.IsFailure
                    || !string.Equals(providerName.Value.Value, value, StringComparison.Ordinal))
                {
                    return providerName.IsFailure
                        ? providerName.Error
                        : new InvalidValueError("RULE-SET provider name must not have leading or trailing whitespace.", nameof(value));
                }

                break;
        }

        return null;
    }

    // SECURITY INVARIANT: INV-RULE-DEPTH
    // Compound rule nesting is strictly bounded to NetworkLimits.MaxRuleDepth (8),
    // with AND/OR requiring >= 2 operands and NOT requiring exactly 1 operand.
    internal static Result<(IReadOnlyList<RuleCondition> Conditions, int Depth)> ValidateCompoundArguments(
        RuleKind op,
        IReadOnlyList<RuleCondition>? conditions)
    {
        if (op is not (RuleKind.And or RuleKind.Or or RuleKind.Not))
        {
            return new InvalidValueError(
                $"RuleKind '{op}' is not a valid compound operator (expected And, Or, or Not).",
                nameof(op));
        }

        if (conditions is null)
        {
            return new InvalidCompoundRuleArityError(op, 0);
        }

        if (op is RuleKind.And or RuleKind.Or)
        {
            if (conditions.Count < 2)
            {
                return new InvalidCompoundRuleArityError(op, conditions.Count);
            }
        }
        else if (conditions.Count != 1)
        {
            return new InvalidCompoundRuleArityError(op, conditions.Count);
        }

        var copy = new RuleCondition[conditions.Count];
        var maxChildDepth = 0;
        for (var i = 0; i < conditions.Count; i++)
        {
            var child = conditions[i];
            if (child is null)
            {
                return new InvalidValueError($"Compound condition at index {i} must not be null.", nameof(conditions));
            }

            if (child.CompoundDepth > maxChildDepth)
            {
                maxChildDepth = child.CompoundDepth;
            }

            copy[i] = child;
        }

        var depth = 1 + maxChildDepth;
        if (depth > NetworkLimits.MaxRuleDepth)
        {
            return new RuleDepthExceededError(NetworkLimits.MaxRuleDepth);
        }

        return Result.Success<(IReadOnlyList<RuleCondition> Conditions, int Depth)>((copy, depth));
    }
}

/// <summary>
/// Single-matcher routing rule (including top-level <see cref="RuleKind.Match"/>).
/// </summary>
public sealed record LeafRoutingRule : RoutingRule
{
    public RuleKind Kind { get; }

    public string? Value { get; }

    public bool NoResolve { get; }

    private LeafRoutingRule(RuleKind kind, string? value, ProxyName target, bool noResolve)
        : base(target)
    {
        Kind = kind;
        Value = value;
        NoResolve = noResolve;
    }

    public static Result<RoutingRule> Create(
        RuleKind kind,
        string? value,
        ProxyName target,
        bool noResolve = false)
    {
        ArgumentNullException.ThrowIfNull(target);

        if (ValidateLeafMatcher(kind, value, noResolve, allowMatch: true) is { } error)
        {
            return error;
        }

        return Result.Success<RoutingRule>(new LeafRoutingRule(kind, value, target, noResolve));
    }

    public static Result<RoutingRule> CreateMatch(ProxyName target) =>
        Create(RuleKind.Match, value: null, target, noResolve: false);
}

/// <summary>
/// Recursive logical-combinator routing rule (<c>And</c>, <c>Or</c>, or <c>Not</c>).
/// </summary>
// SECURITY INVARIANT: INV-RULE-DEPTH
// CompoundRoutingRule rejects nesting depth > 8, invalid arity, and nested MATCH conditions at construction.
public sealed record CompoundRoutingRule : RoutingRule
{
    public RuleKind Operator { get; }

    public IReadOnlyList<RuleCondition> Conditions { get; }

    private CompoundRoutingRule(RuleKind op, IReadOnlyList<RuleCondition> conditions, ProxyName target)
        : base(target)
    {
        Operator = op;
        Conditions = conditions;
    }

    public static Result<RoutingRule> Create(
        RuleKind op,
        IReadOnlyList<RuleCondition>? conditions,
        ProxyName target)
    {
        ArgumentNullException.ThrowIfNull(target);

        var validated = ValidateCompoundArguments(op, conditions);
        if (validated.IsFailure)
        {
            return validated.Error;
        }

        return Result.Success<RoutingRule>(new CompoundRoutingRule(op, validated.Value.Conditions, target));
    }

    public bool Equals(CompoundRoutingRule? other) =>
        other is not null
        && base.Equals(other)
        && Operator == other.Operator
        && DomainTextRules.SequenceEquals(Conditions, other.Conditions);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(base.GetHashCode());
        hash.Add(Operator);
        DomainTextRules.AddSequenceHash(ref hash, Conditions);
        return hash.ToHashCode();
    }
}
