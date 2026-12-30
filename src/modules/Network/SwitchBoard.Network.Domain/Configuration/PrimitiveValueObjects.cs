using System.Globalization;
using System.Net;
using System.Text;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;

namespace SwitchBoard.Network.Domain.Configuration;

/// <summary>
/// UUIDv7 identity of a <see cref="NetworkConfiguration"/> aggregate.
/// </summary>
public readonly record struct NetworkConfigurationId
{
    public Guid Value { get; }

    private NetworkConfigurationId(Guid value) => Value = value;

    public static NetworkConfigurationId New(TimeProvider clock) => new(EntityId.NewGuidV7(clock));

    public static Result<NetworkConfigurationId> Create(Guid value) =>
        value == Guid.Empty
            ? new InvalidValueError("NetworkConfigurationId must not be empty.", nameof(value))
            : new NetworkConfigurationId(value);

    public override string ToString() => Value.ToString("D");
}

/// <summary>
/// Engine unified proxy listener port (<c>0</c> disabled or <c>1..65535</c>).
/// </summary>
public sealed record ProxyPort : IComparable<ProxyPort>
{
    public static readonly ProxyPort Disabled = new(0);

    public static readonly ProxyPort Default = new(7890);

    public int Value { get; }

    public bool IsEnabled => Value > 0;

    private ProxyPort(int value) => Value = value;

    public static Result<ProxyPort> Create(int value)
    {
        if (value is < 0 or > 65535)
        {
            return new InvalidValueError("ProxyPort must be 0 (disabled) or between 1 and 65535.", nameof(value));
        }

        return value switch
        {
            0 => Disabled,
            7890 => Default,
            _ => new ProxyPort(value),
        };
    }

    public int CompareTo(ProxyPort? other) => other is null ? 1 : Value.CompareTo(other.Value);

    public override string ToString() => Value.ToString(CultureInfo.InvariantCulture);
}

/// <summary>
/// Validated TCP/UDP port number (<c>1..65535</c>).
/// </summary>
public sealed record ListenPort : IComparable<ListenPort>
{
    public int Value { get; }

    private ListenPort(int value) => Value = value;

    public static Result<ListenPort> Create(int value)
    {
        if (value is < 1 or > 65535)
        {
            return new InvalidValueError("ListenPort must be between 1 and 65535.", nameof(value));
        }

        return new ListenPort(value);
    }

    public int CompareTo(ListenPort? other) => other is null ? 1 : Value.CompareTo(other.Value);

    public override string ToString() => Value.ToString(CultureInfo.InvariantCulture);
}

/// <summary>
/// Validated listener bind address: either <c>*</c> or a strict IPv4/IPv6 literal.
/// </summary>
public sealed record BindHost
{
    public static readonly BindHost Loopback = new("127.0.0.1", isLoopback: true);

    public static readonly BindHost LoopbackIpv6 = new("::1", isLoopback: true);

    public static readonly BindHost Wildcard = new("*", isLoopback: false);

    public string Value { get; }

    public bool IsLoopback { get; }

    private BindHost(string value, bool isLoopback)
    {
        Value = value;
        IsLoopback = isLoopback;
    }

    public static Result<BindHost> Create(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw) || DomainTextRules.ContainsDisallowedChars(raw))
        {
            return new InvalidValueError("BindHost must be '*' or a valid IP literal.", nameof(raw));
        }

        var trimmed = raw.Trim();
        if (trimmed == "*")
        {
            return Wildcard;
        }

        if (!DomainTextRules.TryParseStrictIpAddress(trimmed, out var ip, out _))
        {
            return new InvalidValueError("BindHost must be '*' or a valid IPv4/IPv6 literal.", nameof(raw));
        }

        var canonical = ip.ToString();
        var isLoopback = IPAddress.IsLoopback(ip);
        return canonical switch
        {
            "127.0.0.1" => Loopback,
            "::1" => LoopbackIpv6,
            _ => new BindHost(canonical, isLoopback),
        };
    }

    public override string ToString() => Value;
}

/// <summary>
/// Validated BSD network interface name (<c>^[a-zA-Z0-9._-]{1,15}$</c>).
/// </summary>
public sealed record NetworkInterfaceName : IComparable<NetworkInterfaceName>
{
    public string Value { get; }

    private NetworkInterfaceName(string value) => Value = value;

    public static Result<NetworkInterfaceName> Create(string? raw)
    {
        if (string.IsNullOrEmpty(raw) || raw.Length > 15)
        {
            return new InvalidValueError(
                "NetworkInterfaceName must be 1..15 ASCII letters, digits, '.', '_', or '-'.",
                nameof(raw));
        }

        foreach (var ch in raw)
        {
            if (ch is not ((>= 'a' and <= 'z') or (>= 'A' and <= 'Z') or (>= '0' and <= '9') or '.' or '_' or '-'))
            {
                return new InvalidValueError(
                    "NetworkInterfaceName must contain only ASCII letters, digits, '.', '_', or '-'.",
                    nameof(raw));
            }
        }

        return new NetworkInterfaceName(raw);
    }

    public int CompareTo(NetworkInterfaceName? other) => string.CompareOrdinal(Value, other?.Value);

    public override string ToString() => Value;
}

/// <summary>
/// Validated name of a proxy, exit, or built-in target (<c>DIRECT</c>, <c>REJECT</c>).
/// </summary>
public sealed record ProxyName : IComparable<ProxyName>
{
    public static readonly ProxyName Direct = new("DIRECT");

    public static readonly ProxyName Reject = new("REJECT");

    public string Value { get; }

    public bool IsBuiltIn =>
        string.Equals(Value, Direct.Value, StringComparison.OrdinalIgnoreCase)
        || string.Equals(Value, Reject.Value, StringComparison.OrdinalIgnoreCase);

    public bool IsReservedBuiltInName =>
        IsBuiltIn
        || string.Equals(Value, "PASS", StringComparison.OrdinalIgnoreCase)
        || string.Equals(Value, "GLOBAL", StringComparison.OrdinalIgnoreCase);

    private ProxyName(string value) => Value = value;

    public static Result<ProxyName> Create(string? raw)
    {
        if (!TryValidateEntityName(raw, "ProxyName", out var trimmed, out var error))
        {
            return error!;
        }

        if (string.Equals(trimmed, Direct.Value, StringComparison.Ordinal))
        {
            return Direct;
        }

        if (string.Equals(trimmed, Reject.Value, StringComparison.Ordinal))
        {
            return Reject;
        }

        return new ProxyName(trimmed);
    }

    public static ProxyName FromGroupName(GroupName groupName)
    {
        ArgumentNullException.ThrowIfNull(groupName);
        return new ProxyName(groupName.Value);
    }

    public int CompareTo(ProxyName? other) => string.CompareOrdinal(Value, other?.Value);

    public override string ToString() => Value;

    internal static bool TryValidateEntityName(
        string? raw,
        string label,
        out string trimmed,
        out Error? error)
    {
        trimmed = string.Empty;
        error = null;

        if (string.IsNullOrWhiteSpace(raw))
        {
            error = new InvalidValueError($"{label} must be 1..{NetworkLimits.MaxNameLength} non-blank characters.");
            return false;
        }

        if (DomainTextRules.ContainsDisallowedChars(raw))
        {
            error = new InvalidValueError($"{label} contains disallowed control, format, Bidi, private-use, or surrogate characters.");
            return false;
        }

        var candidate = raw.Trim();
        if (candidate.Length is 0 or > NetworkLimits.MaxNameLength)
        {
            error = new InvalidValueError($"{label} must be 1..{NetworkLimits.MaxNameLength} characters.");
            return false;
        }

        if (candidate.Contains('#') || candidate.Contains(','))
        {
            error = new InvalidValueError($"{label} must not contain '#' or ','.");
            return false;
        }

        trimmed = candidate;
        return true;
    }
}

/// <summary>
/// Validated name of a proxy group (distinct from built-in targets).
/// </summary>
public sealed record GroupName : IComparable<GroupName>
{
    public string Value { get; }

    private GroupName(string value) => Value = value;

    public static Result<GroupName> Create(string? raw)
    {
        if (!ProxyName.TryValidateEntityName(raw, "GroupName", out var trimmed, out var error))
        {
            return error!;
        }

        if (string.Equals(trimmed, "DIRECT", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "REJECT", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "PASS", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "GLOBAL", StringComparison.OrdinalIgnoreCase))
        {
            return new ReservedNameError("ProxyGroup", trimmed);
        }

        return new GroupName(trimmed);
    }

    public static Result<GroupName> Rehydrate(string? raw)
    {
        if (!ProxyName.TryValidateEntityName(raw, "GroupName", out var trimmed, out var error))
        {
            return error!;
        }

        if (string.Equals(trimmed, "DIRECT", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "REJECT", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "PASS", StringComparison.OrdinalIgnoreCase))
        {
            return new ReservedNameError("ProxyGroup", trimmed);
        }

        return new GroupName(trimmed);
    }

    public ProxyName ToProxyName() => ProxyName.FromGroupName(this);

    public int CompareTo(GroupName? other) => string.CompareOrdinal(Value, other?.Value);

    public override string ToString() => Value;
}

/// <summary>
/// Validated name of a proxy provider or rule provider.
/// </summary>
public sealed record ProviderName : IComparable<ProviderName>
{
    public string Value { get; }

    private ProviderName(string value) => Value = value;

    public static Result<ProviderName> Create(string? raw)
    {
        if (!ProxyName.TryValidateEntityName(raw, "ProviderName", out var trimmed, out var error))
        {
            return error!;
        }

        return new ProviderName(trimmed);
    }

    public int CompareTo(ProviderName? other) => string.CompareOrdinal(Value, other?.Value);

    public override string ToString() => Value;
}

/// <summary>
/// Validated exit server host: strict IPv4/IPv6 literal or RFC hostname (&lt;= 253 bytes).
/// </summary>
public sealed record HostEndpoint : IComparable<HostEndpoint>
{
    public string Value { get; }

    public bool IsIpLiteral { get; }

    private HostEndpoint(string value, bool isIpLiteral)
    {
        Value = value;
        IsIpLiteral = isIpLiteral;
    }

    public static Result<HostEndpoint> Create(string? raw)
    {
        if (string.IsNullOrEmpty(raw)
            || DomainTextRules.ContainsDisallowedChars(raw)
            || DomainTextRules.ContainsWhitespace(raw))
        {
            return new InvalidValueError(
                "HostEndpoint must be a valid IP literal or RFC hostname without whitespace or control characters.",
                nameof(raw));
        }

        if (Encoding.UTF8.GetByteCount(raw) > NetworkLimits.MaxHostLength)
        {
            return new InvalidValueError(
                $"HostEndpoint exceeds {NetworkLimits.MaxHostLength} bytes.",
                nameof(raw));
        }

        if (DomainTextRules.TryParseStrictIpAddress(raw, out var ip, out _))
        {
            return new HostEndpoint(ip.ToString(), isIpLiteral: true);
        }

        if (DomainTextRules.IsValidRfcHostname(raw))
        {
            return new HostEndpoint(raw, isIpLiteral: false);
        }

        return new InvalidValueError("HostEndpoint must be a valid IP literal or RFC hostname.", nameof(raw));
    }

    public int CompareTo(HostEndpoint? other) => string.CompareOrdinal(Value, other?.Value);

    public override string ToString() => Value;
}

/// <summary>
/// Validated absolute <c>http://</c> or <c>https://</c> URI with zero control or Bidi characters.
/// </summary>
public sealed record SafeHttpUrl
{
    private const int MaxUrlLength = 2048;

    public string Value { get; }

    public bool IsHttps { get; }

    public bool IsLoopbackHost { get; }

    public bool IsAllowedHealthCheckUrl => IsHttps || IsLoopbackHost;

    private SafeHttpUrl(string value, bool isHttps, bool isLoopbackHost)
    {
        Value = value;
        IsHttps = isHttps;
        IsLoopbackHost = isLoopbackHost;
    }

    public static Result<SafeHttpUrl> Create(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)
            || raw.Length > MaxUrlLength
            || DomainTextRules.ContainsDisallowedChars(raw)
            || DomainTextRules.ContainsWhitespace(raw))
        {
            return new InvalidValueError(
                "SafeHttpUrl must be a valid http:// or https:// absolute URI without whitespace or control characters.",
                nameof(raw));
        }

        if (!Uri.TryCreate(raw, UriKind.Absolute, out var uri))
        {
            return new InvalidValueError("SafeHttpUrl must be a valid absolute URI.", nameof(raw));
        }

        var isHttps = string.Equals(uri.Scheme, "https", StringComparison.OrdinalIgnoreCase);
        var isHttp = string.Equals(uri.Scheme, "http", StringComparison.OrdinalIgnoreCase);
        if ((!isHttps && !isHttp) || string.IsNullOrWhiteSpace(uri.Host))
        {
            return new InvalidValueError("SafeHttpUrl must use http:// or https:// with a non-empty host.", nameof(raw));
        }

        var host = uri.Host;
        if (host.StartsWith('[') && host.EndsWith(']') && host.Length > 2)
        {
            host = host[1..^1];
        }

        var isLoopback = string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase)
            || (DomainTextRules.TryParseStrictIpAddress(host, out var ip, out _) && IPAddress.IsLoopback(ip));

        return new SafeHttpUrl(raw, isHttps, isLoopback);
    }

    public override string ToString() => Value;
}

/// <summary>
/// Validated non-blank relative path containing zero <c>..</c> segments, backslashes, or control/Bidi characters.
/// </summary>
public sealed record SafeRelativeFilePath
{
    private const int MaxPathLength = 512;

    public string Value { get; }

    private SafeRelativeFilePath(string value) => Value = value;

    public static Result<SafeRelativeFilePath> Create(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)
            || raw.Length > MaxPathLength
            || raw.Trim().Length != raw.Length
            || DomainTextRules.ContainsDisallowedChars(raw))
        {
            return new InvalidValueError(
                "SafeRelativeFilePath must be 1..512 visible characters without leading/trailing whitespace or control characters.",
                nameof(raw));
        }

        if (raw.Contains('\\'))
        {
            return new InvalidValueError("SafeRelativeFilePath must not contain backslashes.", nameof(raw));
        }

        if (raw.StartsWith('/'))
        {
            return new InvalidValueError("SafeRelativeFilePath must be a relative path, not absolute.", nameof(raw));
        }

        var segments = raw.Split('/');
        foreach (var segment in segments)
        {
            if (segment == "..")
            {
                return new InvalidValueError("SafeRelativeFilePath must not contain '..' traversal segments.", nameof(raw));
            }
        }

        return new SafeRelativeFilePath(raw);
    }

    public override string ToString() => Value;
}

/// <summary>
/// Opaque immutable reference to a stored secret payload. Never holds secret text.
/// </summary>
// SECURITY INVARIANT: INV-SECRETS-ISOLATED
// SecretReference carries only a non-empty opaque identifier and never holds or displays secret material.
public readonly record struct SecretReference
{
    public Guid Value { get; }

    private SecretReference(Guid value) => Value = value;

    public static SecretReference New(TimeProvider clock) => new(EntityId.NewGuidV7(clock));

    public static Result<SecretReference> Create(Guid value) =>
        value == Guid.Empty
            ? new InvalidValueError("SecretReference must not be empty.", nameof(value))
            : new SecretReference(value);

    public override string ToString() => $"secret-ref:{Value:D}";
}

/// <summary>
/// 64-character lowercase hexadecimal SHA-256 content digest.
/// </summary>
public sealed record ContentDigest
{
    public string Value { get; }

    private ContentDigest(string value) => Value = value;

    public static Result<ContentDigest> Create(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw) || raw.Length != NetworkLimits.DigestHexLength)
        {
            return new InvalidValueError(
                $"ContentDigest must be {NetworkLimits.DigestHexLength} lowercase hexadecimal characters.",
                nameof(raw));
        }

        foreach (var ch in raw)
        {
            if (ch is not ((>= '0' and <= '9') or (>= 'a' and <= 'f')))
            {
                return new InvalidValueError("ContentDigest must contain only lowercase hexadecimal characters.", nameof(raw));
            }
        }

        return new ContentDigest(raw);
    }

    public override string ToString() => Value;
}

/// <summary>
/// Strictly positive configuration revision number (<c>&gt;= 1</c>).
/// </summary>
public sealed record ConfigRevisionNumber : IComparable<ConfigRevisionNumber>
{
    public static readonly ConfigRevisionNumber Initial = new(1);

    public long Value { get; }

    private ConfigRevisionNumber(long value) => Value = value;

    public static Result<ConfigRevisionNumber> Create(long value)
    {
        if (value < 1)
        {
            return new InvalidValueError("ConfigRevisionNumber must be >= 1.", nameof(value));
        }

        return value == 1 ? Initial : new ConfigRevisionNumber(value);
    }

    public ConfigRevisionNumber Next() => new(checked(Value + 1));

    public int CompareTo(ConfigRevisionNumber? other) => other is null ? 1 : Value.CompareTo(other.Value);

    public override string ToString() => Value.ToString(CultureInfo.InvariantCulture);
}
