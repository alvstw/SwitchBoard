using System.Buffers;
using System.Collections.Frozen;
using System.Globalization;
using System.Text;
using System.Text.Unicode;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Domain.Configuration;
using SwitchBoard.Network.Internal.Configuration;

namespace SwitchBoard.Network.Mihomo;

/// <summary>
/// Closed-schema structural block-YAML verifier for compiled <c>mihomo</c> configurations,
/// executed on the untrusted payload both after compilation and independently inside <c>SwitchBoard.Root</c>.
/// </summary>
public sealed class MihomoConfigVerifier : IEngineConfigVerifier
{
    // SECURITY INVARIANT: INV-ROOT-CLOSED-CONFIG
    // Explicit forbidden listener, controller, UI, secret, and external geodata keys rejected at any mapping scope.
    public static IReadOnlyList<string> ForbiddenKeys { get; } =
    [
        "external-controller",
        "external-controller-tls",
        "external-controller-unix",
        "external-controller-pipe",
        "external-controller-cors",
        "external-doh-server",
        "external-ui",
        "external-ui-name",
        "external-ui-url",
        "secret",
        "tproxy-port",
        "redir-port",
        "geox-url",
    ];

    private static readonly FrozenSet<string> ForbiddenKeySet =
        FrozenSet.ToFrozenSet(ForbiddenKeys, StringComparer.OrdinalIgnoreCase);

    private static readonly FrozenDictionary<string, FieldSpec> RootSchema = CreateSchema(
    [
        ("mixed-port", ValueKind.Scalar, SchemaId.Root),
        ("port", ValueKind.Scalar, SchemaId.Root),
        ("socks-port", ValueKind.Scalar, SchemaId.Root),
        ("allow-lan", ValueKind.Scalar, SchemaId.Root),
        ("bind-address", ValueKind.Scalar, SchemaId.Root),
        ("interface-name", ValueKind.Scalar, SchemaId.Root),
        ("mode", ValueKind.Scalar, SchemaId.Root),
        ("ipv6", ValueKind.Scalar, SchemaId.Root),
        ("log-level", ValueKind.Scalar, SchemaId.Root),
        ("unified-delay", ValueKind.Scalar, SchemaId.Root),
        ("tcp-concurrent", ValueKind.Scalar, SchemaId.Root),
        ("keep-alive-interval", ValueKind.Scalar, SchemaId.Root),
        ("geodata-mode", ValueKind.Scalar, SchemaId.Root),
        ("geo-auto-update", ValueKind.Scalar, SchemaId.Root),
        ("profile", ValueKind.Mapping, SchemaId.Profile),
        ("tun", ValueKind.Mapping, SchemaId.Tun),
        ("dns", ValueKind.Mapping, SchemaId.Dns),
        ("sniffer", ValueKind.Mapping, SchemaId.Sniffer),
        ("proxies", ValueKind.SequenceOfMappings, SchemaId.ProxyItem),
        ("proxy-providers", ValueKind.Mapping, SchemaId.ProxyProvidersMap),
        ("proxy-groups", ValueKind.SequenceOfMappings, SchemaId.ProxyGroupItem),
        ("rule-providers", ValueKind.Mapping, SchemaId.RuleProvidersMap),
        ("rules", ValueKind.SequenceOfScalars, SchemaId.Root),
    ]);

    private static readonly FrozenDictionary<string, FieldSpec> ProfileSchema = CreateSchema(
    [
        ("store-selected", ValueKind.Scalar, SchemaId.Root),
        ("store-fake-ip", ValueKind.Scalar, SchemaId.Root),
    ]);

    private static readonly FrozenDictionary<string, FieldSpec> TunSchema = CreateSchema(
    [
        ("enable", ValueKind.Scalar, SchemaId.Root),
        ("stack", ValueKind.Scalar, SchemaId.Root),
        ("auto-route", ValueKind.Scalar, SchemaId.Root),
        ("auto-redirect", ValueKind.Scalar, SchemaId.Root),
        ("auto-detect-interface", ValueKind.Scalar, SchemaId.Root),
        ("strict-route", ValueKind.Scalar, SchemaId.Root),
        ("mtu", ValueKind.Scalar, SchemaId.Root),
        ("endpoint-independent-nat", ValueKind.Scalar, SchemaId.Root),
        ("dns-mode", ValueKind.Scalar, SchemaId.Root),
        ("dns-hijack", ValueKind.SequenceOfScalars, SchemaId.Root),
        ("route-address", ValueKind.SequenceOfScalars, SchemaId.Root),
        ("route-exclude-address", ValueKind.SequenceOfScalars, SchemaId.Root),
    ]);

    private static readonly FrozenDictionary<string, FieldSpec> DnsSchema = CreateSchema(
    [
        ("enable", ValueKind.Scalar, SchemaId.Root),
        ("ipv6", ValueKind.Scalar, SchemaId.Root),
        ("listen", ValueKind.Scalar, SchemaId.Root),
        ("enhanced-mode", ValueKind.Scalar, SchemaId.Root),
        ("fake-ip-range", ValueKind.Scalar, SchemaId.Root),
        ("fake-ip-filter", ValueKind.SequenceOfScalars, SchemaId.Root),
        ("default-nameserver", ValueKind.SequenceOfScalars, SchemaId.Root),
        ("proxy-server-nameserver", ValueKind.SequenceOfScalars, SchemaId.Root),
        ("nameserver", ValueKind.SequenceOfScalars, SchemaId.Root),
        ("fallback", ValueKind.SequenceOfScalars, SchemaId.Root),
        ("fallback-filter", ValueKind.Mapping, SchemaId.DnsFallbackFilter),
    ]);

    private static readonly FrozenDictionary<string, FieldSpec> DnsFallbackFilterSchema = CreateSchema(
    [
        ("geoip", ValueKind.Scalar, SchemaId.Root),
        ("geoip-code", ValueKind.Scalar, SchemaId.Root),
        ("geosite", ValueKind.SequenceOfScalars, SchemaId.Root),
        ("ipcidr", ValueKind.SequenceOfScalars, SchemaId.Root),
        ("domain", ValueKind.SequenceOfScalars, SchemaId.Root),
    ]);

    private static readonly FrozenDictionary<string, FieldSpec> SnifferSchema = CreateSchema(
    [
        ("enable", ValueKind.Scalar, SchemaId.Root),
        ("force-dns-mapping", ValueKind.Scalar, SchemaId.Root),
        ("parse-pure-ip", ValueKind.Scalar, SchemaId.Root),
        ("override-destination", ValueKind.Scalar, SchemaId.Root),
        ("sniff", ValueKind.Mapping, SchemaId.SnifferSniff),
        ("skip-domain", ValueKind.SequenceOfScalars, SchemaId.Root),
        ("force-domain", ValueKind.SequenceOfScalars, SchemaId.Root),
    ]);

    private static readonly FrozenDictionary<string, FieldSpec> SnifferSniffSchema = CreateSchema(
    [
        ("HTTP", ValueKind.Mapping, SchemaId.SnifferProtocolEntry),
        ("TLS", ValueKind.Mapping, SchemaId.SnifferProtocolEntry),
        ("QUIC", ValueKind.Mapping, SchemaId.SnifferProtocolEntry),
    ]);

    private static readonly FrozenDictionary<string, FieldSpec> SnifferProtocolEntrySchema = CreateSchema(
    [
        ("ports", ValueKind.SequenceOfScalars, SchemaId.Root),
        ("override-destination", ValueKind.Scalar, SchemaId.Root),
    ]);

    private static readonly FrozenDictionary<string, FieldSpec> ProxyItemSchema = CreateSchema(
    [
        ("name", ValueKind.Scalar, SchemaId.Root),
        ("type", ValueKind.Scalar, SchemaId.Root),
        ("server", ValueKind.Scalar, SchemaId.Root),
        ("port", ValueKind.Scalar, SchemaId.Root),
        ("password", ValueKind.Scalar, SchemaId.Root),
        ("uuid", ValueKind.Scalar, SchemaId.Root),
        ("private-key", ValueKind.Scalar, SchemaId.Root),
        ("cipher", ValueKind.Scalar, SchemaId.Root),
        ("alterId", ValueKind.Scalar, SchemaId.Root),
        ("udp", ValueKind.Scalar, SchemaId.Root),
        ("plugin", ValueKind.Scalar, SchemaId.Root),
        ("plugin-opts", ValueKind.Mapping, SchemaId.PluginOpts),
        ("sni", ValueKind.Scalar, SchemaId.Root),
        ("servername", ValueKind.Scalar, SchemaId.Root),
        ("alpn", ValueKind.SequenceOfScalars, SchemaId.Root),
        ("tls", ValueKind.Scalar, SchemaId.Root),
        ("skip-cert-verify", ValueKind.Scalar, SchemaId.Root),
        ("network", ValueKind.Scalar, SchemaId.Root),
        ("ws-opts", ValueKind.Mapping, SchemaId.WsOpts),
        ("grpc-opts", ValueKind.Mapping, SchemaId.GrpcOpts),
        ("flow", ValueKind.Scalar, SchemaId.Root),
        ("client-fingerprint", ValueKind.Scalar, SchemaId.Root),
        ("reality-opts", ValueKind.Mapping, SchemaId.RealityOpts),
        ("obfs", ValueKind.Scalar, SchemaId.Root),
        ("up", ValueKind.Scalar, SchemaId.Root),
        ("down", ValueKind.Scalar, SchemaId.Root),
        ("ip", ValueKind.Scalar, SchemaId.Root),
        ("ipv6", ValueKind.Scalar, SchemaId.Root),
        ("public-key", ValueKind.Scalar, SchemaId.Root),
        ("mtu", ValueKind.Scalar, SchemaId.Root),
        ("reserved", ValueKind.SequenceOfScalars, SchemaId.Root),
        ("username", ValueKind.Scalar, SchemaId.Root),
        ("congestion-controller", ValueKind.Scalar, SchemaId.Root),
        ("udp-relay-mode", ValueKind.Scalar, SchemaId.Root),
        ("reduce-rtt", ValueKind.Scalar, SchemaId.Root),
    ]);

    private static readonly FrozenDictionary<string, FieldSpec> PluginOptsSchema = CreateSchema(
    [
        ("mode", ValueKind.Scalar, SchemaId.Root),
        ("host", ValueKind.Scalar, SchemaId.Root),
    ]);

    private static readonly FrozenDictionary<string, FieldSpec> WsOptsSchema = CreateSchema(
    [
        ("path", ValueKind.Scalar, SchemaId.Root),
        ("headers", ValueKind.Mapping, SchemaId.WsHeaders),
    ]);

    private static readonly FrozenDictionary<string, FieldSpec> WsHeadersSchema = CreateSchema(
    [
        ("Host", ValueKind.Scalar, SchemaId.Root),
    ]);

    private static readonly FrozenDictionary<string, FieldSpec> GrpcOptsSchema = CreateSchema(
    [
        ("grpc-service-name", ValueKind.Scalar, SchemaId.Root),
    ]);

    private static readonly FrozenDictionary<string, FieldSpec> RealityOptsSchema = CreateSchema(
    [
        ("public-key", ValueKind.Scalar, SchemaId.Root),
        ("short-id", ValueKind.Scalar, SchemaId.Root),
    ]);

    private static readonly FrozenDictionary<string, FieldSpec> ProxyProviderEntrySchema = CreateSchema(
    [
        ("type", ValueKind.Scalar, SchemaId.Root),
        ("path", ValueKind.Scalar, SchemaId.Root),
        ("interval", ValueKind.Scalar, SchemaId.Root),
        ("health-check", ValueKind.Mapping, SchemaId.ProxyProviderHealthCheck),
    ]);

    private static readonly FrozenDictionary<string, FieldSpec> ProxyProviderHealthCheckSchema = CreateSchema(
    [
        ("enable", ValueKind.Scalar, SchemaId.Root),
        ("url", ValueKind.Scalar, SchemaId.Root),
        ("interval", ValueKind.Scalar, SchemaId.Root),
        ("timeout", ValueKind.Scalar, SchemaId.Root),
        ("lazy", ValueKind.Scalar, SchemaId.Root),
    ]);

    private static readonly FrozenDictionary<string, FieldSpec> ProxyGroupItemSchema = CreateSchema(
    [
        ("name", ValueKind.Scalar, SchemaId.Root),
        ("type", ValueKind.Scalar, SchemaId.Root),
        ("proxies", ValueKind.SequenceOfScalars, SchemaId.Root),
        ("use", ValueKind.SequenceOfScalars, SchemaId.Root),
        ("url", ValueKind.Scalar, SchemaId.Root),
        ("interval", ValueKind.Scalar, SchemaId.Root),
        ("timeout", ValueKind.Scalar, SchemaId.Root),
        ("lazy", ValueKind.Scalar, SchemaId.Root),
        ("strategy", ValueKind.Scalar, SchemaId.Root),
    ]);

    private static readonly FrozenDictionary<string, FieldSpec> RuleProviderEntrySchema = CreateSchema(
    [
        ("type", ValueKind.Scalar, SchemaId.Root),
        ("behavior", ValueKind.Scalar, SchemaId.Root),
        ("format", ValueKind.Scalar, SchemaId.Root),
        ("path", ValueKind.Scalar, SchemaId.Root),
        ("interval", ValueKind.Scalar, SchemaId.Root),
    ]);

    public UnitResult Verify(string compiledPayload, string? expectedProviderRootPath = null) =>
        VerifyYaml(compiledPayload, expectedProviderRootPath);

    // SECURITY INVARIANT: INV-ROOT-CLOSED-CONFIG
    // Treats compiled config YAML as untrusted opponent input: enforces <= 4 MiB valid UTF-8, zero NUL/control/Bidi/
    // format/private-use/surrogate/tab characters, closed structural block-YAML parsing with exact quote backslash
    // parity, zero duplicate or unknown keys, zero flow mappings/non-empty flow sequences/anchors/aliases/merge keys/
    // directives/extra documents/explicit complex keys/tags/block scalars, mandatory top-level geo-auto-update: false
    // (INV-NO-PRIV-DOWNLOADS), file-only materialized providers strictly inside expectedProviderRootPath with zero url:,
    // loopback dns.listen (INV-DNS-LOOPBACK), and zero path traversal.
    public static UnitResult VerifyYaml(ReadOnlySpan<byte> utf8Bytes, string? expectedProviderRootPath = null)
    {
        if (utf8Bytes.IsEmpty)
        {
            return new SecurityViolationError("Compiled config YAML must not be empty.");
        }

        if (utf8Bytes.Length > NetworkLimits.MaxCompiledConfigBytes)
        {
            return new SecurityViolationError(
                $"Compiled config YAML exceeds {NetworkLimits.MaxCompiledConfigBytes} bytes.");
        }

        if (!Utf8.IsValid(utf8Bytes))
        {
            return new SecurityViolationError("Compiled config YAML contains invalid UTF-8 bytes.");
        }

        return VerifyYaml(Encoding.UTF8.GetString(utf8Bytes), expectedProviderRootPath);
    }

    public static UnitResult VerifyYaml(string yaml, string? expectedProviderRootPath = null)
    {
        if (ResolveProviderPrefix(expectedProviderRootPath, out var requiredProviderPrefix).TryGetError(out var rootError))
        {
            return rootError;
        }

        if (string.IsNullOrWhiteSpace(yaml))
        {
            return new SecurityViolationError("Compiled config YAML must not be empty.");
        }

        var byteCount = Encoding.UTF8.GetByteCount(yaml);
        if (byteCount > NetworkLimits.MaxCompiledConfigBytes)
        {
            return new SecurityViolationError(
                $"Compiled config YAML exceeds {NetworkLimits.MaxCompiledConfigBytes} bytes.");
        }

        if (ValidateSafeTextCharacters(yaml).TryGetError(out var charError))
        {
            return charError;
        }

        var stack = new Stack<ParseFrame>();
        stack.Push(new ParseFrame(FrameKind.Mapping, SchemaId.Root, indent: 0, minIndent: 0));

        using var reader = new StringReader(yaml);
        string? rawLine;
        var lineNumber = 0;

        while ((rawLine = reader.ReadLine()) is not null)
        {
            lineNumber++;

            var indent = 0;
            while (indent < rawLine.Length && rawLine[indent] == ' ')
            {
                indent++;
            }

            if (indent < rawLine.Length && rawLine[indent] == '\t')
            {
                return new SecurityViolationError($"Tab indentation is not allowed at line {lineNumber}.");
            }

            if (StripCommentCheckingQuotes(rawLine, lineNumber, out var stripped).TryGetError(out var quoteError))
            {
                return quoteError;
            }

            var content = stripped.AsSpan(Math.Min(indent, stripped.Length)).TrimEnd(' ');
            if (content.IsEmpty)
            {
                continue;
            }

            if (content[0] == '%')
            {
                return new SecurityViolationError($"YAML directive rejected at line {lineNumber}.");
            }

            if (IsDocumentMarker(content))
            {
                return new SecurityViolationError(
                    $"YAML document marker ('---' or '...') rejected at line {lineNumber}.");
            }

            if (ValidateNoForbiddenYamlSyntax(content, lineNumber).TryGetError(out var syntaxError))
            {
                return syntaxError;
            }

            var isSeqItem = (content.Length == 1 && content[0] == '-')
                || (content.Length >= 2 && content[0] == '-' && content[1] == ' ');

            while (stack.Count > 1)
            {
                var top = stack.Peek();
                if (top.Indent < 0)
                {
                    var acceptsHere = top.Kind == FrameKind.Mapping
                        ? indent >= top.MinIndent && !isSeqItem
                        : indent >= top.MinIndent && isSeqItem;

                    if (acceptsHere)
                    {
                        break;
                    }

                    return new SecurityViolationError(
                        $"Expected indented block content for '{top.Schema}' at line {lineNumber}.");
                }

                if (indent < top.Indent)
                {
                    if (ValidateFrameOnClose(stack.Pop(), requiredProviderPrefix, lineNumber).TryGetError(out var closeError))
                    {
                        return closeError;
                    }

                    continue;
                }

                if (indent == top.Indent
                    && top.Kind is FrameKind.SequenceOfScalars or FrameKind.SequenceOfMappings
                    && !isSeqItem)
                {
                    if (ValidateFrameOnClose(stack.Pop(), requiredProviderPrefix, lineNumber).TryGetError(out var closeError))
                    {
                        return closeError;
                    }

                    continue;
                }

                break;
            }

            var current = stack.Peek();
            if (current.Indent < 0)
            {
                current.Indent = indent;
            }
            else if (indent != current.Indent)
            {
                return new SecurityViolationError($"Inconsistent indentation at line {lineNumber}.");
            }

            switch (current.Kind)
            {
                case FrameKind.SequenceOfScalars:
                    if (!isSeqItem)
                    {
                        return new SecurityViolationError($"Expected sequence item ('- ...') at line {lineNumber}.");
                    }

                    var itemScalarSpan = content.Length > 1 ? content[2..].TrimStart(' ') : ReadOnlySpan<char>.Empty;
                    if (itemScalarSpan.IsEmpty)
                    {
                        return new SecurityViolationError($"Empty sequence scalar rejected at line {lineNumber}.");
                    }

                    if (TryParseScalar(itemScalarSpan, lineNumber, out _).TryGetError(out var itemError))
                    {
                        return itemError;
                    }

                    current.ItemCount++;
                    break;

                case FrameKind.SequenceOfMappings:
                    if (!isSeqItem)
                    {
                        return new SecurityViolationError(
                            $"Expected sequence mapping item ('- ...') at line {lineNumber}.");
                    }

                    current.ItemCount++;
                    if (content.Length == 1)
                    {
                        stack.Push(new ParseFrame(FrameKind.Mapping, current.Schema, indent: -1, minIndent: indent + 1));
                    }
                    else
                    {
                        var offset = 1;
                        while (offset < content.Length && content[offset] == ' ')
                        {
                            offset++;
                        }

                        var entrySpan = content[offset..];
                        if (entrySpan.IsEmpty)
                        {
                            stack.Push(new ParseFrame(FrameKind.Mapping, current.Schema, indent: -1, minIndent: indent + 1));
                        }
                        else
                        {
                            var itemIndent = indent + offset;
                            var itemFrame = new ParseFrame(FrameKind.Mapping, current.Schema, indent: itemIndent, minIndent: indent + 1);
                            stack.Push(itemFrame);
                            if (ProcessMappingEntry(itemFrame, entrySpan, itemIndent, stack, requiredProviderPrefix, lineNumber)
                                .TryGetError(out var entryError))
                            {
                                return entryError;
                            }
                        }
                    }

                    break;

                case FrameKind.Mapping:
                    if (isSeqItem)
                    {
                        return new SecurityViolationError(
                            $"Unexpected sequence item inside mapping '{current.Schema}' at line {lineNumber}.");
                    }

                    if (ProcessMappingEntry(current, content, indent, stack, requiredProviderPrefix, lineNumber)
                        .TryGetError(out var mapError))
                    {
                        return mapError;
                    }

                    break;
            }
        }

        while (stack.Count > 0)
        {
            if (ValidateFrameOnClose(stack.Pop(), requiredProviderPrefix, lineNumber).TryGetError(out var eofCloseError))
            {
                return eofCloseError;
            }
        }

        return UnitResult.Success();
    }

    internal static bool ContainsPathTraversal(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        var remaining = value.AsSpan();
        while (!remaining.IsEmpty)
        {
            var sep = remaining.IndexOfAny('/', '\\');
            var segment = sep < 0 ? remaining : remaining[..sep];
            if (segment is "..")
            {
                return true;
            }

            if (sep < 0)
            {
                break;
            }

            remaining = remaining[(sep + 1)..];
        }

        return false;
    }

    internal static bool IsDisallowedFormatOrBidi(Rune rune) =>
        rune.Value is 0x061C or 0x200E or 0x200F or (>= 0x202A and <= 0x202E) or (>= 0x2066 and <= 0x2069)
        || Rune.GetUnicodeCategory(rune) is UnicodeCategory.Format
            or UnicodeCategory.Surrogate
            or UnicodeCategory.PrivateUse
            or UnicodeCategory.LineSeparator
            or UnicodeCategory.ParagraphSeparator;

    private static UnitResult ResolveProviderPrefix(string? expectedProviderRootPath, out string requiredProviderPrefix)
    {
        var rawRoot = expectedProviderRootPath ?? MihomoConstants.DefaultProviderRootPath;
        if (string.IsNullOrWhiteSpace(rawRoot)
            || rawRoot.Trim().Length != rawRoot.Length
            || !rawRoot.StartsWith('/')
            || rawRoot.Contains('\\', StringComparison.Ordinal)
            || ContainsPathTraversal(rawRoot)
            || ValidateSafeSingleLineText(rawRoot).IsFailure)
        {
            requiredProviderPrefix = string.Empty;
            return new ValidationFailedError(
                "Expected provider root path must be a safe absolute path without '..' segments or backslashes.");
        }

        var normalized = rawRoot.TrimEnd('/');
        if (normalized.Length == 0)
        {
            requiredProviderPrefix = string.Empty;
            return new ValidationFailedError("Expected provider root path must not be the filesystem root '/'.");
        }

        requiredProviderPrefix = normalized + "/";
        return UnitResult.Success();
    }

    private static UnitResult ValidateSafeSingleLineText(string text)
    {
        for (var i = 0; i < text.Length; i++)
        {
            if (Rune.DecodeFromUtf16(text.AsSpan(i), out var rune, out var used) != OperationStatus.Done)
            {
                return new ValidationFailedError("Path contains unpaired UTF-16 surrogates.");
            }

            if (Rune.IsControl(rune) || IsDisallowedFormatOrBidi(rune))
            {
                return new ValidationFailedError("Path contains disallowed control, format, or Bidi characters.");
            }

            i += used - 1;
        }

        return UnitResult.Success();
    }

    private static UnitResult ProcessMappingEntry(
        ParseFrame frame,
        ReadOnlySpan<char> entry,
        int entryIndent,
        Stack<ParseFrame> stack,
        string requiredProviderPrefix,
        int lineNumber)
    {
        if (TrySplitMappingEntry(entry, lineNumber, out var key, out var valueRaw).TryGetError(out var splitError))
        {
            return splitError;
        }

        if (ForbiddenKeySet.Contains(key))
        {
            return new SecurityViolationError($"Forbidden key '{key}' rejected at line {lineNumber}.");
        }

        // SECURITY INVARIANT: INV-NO-PRIV-DOWNLOADS
        if (frame.Schema is SchemaId.ProxyProviderEntry or SchemaId.RuleProviderEntry
            && string.Equals(key, "url", StringComparison.OrdinalIgnoreCase))
        {
            return new SecurityViolationError(
                $"Provider 'url' is forbidden (providers must be local 'type: file' only) at line {lineNumber}.");
        }

        if (!frame.SeenKeys.Add(key))
        {
            return new SecurityViolationError(
                $"Duplicate key '{key}' in '{frame.Schema}' rejected at line {lineNumber}.");
        }

        if (!TryResolveFieldSpec(frame.Schema, key, out var spec))
        {
            return new SecurityViolationError(
                $"Unknown or disallowed key '{key}' in '{frame.Schema}' rejected at line {lineNumber}.");
        }

        switch (spec.Kind)
        {
            case ValueKind.Mapping:
                if (!valueRaw.IsEmpty)
                {
                    return new SecurityViolationError($"Key '{key}' requires a block mapping at line {lineNumber}.");
                }

                stack.Push(new ParseFrame(FrameKind.Mapping, spec.ChildSchema, indent: -1, minIndent: entryIndent + 1));
                return UnitResult.Success();

            case ValueKind.SequenceOfScalars:
            case ValueKind.SequenceOfMappings:
                if (valueRaw is "[]")
                {
                    return UnitResult.Success();
                }

                if (!valueRaw.IsEmpty)
                {
                    return new SecurityViolationError(
                        $"Key '{key}' requires a block sequence or '[]' at line {lineNumber}.");
                }

                var childKind = spec.Kind == ValueKind.SequenceOfScalars
                    ? FrameKind.SequenceOfScalars
                    : FrameKind.SequenceOfMappings;
                stack.Push(new ParseFrame(childKind, spec.ChildSchema, indent: -1, minIndent: entryIndent));
                return UnitResult.Success();

            case ValueKind.Scalar:
                if (valueRaw.IsEmpty)
                {
                    return new SecurityViolationError(
                        $"Scalar key '{key}' requires a same-line value at line {lineNumber}.");
                }

                if (TryParseScalar(valueRaw, lineNumber, out var scalar).TryGetError(out var scalarError))
                {
                    return scalarError;
                }

                return ValidateScalarSemantics(frame, key, scalar, requiredProviderPrefix, lineNumber);

            default:
                return new SecurityViolationError($"Unsupported schema field kind for '{key}' at line {lineNumber}.");
        }
    }

    private static UnitResult ValidateScalarSemantics(
        ParseFrame frame,
        string key,
        ParsedScalar scalar,
        string requiredProviderPrefix,
        int lineNumber)
    {
        // SECURITY INVARIANT: INV-NO-PRIV-DOWNLOADS
        if (frame.Schema == SchemaId.Root && string.Equals(key, "geo-auto-update", StringComparison.OrdinalIgnoreCase))
        {
            if (scalar.IsQuoted || !string.Equals(scalar.Value, "false", StringComparison.OrdinalIgnoreCase))
            {
                return new SecurityViolationError($"Key 'geo-auto-update' must be false at line {lineNumber}.");
            }

            frame.SawGeoAutoUpdateFalse = true;
            return UnitResult.Success();
        }

        if (string.Equals(key, "path", StringComparison.OrdinalIgnoreCase))
        {
            if (ContainsPathTraversal(scalar.Value))
            {
                return new SecurityViolationError($"Path traversal segment rejected in 'path' at line {lineNumber}.");
            }

            // SECURITY INVARIANT: INV-NO-PRIV-DOWNLOADS
            if (frame.Schema is SchemaId.ProxyProviderEntry or SchemaId.RuleProviderEntry)
            {
                if (scalar.Value.Contains('\\', StringComparison.Ordinal)
                    || !scalar.Value.StartsWith(requiredProviderPrefix, StringComparison.Ordinal)
                    || !IsValidRelativeProviderPath(scalar.Value.AsSpan(requiredProviderPrefix.Length)))
                {
                    return new SecurityViolationError(
                        $"Provider 'path' must reside strictly inside '{requiredProviderPrefix}' at line {lineNumber}.");
                }

                frame.SawProviderPath = true;
            }

            return UnitResult.Success();
        }

        // SECURITY INVARIANT: INV-NO-PRIV-DOWNLOADS
        if (frame.Schema is SchemaId.ProxyProviderEntry or SchemaId.RuleProviderEntry
            && string.Equals(key, "type", StringComparison.OrdinalIgnoreCase))
        {
            if (!string.Equals(scalar.Value, "file", StringComparison.OrdinalIgnoreCase))
            {
                return new SecurityViolationError(
                    $"Provider 'type' must be 'file' (got '{scalar.Value}') at line {lineNumber}.");
            }

            frame.SawProviderTypeFile = true;
            return UnitResult.Success();
        }

        // SECURITY INVARIANT: INV-DNS-LOOPBACK
        if (frame.Schema == SchemaId.Dns && string.Equals(key, "listen", StringComparison.OrdinalIgnoreCase))
        {
            if (LoopbackListenEndpoint.Create(scalar.Value).IsFailure)
            {
                return new SecurityViolationError(
                    $"DNS 'listen' must bind strictly to loopback (127.0.0.1:<port> or [::1]:<port>) at line {lineNumber}.");
            }
        }

        return UnitResult.Success();
    }

    private static UnitResult ValidateFrameOnClose(ParseFrame frame, string requiredProviderPrefix, int lineNumber)
    {
        if (frame.Indent < 0)
        {
            return new SecurityViolationError($"Empty block in '{frame.Schema}' rejected near line {lineNumber}.");
        }

        if (frame.Kind is FrameKind.SequenceOfScalars or FrameKind.SequenceOfMappings && frame.ItemCount == 0)
        {
            return new SecurityViolationError($"Empty sequence in '{frame.Schema}' rejected near line {lineNumber}.");
        }

        // SECURITY INVARIANT: INV-NO-PRIV-DOWNLOADS
        if (frame.Kind == FrameKind.Mapping && frame.Schema == SchemaId.Root && !frame.SawGeoAutoUpdateFalse)
        {
            return new SecurityViolationError("Top-level 'geo-auto-update: false' is mandatory.");
        }

        // SECURITY INVARIANT: INV-NO-PRIV-DOWNLOADS
        if (frame.Kind == FrameKind.Mapping && frame.Schema is SchemaId.ProxyProviderEntry or SchemaId.RuleProviderEntry)
        {
            if (!frame.SawProviderTypeFile)
            {
                return new SecurityViolationError(
                    $"Provider entry near line {lineNumber} must declare 'type: file'.");
            }

            if (!frame.SawProviderPath)
            {
                return new SecurityViolationError(
                    $"Provider entry near line {lineNumber} must declare a valid 'path' inside '{requiredProviderPrefix}'.");
            }
        }

        return UnitResult.Success();
    }

    private static bool IsValidRelativeProviderPath(ReadOnlySpan<char> relativePath)
    {
        if (relativePath.IsEmpty || relativePath[0] == '/' || relativePath[^1] == '/')
        {
            return false;
        }

        var remaining = relativePath;
        while (!remaining.IsEmpty)
        {
            var sep = remaining.IndexOf('/');
            var segment = sep < 0 ? remaining : remaining[..sep];
            if (segment.IsEmpty || segment.IsWhiteSpace() || segment is "." or "..")
            {
                return false;
            }

            if (sep < 0)
            {
                break;
            }

            remaining = remaining[(sep + 1)..];
        }

        return true;
    }

    private static bool TryResolveFieldSpec(SchemaId schema, string key, out FieldSpec spec)
    {
        if (schema == SchemaId.ProxyProvidersMap)
        {
            spec = new FieldSpec(ValueKind.Mapping, SchemaId.ProxyProviderEntry);
            return true;
        }

        if (schema == SchemaId.RuleProvidersMap)
        {
            spec = new FieldSpec(ValueKind.Mapping, SchemaId.RuleProviderEntry);
            return true;
        }

        var map = schema switch
        {
            SchemaId.Root => RootSchema,
            SchemaId.Profile => ProfileSchema,
            SchemaId.Tun => TunSchema,
            SchemaId.Dns => DnsSchema,
            SchemaId.DnsFallbackFilter => DnsFallbackFilterSchema,
            SchemaId.Sniffer => SnifferSchema,
            SchemaId.SnifferSniff => SnifferSniffSchema,
            SchemaId.SnifferProtocolEntry => SnifferProtocolEntrySchema,
            SchemaId.ProxyItem => ProxyItemSchema,
            SchemaId.PluginOpts => PluginOptsSchema,
            SchemaId.WsOpts => WsOptsSchema,
            SchemaId.WsHeaders => WsHeadersSchema,
            SchemaId.GrpcOpts => GrpcOptsSchema,
            SchemaId.RealityOpts => RealityOptsSchema,
            SchemaId.ProxyProviderEntry => ProxyProviderEntrySchema,
            SchemaId.ProxyProviderHealthCheck => ProxyProviderHealthCheckSchema,
            SchemaId.ProxyGroupItem => ProxyGroupItemSchema,
            SchemaId.RuleProviderEntry => RuleProviderEntrySchema,
            _ => null,
        };

        if (map is not null && map.TryGetValue(key, out spec))
        {
            return true;
        }

        spec = default;
        return false;
    }

    private static UnitResult ValidateSafeTextCharacters(string text)
    {
        for (var i = 0; i < text.Length; i++)
        {
            if (Rune.DecodeFromUtf16(text.AsSpan(i), out var rune, out var used) != OperationStatus.Done)
            {
                return new SecurityViolationError("Compiled config YAML contains unpaired UTF-16 surrogates.");
            }

            var value = rune.Value;
            if (value == 0)
            {
                return new SecurityViolationError("Compiled config YAML contains a NUL byte.");
            }

            if (value == '\t')
            {
                return new SecurityViolationError("Compiled config YAML contains a disallowed tab character.");
            }

            var isAllowedLineBreak = value is '\n' or '\r';
            if (!isAllowedLineBreak && (value < 0x20 || value == 0x7F || (value is >= 0x80 and <= 0x9F)))
            {
                var hex = value.ToString("X4", CultureInfo.InvariantCulture);
                return new SecurityViolationError(
                    $"Compiled config YAML contains disallowed control character U+{hex}.");
            }

            if (IsDisallowedFormatOrBidi(rune))
            {
                var hex = value.ToString("X4", CultureInfo.InvariantCulture);
                return new SecurityViolationError(
                    $"Compiled config YAML contains disallowed format or Bidi character U+{hex}.");
            }

            i += used - 1;
        }

        return UnitResult.Success();
    }

    private static bool IsSafeDecodedScalarRune(Rune rune)
    {
        var value = rune.Value;
        if (value == 0)
        {
            return false;
        }

        var isAllowedControl = value is '\n' or '\r' or '\t';
        if (!isAllowedControl && (value < 0x20 || value == 0x7F || (value is >= 0x80 and <= 0x9F)))
        {
            return false;
        }

        return !IsDisallowedFormatOrBidi(rune);
    }

    private static UnitResult StripCommentCheckingQuotes(string line, int lineNumber, out string stripped)
    {
        stripped = line;
        var inSingle = false;
        var inDouble = false;

        for (var i = 0; i < line.Length; i++)
        {
            var ch = line[i];
            if (inDouble)
            {
                if (ch == '\\')
                {
                    if (i + 1 >= line.Length)
                    {
                        return new SecurityViolationError(
                            $"Unterminated escape sequence in double-quoted string at line {lineNumber}.");
                    }

                    i++;
                    continue;
                }

                if (ch == '"')
                {
                    inDouble = false;
                }

                continue;
            }

            if (inSingle)
            {
                if (ch == '\'')
                {
                    if (i + 1 < line.Length && line[i + 1] == '\'')
                    {
                        i++;
                        continue;
                    }

                    inSingle = false;
                }

                continue;
            }

            if (ch == '\t')
            {
                return new SecurityViolationError($"Unquoted tab character rejected at line {lineNumber}.");
            }

            if (ch == '"')
            {
                inDouble = true;
            }
            else if (ch == '\'')
            {
                inSingle = true;
            }
            else if (ch == '#' && (i == 0 || line[i - 1] == ' '))
            {
                stripped = line[..i];
                break;
            }
        }

        if (inSingle || inDouble)
        {
            return new SecurityViolationError($"Unterminated quoted string rejected at line {lineNumber}.");
        }

        return UnitResult.Success();
    }

    private static bool IsDocumentMarker(ReadOnlySpan<char> content) =>
        content is "---" or "..."
        || content.StartsWith("--- ", StringComparison.Ordinal)
        || content.StartsWith("... ", StringComparison.Ordinal);

    private static UnitResult ValidateNoForbiddenYamlSyntax(ReadOnlySpan<char> content, int lineNumber)
    {
        var inSingle = false;
        var inDouble = false;

        for (var i = 0; i < content.Length; i++)
        {
            var ch = content[i];
            if (inDouble)
            {
                if (ch == '\\')
                {
                    if (i + 1 < content.Length)
                    {
                        i++;
                    }

                    continue;
                }

                if (ch == '"')
                {
                    inDouble = false;
                }

                continue;
            }

            if (inSingle)
            {
                if (ch == '\'')
                {
                    if (i + 1 < content.Length && content[i + 1] == '\'')
                    {
                        i++;
                        continue;
                    }

                    inSingle = false;
                }

                continue;
            }

            if (ch == '"')
            {
                inDouble = true;
                continue;
            }

            if (ch == '\'')
            {
                inSingle = true;
                continue;
            }

            if (ch is '{' or '}')
            {
                return new SecurityViolationError($"YAML flow mapping syntax ('{ch}') rejected at line {lineNumber}.");
            }

            if (ch == '<' && i + 1 < content.Length && content[i + 1] == '<' && IsTokenStart(content, i))
            {
                var after = content[(i + 2)..].TrimStart(' ');
                if (!after.IsEmpty && after[0] == ':')
                {
                    return new SecurityViolationError($"YAML merge key ('<<:') rejected at line {lineNumber}.");
                }
            }

            if (ch is '&' or '*' && IsTokenStart(content, i))
            {
                return new SecurityViolationError($"YAML anchor or alias ('{ch}') rejected at line {lineNumber}.");
            }

            if (ch == '!' && IsTokenStart(content, i))
            {
                return new SecurityViolationError($"YAML tag ('!') rejected at line {lineNumber}.");
            }
        }

        return UnitResult.Success();
    }

    private static bool IsTokenStart(ReadOnlySpan<char> content, int index) =>
        index == 0 || content[index - 1] is ' ' or ':' or '-' or '[' or ',';

    private static UnitResult TrySplitMappingEntry(
        ReadOnlySpan<char> entry,
        int lineNumber,
        out string key,
        out ReadOnlySpan<char> valueRaw)
    {
        key = string.Empty;
        valueRaw = ReadOnlySpan<char>.Empty;

        if (entry.IsEmpty)
        {
            return new SecurityViolationError($"Empty mapping entry rejected at line {lineNumber}.");
        }

        if (entry is "?" || entry.StartsWith("? ", StringComparison.Ordinal))
        {
            return new SecurityViolationError($"Explicit complex YAML key ('?') rejected at line {lineNumber}.");
        }

        if (entry[0] == '"')
        {
            if (TryReadDoubleQuoted(entry, lineNumber, out var decodedKey, out var endIndex).TryGetError(out var dqError))
            {
                return dqError;
            }

            var rest = entry[endIndex..].TrimStart(' ');
            if (rest.IsEmpty || rest[0] != ':' || (rest.Length > 1 && rest[1] != ' '))
            {
                return new SecurityViolationError(
                    $"Expected ':' after double-quoted mapping key at line {lineNumber}.");
            }

            if (ValidateDecodedKey(decodedKey, lineNumber).TryGetError(out var keyError))
            {
                return keyError;
            }

            key = decodedKey;
            valueRaw = rest.Length > 1 ? rest[1..].Trim(' ') : ReadOnlySpan<char>.Empty;
        }
        else if (entry[0] == '\'')
        {
            if (TryReadSingleQuoted(entry, lineNumber, out var decodedKey, out var endIndex).TryGetError(out var sqError))
            {
                return sqError;
            }

            var rest = entry[endIndex..].TrimStart(' ');
            if (rest.IsEmpty || rest[0] != ':' || (rest.Length > 1 && rest[1] != ' '))
            {
                return new SecurityViolationError(
                    $"Expected ':' after single-quoted mapping key at line {lineNumber}.");
            }

            if (ValidateDecodedKey(decodedKey, lineNumber).TryGetError(out var keyError))
            {
                return keyError;
            }

            key = decodedKey;
            valueRaw = rest.Length > 1 ? rest[1..].Trim(' ') : ReadOnlySpan<char>.Empty;
        }
        else
        {
            var colonIndex = -1;
            for (var i = 0; i < entry.Length; i++)
            {
                var ch = entry[i];
                if (ch is '"' or '\'' or '[' or ']' or '{' or '}' or '|' or '>' or '?' or '&' or '*' or '!' or '\\')
                {
                    return new SecurityViolationError(
                        $"Disallowed character '{ch}' in unquoted mapping key at line {lineNumber}.");
                }

                if (ch == ':' && (i + 1 == entry.Length || entry[i + 1] == ' '))
                {
                    colonIndex = i;
                    break;
                }
            }

            if (colonIndex <= 0)
            {
                return new SecurityViolationError($"Malformed mapping entry (missing ':') at line {lineNumber}.");
            }

            key = entry[..colonIndex].Trim(' ').ToString();
            valueRaw = colonIndex + 1 < entry.Length ? entry[(colonIndex + 1)..].Trim(' ') : ReadOnlySpan<char>.Empty;
        }

        if (key.Length == 0)
        {
            return new SecurityViolationError($"Empty mapping key rejected at line {lineNumber}.");
        }

        if (string.Equals(key, "<<", StringComparison.Ordinal))
        {
            return new SecurityViolationError($"YAML merge key ('<<:') rejected at line {lineNumber}.");
        }

        return UnitResult.Success();
    }

    private static UnitResult ValidateDecodedKey(string decodedKey, int lineNumber)
    {
        if (decodedKey.Length == 0)
        {
            return new SecurityViolationError($"Empty mapping key rejected at line {lineNumber}.");
        }

        var trimmed = decodedKey.Trim();
        if (ForbiddenKeySet.Contains(trimmed))
        {
            return new SecurityViolationError($"Forbidden key '{trimmed}' rejected at line {lineNumber}.");
        }

        if (trimmed.Length != decodedKey.Length)
        {
            return new SecurityViolationError(
                $"Mapping key with leading or trailing whitespace rejected at line {lineNumber}.");
        }

        foreach (var ch in decodedKey)
        {
            if (ch is '\n' or '\r' or '\t')
            {
                return new SecurityViolationError(
                    $"Mapping key containing escaped control character rejected at line {lineNumber}.");
            }
        }

        return UnitResult.Success();
    }

    private static UnitResult TryParseScalar(ReadOnlySpan<char> raw, int lineNumber, out ParsedScalar scalar)
    {
        scalar = default;

        if (raw.IsEmpty)
        {
            return new SecurityViolationError($"Empty scalar value rejected at line {lineNumber}.");
        }

        if (raw[0] == '"')
        {
            if (TryReadDoubleQuoted(raw, lineNumber, out var decoded, out var endIndex).TryGetError(out var dqError))
            {
                return dqError;
            }

            if (endIndex != raw.Length)
            {
                return new SecurityViolationError(
                    $"Unexpected trailing content after double-quoted scalar at line {lineNumber}.");
            }

            scalar = new ParsedScalar(decoded, IsQuoted: true);
            return UnitResult.Success();
        }

        if (raw[0] == '\'')
        {
            if (TryReadSingleQuoted(raw, lineNumber, out var decoded, out var endIndex).TryGetError(out var sqError))
            {
                return sqError;
            }

            if (endIndex != raw.Length)
            {
                return new SecurityViolationError(
                    $"Unexpected trailing content after single-quoted scalar at line {lineNumber}.");
            }

            scalar = new ParsedScalar(decoded, IsQuoted: true);
            return UnitResult.Success();
        }

        if (raw is "-" || raw.StartsWith("- ", StringComparison.Ordinal))
        {
            return new SecurityViolationError($"Nested sequence indicator rejected inside scalar at line {lineNumber}.");
        }

        if (raw[0] is '|' or '>' or '?' or '&' or '*' or '!' or '{' or '}' or '[' or ']' or '%' or '@' or '`' or ',')
        {
            return new SecurityViolationError(
                $"Disallowed YAML scalar indicator '{raw[0]}' rejected at line {lineNumber}.");
        }

        for (var i = 0; i < raw.Length; i++)
        {
            var ch = raw[i];
            if (ch is '[' or ']' or '{' or '}' or '"' or '\'')
            {
                return new SecurityViolationError(
                    $"Disallowed character '{ch}' in unquoted scalar at line {lineNumber}.");
            }

            if (ch == ':' && (i + 1 == raw.Length || raw[i + 1] == ' '))
            {
                return new SecurityViolationError(
                    $"Unquoted mapping separator ': ' rejected inside scalar value at line {lineNumber}.");
            }
        }

        scalar = new ParsedScalar(raw.ToString(), IsQuoted: false);
        return UnitResult.Success();
    }

    private static UnitResult TryReadDoubleQuoted(
        ReadOnlySpan<char> input,
        int lineNumber,
        out string decoded,
        out int endIndex)
    {
        decoded = string.Empty;
        endIndex = 0;

        var sb = new StringBuilder(input.Length);
        Span<char> runeBuffer = stackalloc char[2];
        for (var i = 1; i < input.Length; i++)
        {
            var ch = input[i];
            if (ch == '"')
            {
                decoded = sb.ToString();
                endIndex = i + 1;
                return UnitResult.Success();
            }

            if (ch == '\\')
            {
                if (i + 1 >= input.Length)
                {
                    return new SecurityViolationError($"Unterminated escape sequence at line {lineNumber}.");
                }

                var esc = input[++i];
                switch (esc)
                {
                    case '\\':
                        sb.Append('\\');
                        break;
                    case '"':
                        sb.Append('"');
                        break;
                    case '/':
                        sb.Append('/');
                        break;
                    case 'n':
                        sb.Append('\n');
                        break;
                    case 'r':
                        sb.Append('\r');
                        break;
                    case 't':
                        sb.Append('\t');
                        break;
                    case 'x':
                        if (i + 2 >= input.Length
                            || !TryDecodeHex(input.Slice(i + 1, 2), out var xCode)
                            || !Rune.TryCreate(xCode, out var xRune)
                            || !IsSafeDecodedScalarRune(xRune))
                        {
                            return new SecurityViolationError(
                                $"Invalid or disallowed hex escape sequence at line {lineNumber}.");
                        }

                        sb.Append(runeBuffer[..xRune.EncodeToUtf16(runeBuffer)]);
                        i += 2;
                        break;
                    case 'u':
                        if (i + 4 >= input.Length
                            || !TryDecodeHex(input.Slice(i + 1, 4), out var uCode)
                            || !Rune.TryCreate(uCode, out var uRune)
                            || !IsSafeDecodedScalarRune(uRune))
                        {
                            return new SecurityViolationError(
                                $"Invalid or disallowed Unicode escape sequence at line {lineNumber}.");
                        }

                        sb.Append(runeBuffer[..uRune.EncodeToUtf16(runeBuffer)]);
                        i += 4;
                        break;
                    default:
                        return new SecurityViolationError(
                            $"Unsupported escape sequence '\\{esc}' at line {lineNumber}.");
                }

                continue;
            }

            sb.Append(ch);
        }

        return new SecurityViolationError($"Unterminated double-quoted string at line {lineNumber}.");
    }

    private static UnitResult TryReadSingleQuoted(
        ReadOnlySpan<char> input,
        int lineNumber,
        out string decoded,
        out int endIndex)
    {
        decoded = string.Empty;
        endIndex = 0;

        var sb = new StringBuilder(input.Length);
        for (var i = 1; i < input.Length; i++)
        {
            var ch = input[i];
            if (ch == '\'')
            {
                if (i + 1 < input.Length && input[i + 1] == '\'')
                {
                    sb.Append('\'');
                    i++;
                    continue;
                }

                decoded = sb.ToString();
                endIndex = i + 1;
                return UnitResult.Success();
            }

            sb.Append(ch);
        }

        return new SecurityViolationError($"Unterminated single-quoted string at line {lineNumber}.");
    }

    private static bool TryDecodeHex(ReadOnlySpan<char> hex, out int value)
    {
        value = 0;
        for (var i = 0; i < hex.Length; i++)
        {
            var ch = hex[i];
            int digit;
            if (ch is >= '0' and <= '9')
            {
                digit = ch - '0';
            }
            else if (ch is >= 'a' and <= 'f')
            {
                digit = 10 + (ch - 'a');
            }
            else if (ch is >= 'A' and <= 'F')
            {
                digit = 10 + (ch - 'A');
            }
            else
            {
                return false;
            }

            value = (value << 4) | digit;
        }

        return true;
    }

    private static FrozenDictionary<string, FieldSpec> CreateSchema(
        ReadOnlySpan<(string Key, ValueKind Kind, SchemaId ChildSchema)> entries)
    {
        var dict = new Dictionary<string, FieldSpec>(entries.Length, StringComparer.OrdinalIgnoreCase);
        foreach (var (key, kind, childSchema) in entries)
        {
            dict.Add(key, new FieldSpec(kind, childSchema));
        }

        return dict.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);
    }

    private enum ValueKind
    {
        Scalar,
        Mapping,
        SequenceOfScalars,
        SequenceOfMappings,
    }

    private enum FrameKind
    {
        Mapping,
        SequenceOfScalars,
        SequenceOfMappings,
    }

    private enum SchemaId
    {
        Root,
        Profile,
        Tun,
        Dns,
        DnsFallbackFilter,
        Sniffer,
        SnifferSniff,
        SnifferProtocolEntry,
        ProxyItem,
        PluginOpts,
        WsOpts,
        WsHeaders,
        GrpcOpts,
        RealityOpts,
        ProxyProvidersMap,
        ProxyProviderEntry,
        ProxyProviderHealthCheck,
        ProxyGroupItem,
        RuleProvidersMap,
        RuleProviderEntry,
    }

    private readonly record struct FieldSpec(ValueKind Kind, SchemaId ChildSchema);

    private readonly record struct ParsedScalar(string Value, bool IsQuoted);

    private sealed class ParseFrame(FrameKind kind, SchemaId schema, int indent, int minIndent)
    {
        public FrameKind Kind { get; } = kind;

        public SchemaId Schema { get; } = schema;

        public int Indent { get; set; } = indent;

        public int MinIndent { get; } = minIndent;

        public HashSet<string> SeenKeys { get; } = new(StringComparer.OrdinalIgnoreCase);

        public int ItemCount { get; set; }

        public bool SawGeoAutoUpdateFalse { get; set; }

        public bool SawProviderTypeFile { get; set; }

        public bool SawProviderPath { get; set; }
    }
}
