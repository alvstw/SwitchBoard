using System.Buffers;
using System.Globalization;
using System.Text;
using System.Text.Unicode;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Domain.Configuration;
using SwitchBoard.Network.Internal.Configuration;
using static SwitchBoard.Network.Mihomo.MihomoProjectionWhitelist;

namespace SwitchBoard.Network.Mihomo;

/// <summary>
/// Verification policy passed to <see cref="MihomoConfigVerifier"/> specifying the materialized
/// provider root directory and optional expected <see cref="GuardMode"/>.
/// </summary>
public sealed record MihomoVerificationPolicy(
    string? ExpectedProviderRootPath = null,
    GuardMode? ExpectedGuardMode = null);

/// <summary>
/// Closed-schema structural and semantic block-YAML verifier for compiled <c>mihomo v1.19.35</c> configurations,
/// sharing <see cref="MihomoProjectionWhitelist"/> with <see cref="MihomoConfigCompiler"/> and
/// <see cref="NetworkPolicyVerifier"/> with <see cref="NetworkConfiguration"/>.
/// </summary>
public sealed class MihomoConfigVerifier : IEngineConfigVerifier
{
    // SECURITY INVARIANT: INV-ROOT-CLOSED-CONFIG
    // Re-exports the single authoritative forbidden-key list from MihomoProjectionWhitelist.
    public static IReadOnlyList<string> ForbiddenKeys => MihomoProjectionWhitelist.ForbiddenKeys;

    public UnitResult Verify(
        string compiledPayload,
        string? expectedProviderRootPath = null,
        GuardMode? expectedGuardMode = null) =>
        VerifyYaml(compiledPayload, new MihomoVerificationPolicy(expectedProviderRootPath, expectedGuardMode));

    // SECURITY INVARIANT: INV-ROOT-CLOSED-CONFIG & INV-GUARD-ROUTES-DISJOINT & INV-NO-PRIV-DOWNLOADS
    // Treats compiled config YAML as untrusted opponent input: enforces <= 4 MiB valid UTF-8, zero NUL/control/Bidi/
    // format/private-use/surrogate/tab characters, exact-case closed structural block-YAML parsing driven by
    // MihomoProjectionWhitelist, per-protocol proxy key restrictions (private-key only on WireGuard), shared
    // NetworkPolicyVerifier semantics (bind-address vs allow-lan, loopback dns.listen, mandatory tun.dns-mode: disabled,
    // non-zero tunnel routes, GuardTunnel auto-route/route-list prohibition), mandatory geo-auto-update: false,
    // and file-only materialized providers strictly inside expectedProviderRootPath.
    public static UnitResult VerifyYaml(ReadOnlySpan<byte> utf8Bytes, string? expectedProviderRootPath = null) =>
        VerifyYaml(utf8Bytes, new MihomoVerificationPolicy(expectedProviderRootPath));

    public static UnitResult VerifyYaml(ReadOnlySpan<byte> utf8Bytes, MihomoVerificationPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);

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

        return VerifyYaml(Encoding.UTF8.GetString(utf8Bytes), policy);
    }

    public static UnitResult VerifyYaml(string yaml, string? expectedProviderRootPath = null) =>
        VerifyYaml(yaml, new MihomoVerificationPolicy(expectedProviderRootPath));

    // SECURITY INVARIANT: INV-ROOT-CLOSED-CONFIG & INV-NO-PRIV-DOWNLOADS
    // Enforces the same closed block-YAML and per-protocol ProxyItem whitelist on promoted proxy-provider
    // and rule-provider files so untrusted provider payloads cannot smuggle forbidden keys, private-key file reads,
    // or non-whitelisted proxy protocols into mihomo.
    public static UnitResult VerifyProviderPayload(
        string providerKind,
        string fileName,
        ReadOnlySpan<byte> payload,
        int maxBytes = 16 * 1024 * 1024)
    {
        if (payload.IsEmpty)
        {
            return new SecurityViolationError("Provider payload must not be empty.");
        }

        if (payload.Length > maxBytes)
        {
            return new SecurityViolationError($"Provider payload exceeds {maxBytes} bytes.");
        }

        if (string.Equals(providerKind, "proxy", StringComparison.Ordinal))
        {
            if (!fileName.EndsWith(".yaml", StringComparison.Ordinal))
            {
                return new InvalidValueError("Proxy provider files must use the '.yaml' extension.");
            }

            if (!Utf8.IsValid(payload))
            {
                return new SecurityViolationError("Proxy provider YAML contains invalid UTF-8 bytes.");
            }

            return VerifyDocument(
                Encoding.UTF8.GetString(payload),
                SchemaId.ProxyProviderFile,
                new MihomoVerificationPolicy(),
                maxBytes);
        }

        if (string.Equals(providerKind, "rule", StringComparison.Ordinal))
        {
            if (fileName.EndsWith(".yaml", StringComparison.Ordinal))
            {
                if (!Utf8.IsValid(payload))
                {
                    return new SecurityViolationError("Rule provider YAML contains invalid UTF-8 bytes.");
                }

                return VerifyDocument(
                    Encoding.UTF8.GetString(payload),
                    SchemaId.RuleProviderFile,
                    new MihomoVerificationPolicy(),
                    maxBytes);
            }

            if (fileName.EndsWith(".txt", StringComparison.Ordinal))
            {
                if (!Utf8.IsValid(payload))
                {
                    return new SecurityViolationError("Text rule provider contains invalid UTF-8 bytes.");
                }

                var text = Encoding.UTF8.GetString(payload);
                return ValidateSafeTextCharacters(text);
            }

            if (fileName.EndsWith(".mrs", StringComparison.Ordinal))
            {
                return new SecurityViolationError(
                    "Binary rule provider '.mrs' is suspended until bounded format verification is implemented.");
            }

            return new InvalidValueError("Rule provider files must use '.yaml' or '.txt'.");
        }

        return new InvalidValueError("Unsupported provider kind.");
    }

    public static UnitResult VerifyYaml(string yaml, MihomoVerificationPolicy policy) =>
        VerifyDocument(yaml, SchemaId.Root, policy, NetworkLimits.MaxCompiledConfigBytes);

    private static UnitResult VerifyDocument(
        string yaml,
        SchemaId rootSchema,
        MihomoVerificationPolicy policy,
        int maxBytes)
    {
        ArgumentNullException.ThrowIfNull(policy);

        if (ResolveProviderPrefix(policy.ExpectedProviderRootPath, out var requiredProviderPrefix).TryGetError(out var rootError))
        {
            return rootError;
        }

        if (string.IsNullOrWhiteSpace(yaml))
        {
            return new SecurityViolationError("Compiled config YAML must not be empty.");
        }

        var byteCount = Encoding.UTF8.GetByteCount(yaml);
        if (byteCount > maxBytes)
        {
            return new SecurityViolationError(
                $"Compiled config YAML exceeds {maxBytes} bytes.");
        }

        if (ValidateSafeTextCharacters(yaml).TryGetError(out var charError))
        {
            return charError;
        }

        var stack = new Stack<ParseFrame>();
        stack.Push(new ParseFrame(FrameKind.Mapping, rootSchema, indent: 0, minIndent: 0));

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
                    if (ValidateFrameOnClose(stack.Pop(), requiredProviderPrefix, policy, lineNumber).TryGetError(out var closeError))
                    {
                        return closeError;
                    }

                    continue;
                }

                if (indent == top.Indent
                    && top.Kind is FrameKind.SequenceOfScalars or FrameKind.SequenceOfMappings
                    && !isSeqItem)
                {
                    if (ValidateFrameOnClose(stack.Pop(), requiredProviderPrefix, policy, lineNumber).TryGetError(out var closeError))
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

                    if (TryParseScalar(itemScalarSpan, lineNumber, out var itemScalar).TryGetError(out var itemError))
                    {
                        return itemError;
                    }

                    if (RecordSequenceScalarSemantics(current, itemScalar, lineNumber).TryGetError(out var seqSemError))
                    {
                        return seqSemError;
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
            if (ValidateFrameOnClose(stack.Pop(), requiredProviderPrefix, policy, lineNumber).TryGetError(out var eofCloseError))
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

        if (ForbiddenKeySet.Contains(key)
            || (frame.Schema == SchemaId.Root && ForbiddenTopLevelKeySet.Contains(key)))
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

        frame.ExactSeenKeys.Add(key);

        switch (spec.Kind)
        {
            case ValueKind.Mapping:
                if (!valueRaw.IsEmpty)
                {
                    return new SecurityViolationError($"Key '{key}' requires a block mapping at line {lineNumber}.");
                }

                if (frame.Schema == SchemaId.Root && string.Equals(key, "tun", StringComparison.Ordinal))
                {
                    frame.SawTunSection = true;
                }

                stack.Push(new ParseFrame(FrameKind.Mapping, spec.ChildSchema, indent: -1, minIndent: entryIndent + 1));
                return UnitResult.Success();

            case ValueKind.SequenceOfScalars:
            case ValueKind.SequenceOfMappings:
                if (frame.Schema == SchemaId.ProxyProviderFile && string.Equals(key, "proxies", StringComparison.Ordinal))
                {
                    frame.SawProxiesSection = true;
                }
                else if (frame.Schema == SchemaId.RuleProviderFile && string.Equals(key, "payload", StringComparison.Ordinal))
                {
                    frame.SawPayloadSection = true;
                }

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
                List<NetworkCidr>? cidrTarget = null;
                if (frame.Schema == SchemaId.Tun)
                {
                    if (string.Equals(key, "route-address", StringComparison.Ordinal))
                    {
                        cidrTarget = frame.TunRouteAddresses;
                    }
                    else if (string.Equals(key, "route-exclude-address", StringComparison.Ordinal))
                    {
                        cidrTarget = frame.TunRouteExcludeAddresses;
                    }
                }

                stack.Push(new ParseFrame(childKind, spec.ChildSchema, indent: -1, minIndent: entryIndent, cidrTarget));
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

    private static UnitResult RecordSequenceScalarSemantics(
        ParseFrame frame,
        ParsedScalar scalar,
        int lineNumber)
    {
        if (frame.CidrTarget is null)
        {
            return UnitResult.Success();
        }

        if (!NetworkCidr.Create(scalar.Value).TryGetValue(out var cidr))
        {
            return new SecurityViolationError(
                $"Invalid CIDR entry '{scalar.Value}' in tunnel route list at line {lineNumber}.");
        }

        frame.CidrTarget.Add(cidr);
        return UnitResult.Success();
    }

    private static UnitResult ValidateScalarSemantics(
        ParseFrame frame,
        string key,
        ParsedScalar scalar,
        string requiredProviderPrefix,
        int lineNumber)
    {
        // SECURITY INVARIANT: INV-NO-PRIV-DOWNLOADS
        if (frame.Schema == SchemaId.Root && string.Equals(key, "geo-auto-update", StringComparison.Ordinal))
        {
            if (scalar.IsQuoted || !string.Equals(scalar.Value, "false", StringComparison.Ordinal))
            {
                return new SecurityViolationError($"Key 'geo-auto-update' must be false at line {lineNumber}.");
            }

            frame.SawGeoAutoUpdateFalse = true;
            return UnitResult.Success();
        }

        if (frame.Schema == SchemaId.Root)
        {
            if (string.Equals(key, "allow-lan", StringComparison.Ordinal))
            {
                if (!TryParseStrictBool(scalar, out var allowLan))
                {
                    return new SecurityViolationError($"Key 'allow-lan' must be an unquoted boolean at line {lineNumber}.");
                }

                frame.AllowLan = allowLan;
                return UnitResult.Success();
            }

            if (string.Equals(key, "bind-address", StringComparison.Ordinal))
            {
                frame.BindAddress = scalar.Value;
                return UnitResult.Success();
            }
        }

        if (frame.Schema == SchemaId.Tun)
        {
            if (string.Equals(key, "enable", StringComparison.Ordinal))
            {
                if (!TryParseStrictBool(scalar, out var tunEnable))
                {
                    return new SecurityViolationError($"Key 'tun.enable' must be an unquoted boolean at line {lineNumber}.");
                }

                frame.TunEnable = tunEnable;
                return UnitResult.Success();
            }

            if (string.Equals(key, "auto-route", StringComparison.Ordinal))
            {
                if (!TryParseStrictBool(scalar, out var autoRoute))
                {
                    return new SecurityViolationError($"Key 'tun.auto-route' must be an unquoted boolean at line {lineNumber}.");
                }

                frame.TunAutoRoute = autoRoute;
                return UnitResult.Success();
            }

            if (string.Equals(key, "dns-mode", StringComparison.Ordinal))
            {
                if (!string.Equals(scalar.Value, "disabled", StringComparison.Ordinal))
                {
                    return new SecurityViolationError(
                        $"Key 'tun.dns-mode' must be 'disabled' at line {lineNumber}.");
                }

                frame.SawTunDnsModeDisabled = true;
                return UnitResult.Success();
            }
        }

        if (frame.Schema == SchemaId.ProxyItem && string.Equals(key, "type", StringComparison.Ordinal))
        {
            frame.ProxyType = scalar.Value;
            return UnitResult.Success();
        }

        if (string.Equals(key, "path", StringComparison.Ordinal))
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

                if (frame.Schema == SchemaId.RuleProviderEntry
                    && !(scalar.Value.EndsWith(".yaml", StringComparison.Ordinal)
                         || scalar.Value.EndsWith(".txt", StringComparison.Ordinal)))
                {
                    return new SecurityViolationError(
                        $"Rule provider 'path' must use '.yaml' or '.txt' (binary '.mrs' is suspended) at line {lineNumber}.");
                }

                if (frame.Schema == SchemaId.ProxyProviderEntry
                    && !scalar.Value.EndsWith(".yaml", StringComparison.Ordinal))
                {
                    return new SecurityViolationError(
                        $"Proxy provider 'path' must use '.yaml' at line {lineNumber}.");
                }

                frame.SawProviderPath = true;
            }

            return UnitResult.Success();
        }

        // SECURITY INVARIANT: INV-ROOT-CLOSED-CONFIG
        if (frame.Schema == SchemaId.RuleProviderEntry && string.Equals(key, "format", StringComparison.Ordinal))
        {
            if (scalar.Value is not ("yaml" or "text"))
            {
                return new SecurityViolationError(
                    $"Rule provider 'format' must be 'yaml' or 'text' (got '{scalar.Value}') at line {lineNumber}.");
            }

            return UnitResult.Success();
        }

        // SECURITY INVARIANT: INV-NO-PRIV-DOWNLOADS
        if (frame.Schema is SchemaId.ProxyProviderEntry or SchemaId.RuleProviderEntry
            && string.Equals(key, "type", StringComparison.Ordinal))
        {
            if (!string.Equals(scalar.Value, "file", StringComparison.Ordinal))
            {
                return new SecurityViolationError(
                    $"Provider 'type' must be 'file' (got '{scalar.Value}') at line {lineNumber}.");
            }

            frame.SawProviderTypeFile = true;
            return UnitResult.Success();
        }

        // SECURITY INVARIANT: INV-DNS-LOOPBACK
        if (frame.Schema == SchemaId.Dns && string.Equals(key, "listen", StringComparison.Ordinal))
        {
            if (NetworkPolicyVerifier.ValidateDnsListen(scalar.Value).IsFailure)
            {
                return new SecurityViolationError(
                    $"DNS 'listen' must bind strictly to loopback (127.0.0.1:<port> or [::1]:<port>) at line {lineNumber}.");
            }
        }

        return UnitResult.Success();
    }

    private static UnitResult ValidateFrameOnClose(
        ParseFrame frame,
        string requiredProviderPrefix,
        MihomoVerificationPolicy policy,
        int lineNumber)
    {
        if (frame.Indent < 0)
        {
            return new SecurityViolationError($"Empty block in '{frame.Schema}' rejected near line {lineNumber}.");
        }

        if (frame.Kind is FrameKind.SequenceOfScalars or FrameKind.SequenceOfMappings && frame.ItemCount == 0)
        {
            return new SecurityViolationError($"Empty sequence in '{frame.Schema}' rejected near line {lineNumber}.");
        }

        if (frame.Kind != FrameKind.Mapping)
        {
            return UnitResult.Success();
        }

        // SECURITY INVARIANT: INV-NO-PRIV-DOWNLOADS & INV-ROOT-CLOSED-CONFIG
        if (frame.Schema == SchemaId.Root)
        {
            if (!frame.SawGeoAutoUpdateFalse)
            {
                return new SecurityViolationError("Top-level 'geo-auto-update: false' is mandatory.");
            }

            if (frame.BindAddress is not null
                && NetworkPolicyVerifier.ValidateBindAddress(frame.AllowLan ?? false, frame.BindAddress).IsFailure)
            {
                return new SecurityViolationError(
                    "Top-level 'bind-address' must be a loopback IP literal when 'allow-lan' is false.");
            }

            if (policy.ExpectedGuardMode == GuardMode.GuardTunnel && !frame.SawTunSection)
            {
                return new SecurityViolationError(
                    "Top-level 'tun' section is mandatory when GuardTunnel mode is active.");
            }

            return UnitResult.Success();
        }

        if (frame.Schema == SchemaId.ProxyProviderFile)
        {
            if (!frame.SawProxiesSection)
            {
                return new SecurityViolationError("Proxy provider YAML must declare a 'proxies' section.");
            }

            return UnitResult.Success();
        }

        if (frame.Schema == SchemaId.RuleProviderFile)
        {
            if (!frame.SawPayloadSection)
            {
                return new SecurityViolationError("Rule provider YAML must declare a 'payload' section.");
            }

            return UnitResult.Success();
        }

        // SECURITY INVARIANT: INV-ROOT-CLOSED-CONFIG & INV-GUARD-ROUTES-DISJOINT
        if (frame.Schema == SchemaId.Tun)
        {
            return NetworkPolicyVerifier.ValidateCompiledTunnelPolicy(
                tunnelEnabled: frame.TunEnable ?? false,
                autoRoute: frame.TunAutoRoute ?? false,
                tunnelDnsMutationDisabled: frame.SawTunDnsModeDisabled,
                routeAddresses: frame.TunRouteAddresses,
                routeExcludeAddresses: frame.TunRouteExcludeAddresses,
                expectedGuardMode: policy.ExpectedGuardMode);
        }

        // SECURITY INVARIANT: INV-ROOT-CLOSED-CONFIG
        // Restrict every proxy item strictly to keys whitelisted for its declared protocol so private-key
        // can never be supplied on non-WireGuard protocols where mihomo reads local filesystem files as root.
        if (frame.Schema == SchemaId.ProxyItem)
        {
            if (frame.ProxyType is null
                || !ProxyAllowedKeysByType.TryGetValue(frame.ProxyType, out var allowedKeys))
            {
                return new SecurityViolationError(
                    $"Proxy entry near line {lineNumber} has missing or disallowed 'type'.");
            }

            foreach (var seenKey in frame.ExactSeenKeys)
            {
                if (!allowedKeys.Contains(seenKey))
                {
                    return new SecurityViolationError(
                        $"Key '{seenKey}' is not allowed for proxy type '{frame.ProxyType}' near line {lineNumber}.");
                }
            }

            return UnitResult.Success();
        }

        // SECURITY INVARIANT: INV-NO-PRIV-DOWNLOADS
        if (frame.Schema is SchemaId.ProxyProviderEntry or SchemaId.RuleProviderEntry)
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

    private static bool TryParseStrictBool(ParsedScalar scalar, out bool value)
    {
        if (!scalar.IsQuoted)
        {
            if (string.Equals(scalar.Value, "true", StringComparison.Ordinal))
            {
                value = true;
                return true;
            }

            if (string.Equals(scalar.Value, "false", StringComparison.Ordinal))
            {
                value = false;
                return true;
            }
        }

        value = false;
        return false;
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

    internal static bool TryDecodeScalarValue(ReadOnlySpan<char> raw, out string decoded)
    {
        if (TryParseScalar(raw.Trim(), lineNumber: 1, out var parsed).IsSuccess)
        {
            decoded = parsed.Value;
            return true;
        }

        decoded = string.Empty;
        return false;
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

    private enum FrameKind
    {
        Mapping,
        SequenceOfScalars,
        SequenceOfMappings,
    }

    private readonly record struct ParsedScalar(string Value, bool IsQuoted);

    private sealed class ParseFrame(
        FrameKind kind,
        SchemaId schema,
        int indent,
        int minIndent,
        List<NetworkCidr>? cidrTarget = null)
    {
        public FrameKind Kind { get; } = kind;

        public SchemaId Schema { get; } = schema;

        public int Indent { get; set; } = indent;

        public int MinIndent { get; } = minIndent;

        public List<NetworkCidr>? CidrTarget { get; } = cidrTarget;

        public HashSet<string> SeenKeys { get; } = new(StringComparer.OrdinalIgnoreCase);

        public List<string> ExactSeenKeys { get; } = [];

        public int ItemCount { get; set; }

        public bool SawGeoAutoUpdateFalse { get; set; }

        public bool SawTunSection { get; set; }

        public bool? AllowLan { get; set; }

        public string? BindAddress { get; set; }

        public bool? TunEnable { get; set; }

        public bool? TunAutoRoute { get; set; }

        public bool SawTunDnsModeDisabled { get; set; }

        public List<NetworkCidr> TunRouteAddresses { get; } = [];

        public List<NetworkCidr> TunRouteExcludeAddresses { get; } = [];

        public string? ProxyType { get; set; }

        public bool SawProviderTypeFile { get; set; }

        public bool SawProviderPath { get; set; }

        public bool SawProxiesSection { get; set; }

        public bool SawPayloadSection { get; set; }
    }
}
