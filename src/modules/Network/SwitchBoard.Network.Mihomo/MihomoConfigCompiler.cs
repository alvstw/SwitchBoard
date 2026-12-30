using System.Buffers;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Domain.Configuration;
using SwitchBoard.Network.Internal.Configuration;

namespace SwitchBoard.Network.Mihomo;

/// <summary>
/// Deterministic zero-NuGet compiler translating a validated <see cref="NetworkConfiguration"/> aggregate
/// and in-memory resolved exit secrets into a closed block-YAML <c>mihomo v1.19.36</c> configuration payload,
/// strictly aligned with <see cref="MihomoProjectionWhitelist"/> and self-verified through <see cref="IEngineConfigVerifier"/>.
/// </summary>
public sealed class MihomoConfigCompiler : IEngineConfigCompiler
{
    public const string DefaultProviderRootPath = MihomoConstants.DefaultProviderRootPath;

    private const string ProxyProviderSubdirectory = MihomoConstants.ProxyProviderSubdirectory;
    private const string RuleProviderSubdirectory = MihomoConstants.RuleProviderSubdirectory;
    private const int MaxProviderSlugLength = 32;
    private const int ProviderHashPrefixHexLength = 12;

    private static readonly SniffProtocol[] OrderedSniffProtocols =
    [
        SniffProtocol.Http,
        SniffProtocol.Tls,
        SniffProtocol.Quic,
    ];

    private readonly IEngineConfigVerifier _verifier;

    public MihomoConfigCompiler(IEngineConfigVerifier? verifier = null) =>
        _verifier = verifier ?? new MihomoConfigVerifier();

    public Result<CompiledEngineConfig> Compile(
        NetworkConfiguration configuration,
        IReadOnlyDictionary<SecretReference, string> resolvedSecrets,
        NetworkConfiguration? previous = null,
        string? materializedProviderRootPath = null)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(resolvedSecrets);

        if (!TryNormalizeProviderRootPath(
                materializedProviderRootPath ?? DefaultProviderRootPath,
                out var providerRootPath,
                out var rootPathError))
        {
            return new InvalidValueError(rootPathError, nameof(materializedProviderRootPath));
        }

        var plan = configuration.CreateManagementPlan();
        var engineTunnelRoutes = ExtractCidrValues(plan.EngineTunnelRoutes);
        var routeExclusions = ExtractCidrValues(plan.EngineRouteExclusions);
        var guardTunnelRoutes = ExtractCidrValues(plan.GuardTunnelRoutes);

        var sb = new StringBuilder(4096);

        RenderBasicSection(sb, configuration.Basic);
        RenderProfileSection(sb, configuration.Profile);
        RenderTunSection(sb, configuration.Tunnel, plan, engineTunnelRoutes, routeExclusions);
        RenderDnsSection(sb, configuration.Dns);
        RenderSnifferSection(sb, configuration.Sniffer);

        if (RenderExitsSection(sb, configuration.Exits, resolvedSecrets).TryGetError(out var exitError))
        {
            return exitError;
        }

        RenderProxyProvidersSection(sb, configuration.ProxyProviders, providerRootPath);
        RenderProxyGroupsSection(sb, configuration);
        RenderRuleProvidersSection(sb, configuration.RuleProviders, providerRootPath);
        RenderRulesSection(sb, configuration.Rules);

        var yaml = sb.ToString();
        var utf8Bytes = Encoding.UTF8.GetBytes(yaml);

        // SECURITY INVARIANT: INV-ROOT-CLOSED-CONFIG
        // Enforce the compiled payload byte cap and always self-verify against the closed whitelist and guard policy.
        if (utf8Bytes.Length > NetworkLimits.MaxCompiledConfigBytes)
        {
            return new SecurityViolationError(
                $"Compiled engine configuration exceeds maximum size of {NetworkLimits.MaxCompiledConfigBytes.ToString(CultureInfo.InvariantCulture)} bytes.");
        }

        if (_verifier.Verify(yaml, providerRootPath, plan.EffectiveGuardMode).TryGetError(out var verifyError))
        {
            return verifyError;
        }

        var sha256Hex = Convert.ToHexStringLower(SHA256.HashData(utf8Bytes));
        var requiresProcessRestart = NetworkConfiguration.RequiresProcessRestart(previous, configuration);

        return new CompiledEngineConfig(
            Payload: yaml,
            PayloadSha256Hex: sha256Hex,
            RequiresProcessRestart: requiresProcessRestart,
            EngineTunnelRoutes: engineTunnelRoutes,
            RouteExclusions: routeExclusions,
            GuardTunnelRoutes: guardTunnelRoutes,
            SessionDnsTarget: configuration.DeriveSessionDnsTarget(),
            RequiredGeodataKinds: configuration.RequiredGeodataKinds);
    }

    /// <summary>
    /// Builds the deterministic Root-owned local file path for a materialized proxy or rule provider:
    /// <c>&lt;root&gt;/&lt;subdirectory&gt;/&lt;slug&gt;-&lt;sha256-prefix-12&gt;.&lt;ext&gt;</c>.
    /// </summary>
    // SECURITY INVARIANT: INV-NO-PRIV-DOWNLOADS
    // All providers compile strictly to deterministic local file paths inside the Root-owned provider directory.
    public static string BuildMaterializedProviderPath(
        string rootPath,
        string subdirectory,
        string providerName,
        string extension)
    {
        if (!TryNormalizeProviderRootPath(rootPath, out var normalizedRoot, out var rootError))
        {
            throw new ArgumentException(rootError, nameof(rootPath));
        }

        ArgumentException.ThrowIfNullOrWhiteSpace(subdirectory);
        ArgumentException.ThrowIfNullOrWhiteSpace(providerName);
        ArgumentException.ThrowIfNullOrWhiteSpace(extension);

        if (!IsSafePathSegment(subdirectory))
        {
            throw new ArgumentException(
                "Provider subdirectory must be 1..64 ASCII letters, digits, '-', or '_'.",
                nameof(subdirectory));
        }

        var cleanExtension = extension.TrimStart('.').ToLowerInvariant();
        if (cleanExtension.Length == 0 || !AllAsciiLettersOrDigits(cleanExtension))
        {
            throw new ArgumentException(
                "Provider file extension must contain only ASCII letters or digits.",
                nameof(extension));
        }

        var slug = BuildSafeSlug(providerName);
        var fullSha256 = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(providerName)));
        var shortSha256 = fullSha256[..ProviderHashPrefixHexLength];

        return $"{normalizedRoot}/{subdirectory}/{slug}-{shortSha256}.{cleanExtension}";
    }

    /// <summary>
    /// Renders a double-quoted YAML scalar with strict escaping so untrusted text can never act as
    /// YAML anchors, aliases, merge keys, flow syntax, booleans, or control characters.
    /// </summary>
    // SECURITY INVARIANT: INV-ROOT-CLOSED-CONFIG
    // Deterministic double-quoted YAML escaping prevents scalar breakout and flow/control smuggling.
    public static string EscapeYamlString(string value)
    {
        ArgumentNullException.ThrowIfNull(value);

        var sb = new StringBuilder(value.Length + 2);
        sb.Append('"');
        foreach (var ch in value)
        {
            switch (ch)
            {
                case '\\':
                    sb.Append("\\\\");
                    break;
                case '"':
                    sb.Append("\\\"");
                    break;
                case '\n':
                    sb.Append("\\n");
                    break;
                case '\r':
                    sb.Append("\\r");
                    break;
                case '\t':
                    sb.Append("\\t");
                    break;
                default:
                    if (ch is < '\x20' or '\x7F' or (>= '\x80' and <= '\x9F') or '\u2028' or '\u2029')
                    {
                        sb.Append("\\u");
                        sb.Append(((int)ch).ToString("X4", CultureInfo.InvariantCulture));
                    }
                    else
                    {
                        sb.Append(ch);
                    }

                    break;
            }
        }

        sb.Append('"');
        return sb.ToString();
    }

    private static void RenderBasicSection(StringBuilder sb, BasicEngineSettings basic)
    {
        if (basic.ProxyPort.IsEnabled)
        {
            AppendLine(sb, $"mixed-port: {basic.ProxyPort.Value.ToString(CultureInfo.InvariantCulture)}");
        }

        if (basic.HttpPort is { } httpPort)
        {
            AppendLine(sb, $"port: {httpPort.Value.ToString(CultureInfo.InvariantCulture)}");
        }

        if (basic.SocksPort is { } socksPort)
        {
            AppendLine(sb, $"socks-port: {socksPort.Value.ToString(CultureInfo.InvariantCulture)}");
        }

        AppendLine(sb, $"allow-lan: {FormatBool(basic.AllowLan)}");
        AppendLine(sb, $"bind-address: {EscapeYamlString(basic.BindAddress.Value)}");

        if (basic.InterfaceName is { } interfaceName)
        {
            AppendLine(sb, $"interface-name: {EscapeYamlString(interfaceName.Value)}");
        }

        AppendLine(sb, $"mode: {FormatRoutingMode(basic.Mode)}");
        AppendLine(sb, $"ipv6: {FormatBool(basic.Ipv6)}");
        AppendLine(sb, $"log-level: {FormatLogLevel(basic.LogLevel)}");
        AppendLine(sb, $"unified-delay: {FormatBool(basic.UnifiedDelay)}");
        AppendLine(sb, $"tcp-concurrent: {FormatBool(basic.TcpConcurrent)}");
        AppendLine(sb, $"keep-alive-interval: {basic.KeepAliveIntervalSeconds.ToString(CultureInfo.InvariantCulture)}");
        AppendLine(sb, $"geodata-mode: {FormatBool(basic.GeodataMode)}");

        // SECURITY INVARIANT: INV-NO-PRIV-DOWNLOADS
        // Privileged mihomo must never perform unverified background geodata downloads.
        AppendLine(sb, "geo-auto-update: false");
    }

    private static void RenderProfileSection(StringBuilder sb, EngineProfileSettings profile)
    {
        AppendLine(sb, "profile:");
        AppendLine(sb, $"  store-selected: {FormatBool(profile.StoreSelected)}");
        AppendLine(sb, $"  store-fake-ip: {FormatBool(profile.StoreSyntheticIpMap)}");
    }

    private static void RenderTunSection(
        StringBuilder sb,
        TunnelSettings tun,
        NetworkManagementPlan plan,
        string[] engineTunnelRoutes,
        string[] routeExclusions)
    {
        // SECURITY INVARIANT: INV-GUARD-ROUTES-DISJOINT
        // Strategy 2 projects auto-route: false and omits route-address/route-exclude-address under GuardTunnel
        // so SwitchBoard.Root exclusively installs /(k+1) routes on the engine tunnel interface, omits Linux-only
        // auto-redirect, and always projects dns-mode: disabled so sing-tun never competes with session DNS.
        AppendLine(sb, "tun:");
        AppendLine(sb, $"  enable: {FormatBool(plan.EngineTunnelEnabled)}");
        AppendLine(sb, $"  stack: {FormatTunnelStack(tun.Stack)}");
        AppendLine(sb, $"  auto-route: {FormatBool(plan.EngineAutoRouteEnabled)}");
        AppendLine(sb, $"  auto-detect-interface: {FormatBool(tun.AutoDetectInterface)}");
        AppendLine(sb, $"  strict-route: {FormatBool(tun.StrictRoute)}");
        AppendLine(sb, $"  mtu: {tun.Mtu.ToString(CultureInfo.InvariantCulture)}");
        AppendLine(sb, $"  endpoint-independent-nat: {FormatBool(tun.EndpointIndependentNat)}");
        AppendLine(sb, "  dns-mode: disabled");
        RenderStringList(sb, "  ", "dns-hijack", tun.DnsHijack);

        if (plan.EngineAutoRouteEnabled)
        {
            if (engineTunnelRoutes.Length > 0)
            {
                RenderStringList(sb, "  ", "route-address", engineTunnelRoutes);
            }

            if (routeExclusions.Length > 0)
            {
                RenderStringList(sb, "  ", "route-exclude-address", routeExclusions);
            }
        }
    }

    private static void RenderDnsSection(StringBuilder sb, DnsSettings dns)
    {
        AppendLine(sb, "dns:");
        AppendLine(sb, $"  enable: {FormatBool(dns.Enable)}");
        AppendLine(sb, $"  ipv6: {FormatBool(dns.Ipv6)}");
        AppendLine(sb, $"  listen: {EscapeYamlString(dns.Listen.Value)}");
        AppendLine(sb, $"  enhanced-mode: {FormatDnsResolutionMode(dns.ResolutionMode)}");
        AppendLine(sb, $"  fake-ip-range: {EscapeYamlString(dns.SyntheticIpPool.HostOneCidr)}");
        RenderStringList(sb, "  ", "fake-ip-filter", dns.SyntheticIpBypassPatterns);
        RenderStringList(sb, "  ", "default-nameserver", dns.DefaultNameservers);
        RenderStringList(sb, "  ", "proxy-server-nameserver", dns.ProxyServerNameservers);
        RenderStringList(sb, "  ", "nameserver", dns.Nameservers);
        RenderStringList(sb, "  ", "fallback", dns.Fallback);

        var filter = dns.FallbackFilter;
        AppendLine(sb, "  fallback-filter:");
        AppendLine(sb, $"    geoip: {FormatBool(filter.GeoIp)}");
        if (!string.IsNullOrEmpty(filter.GeoIpCode))
        {
            AppendLine(sb, $"    geoip-code: {EscapeYamlString(filter.GeoIpCode)}");
        }

        if (filter.GeoSite.Count > 0)
        {
            RenderStringList(sb, "    ", "geosite", filter.GeoSite);
        }

        RenderCidrList(sb, "    ", "ipcidr", filter.IpCidr);
        RenderStringList(sb, "    ", "domain", filter.Domain);
    }

    private static void RenderSnifferSection(StringBuilder sb, SnifferSettings sniffer)
    {
        AppendLine(sb, "sniffer:");
        AppendLine(sb, $"  enable: {FormatBool(sniffer.Enable)}");
        AppendLine(sb, $"  force-dns-mapping: {FormatBool(sniffer.ForceDnsMapping)}");
        AppendLine(sb, $"  parse-pure-ip: {FormatBool(sniffer.ParsePureIp)}");
        AppendLine(sb, $"  override-destination: {FormatBool(sniffer.OverrideDestination)}");

        if (sniffer.Protocols.Count > 0)
        {
            AppendLine(sb, "  sniff:");
            foreach (var protocol in OrderedSniffProtocols)
            {
                if (!sniffer.Protocols.TryGetValue(protocol, out var rule))
                {
                    continue;
                }

                AppendLine(sb, $"    {FormatSniffProtocol(protocol)}:");
                RenderStringList(sb, "      ", "ports", rule.Ports);
                if (rule.OverrideDestination is { } protocolOverride)
                {
                    AppendLine(sb, $"      override-destination: {FormatBool(protocolOverride)}");
                }
            }
        }

        if (sniffer.SkipDomains.Count > 0)
        {
            RenderStringList(sb, "  ", "skip-domain", sniffer.SkipDomains);
        }

        if (sniffer.ForceDomains.Count > 0)
        {
            RenderStringList(sb, "  ", "force-domain", sniffer.ForceDomains);
        }
    }

    private static UnitResult RenderExitsSection(
        StringBuilder sb,
        IReadOnlyList<ExitSpec> exits,
        IReadOnlyDictionary<SecretReference, string> resolvedSecrets)
    {
        if (exits.Count == 0)
        {
            AppendLine(sb, "proxies: []");
            return UnitResult.Success();
        }

        AppendLine(sb, "proxies:");
        foreach (var exit in exits)
        {
            AppendLine(sb, $"  - name: {EscapeYamlString(exit.Name.Value)}");
            AppendLine(sb, $"    type: {MihomoProjectionWhitelist.FormatExitProtocol(exit.Protocol)}");
            AppendLine(sb, $"    server: {EscapeYamlString(exit.Server.Value)}");
            AppendLine(sb, $"    port: {exit.Port.Value.ToString(CultureInfo.InvariantCulture)}");

            if (exit.SecretRef is { } secretRef)
            {
                // SECURITY INVARIANT: INV-SECRETS-ISOLATED
                // Decode and validate the versioned closed credential envelope without echoing secret bytes in errors.
                if (!resolvedSecrets.TryGetValue(secretRef, out var secretPayload) || secretPayload is null)
                {
                    return new MissingSecretReferenceError(exit.Name, secretRef);
                }

                var decodedSecret = ExitSecretEnvelopeCodec.Decode(exit.Protocol, secretPayload);
                if (decodedSecret.IsFailure)
                {
                    return new InvalidValueError(
                        $"Resolved secret for exit '{exit.Name.Value}' ({secretRef}) is invalid: {decodedSecret.Error.Message}",
                        nameof(resolvedSecrets));
                }

                var secret = decodedSecret.Value;
                var secretKey = SecretFieldKeyFor(exit.Protocol);
                AppendLine(sb, $"    {secretKey}: {EscapeYamlString(secret.Primary)}");
                if (secret.PreSharedKey is not null)
                {
                    AppendLine(sb, $"    pre-shared-key: {EscapeYamlString(secret.PreSharedKey)}");
                }
            }

            RenderExitOptions(sb, exit.Options, exit.Udp);
        }

        return UnitResult.Success();
    }

    private static void RenderExitOptions(StringBuilder sb, ExitProtocolOptions options, bool exitUdpEnabled)
    {
        switch (options)
        {
            case ShadowsocksExitOptions ss:
                AppendLine(sb, $"    cipher: {EscapeYamlString(ss.Cipher)}");
                AppendLine(sb, $"    udp: {FormatBool(exitUdpEnabled && ss.Udp)}");
                if (ss.Plugin is not null)
                {
                    AppendLine(sb, $"    plugin: {EscapeYamlString(ss.Plugin)}");
                    if (ss.PluginMode is not null || ss.PluginHost is not null)
                    {
                        AppendLine(sb, "    plugin-opts:");
                        if (ss.PluginMode is not null)
                        {
                            AppendLine(sb, $"      mode: {EscapeYamlString(ss.PluginMode)}");
                        }

                        if (ss.PluginHost is not null)
                        {
                            AppendLine(sb, $"      host: {EscapeYamlString(ss.PluginHost)}");
                        }
                    }
                }

                break;

            case TrojanExitOptions trojan:
                if (trojan.Sni is not null)
                {
                    AppendLine(sb, $"    sni: {EscapeYamlString(trojan.Sni)}");
                }

                if (trojan.Alpn.Count > 0)
                {
                    RenderStringList(sb, "    ", "alpn", trojan.Alpn);
                }

                AppendLine(sb, $"    skip-cert-verify: {FormatBool(trojan.SkipCertVerify)}");
                AppendLine(sb, $"    udp: {FormatBool(exitUdpEnabled && trojan.Udp)}");
                RenderTransportOptions(sb, trojan.Network, trojan.WsPath, trojan.WsHost, trojan.GrpcServiceName);
                break;

            case VMessExitOptions vmess:
                AppendLine(sb, $"    cipher: {EscapeYamlString(vmess.Cipher)}");
                AppendLine(sb, $"    alterId: {vmess.AlterId.ToString(CultureInfo.InvariantCulture)}");
                AppendLine(sb, $"    tls: {FormatBool(vmess.Tls)}");
                if (vmess.ServerName is not null)
                {
                    AppendLine(sb, $"    servername: {EscapeYamlString(vmess.ServerName)}");
                }

                AppendLine(sb, $"    skip-cert-verify: {FormatBool(vmess.SkipCertVerify)}");
                AppendLine(sb, $"    udp: {FormatBool(exitUdpEnabled && vmess.Udp)}");
                RenderTransportOptions(sb, vmess.Network, vmess.WsPath, vmess.WsHost, vmess.GrpcServiceName);
                break;

            case VLessExitOptions vless:
                if (vless.Flow is not null)
                {
                    AppendLine(sb, $"    flow: {EscapeYamlString(vless.Flow)}");
                }

                AppendLine(sb, $"    tls: {FormatBool(vless.Tls)}");
                if (vless.ServerName is not null)
                {
                    AppendLine(sb, $"    servername: {EscapeYamlString(vless.ServerName)}");
                }

                AppendLine(sb, $"    skip-cert-verify: {FormatBool(vless.SkipCertVerify)}");
                AppendLine(sb, $"    udp: {FormatBool(exitUdpEnabled && vless.Udp)}");
                if (vless.ClientFingerprint is not null)
                {
                    AppendLine(sb, $"    client-fingerprint: {EscapeYamlString(vless.ClientFingerprint)}");
                }

                if (vless.RealityPublicKey is not null || vless.RealityShortId is not null)
                {
                    AppendLine(sb, "    reality-opts:");
                    if (vless.RealityPublicKey is not null)
                    {
                        AppendLine(sb, $"      public-key: {EscapeYamlString(vless.RealityPublicKey)}");
                    }

                    if (vless.RealityShortId is not null)
                    {
                        AppendLine(sb, $"      short-id: {EscapeYamlString(vless.RealityShortId)}");
                    }
                }

                RenderTransportOptions(sb, vless.Network, vless.WsPath, vless.WsHost, vless.GrpcServiceName);
                break;

            case Hysteria2ExitOptions hy2:
                if (hy2.Sni is not null)
                {
                    AppendLine(sb, $"    sni: {EscapeYamlString(hy2.Sni)}");
                }

                if (hy2.Alpn.Count > 0)
                {
                    RenderStringList(sb, "    ", "alpn", hy2.Alpn);
                }

                AppendLine(sb, $"    skip-cert-verify: {FormatBool(hy2.SkipCertVerify)}");
                if (hy2.Obfs is not null)
                {
                    AppendLine(sb, $"    obfs: {EscapeYamlString(hy2.Obfs)}");
                }

                if (hy2.Up is not null)
                {
                    AppendLine(sb, $"    up: {EscapeYamlString(hy2.Up)}");
                }

                if (hy2.Down is not null)
                {
                    AppendLine(sb, $"    down: {EscapeYamlString(hy2.Down)}");
                }

                break;

            case WireGuardExitOptions wg:
                AppendLine(sb, $"    ip: {EscapeYamlString(wg.Ip)}");
                if (wg.Ipv6 is not null)
                {
                    AppendLine(sb, $"    ipv6: {EscapeYamlString(wg.Ipv6)}");
                }

                AppendLine(sb, $"    public-key: {EscapeYamlString(wg.PublicKey)}");
                if (wg.Mtu is { } mtu)
                {
                    AppendLine(sb, $"    mtu: {mtu.ToString(CultureInfo.InvariantCulture)}");
                }

                if (wg.Reserved.Count > 0)
                {
                    AppendLine(sb, "    reserved:");
                    foreach (var reservedByte in wg.Reserved)
                    {
                        AppendLine(sb, $"      - {reservedByte.ToString(CultureInfo.InvariantCulture)}");
                    }
                }

                if (wg.PersistentKeepalive is { } keepalive)
                {
                    AppendLine(sb, $"    persistent-keepalive: {keepalive.ToString(CultureInfo.InvariantCulture)}");
                }

                if (wg.RemoteDnsResolve)
                {
                    AppendLine(sb, "    remote-dns-resolve: true");
                }

                if (wg.Dns.Count > 0)
                {
                    AppendLine(sb, "    dns:");
                    foreach (var server in wg.Dns)
                    {
                        AppendLine(sb, $"      - {EscapeYamlString(server)}");
                    }
                }

                if (wg.AllowedIps.Count > 0)
                {
                    AppendLine(sb, "    allowed-ips:");
                    foreach (var cidr in wg.AllowedIps)
                    {
                        AppendLine(sb, $"      - {EscapeYamlString(cidr.Value)}");
                    }
                }

                AppendLine(sb, $"    udp: {FormatBool(exitUdpEnabled && wg.Udp)}");
                break;

            case Socks5ExitOptions socks5:
                if (socks5.Username is not null)
                {
                    AppendLine(sb, $"    username: {EscapeYamlString(socks5.Username)}");
                }

                AppendLine(sb, $"    tls: {FormatBool(socks5.Tls)}");
                AppendLine(sb, $"    skip-cert-verify: {FormatBool(socks5.SkipCertVerify)}");
                AppendLine(sb, $"    udp: {FormatBool(exitUdpEnabled && socks5.Udp)}");
                break;

            case HttpExitOptions http:
                if (http.Username is not null)
                {
                    AppendLine(sb, $"    username: {EscapeYamlString(http.Username)}");
                }

                AppendLine(sb, $"    tls: {FormatBool(http.Tls)}");
                AppendLine(sb, $"    skip-cert-verify: {FormatBool(http.SkipCertVerify)}");
                if (http.Sni is not null)
                {
                    AppendLine(sb, $"    sni: {EscapeYamlString(http.Sni)}");
                }

                break;

            case TuicExitOptions tuic:
                if (tuic.Sni is not null)
                {
                    AppendLine(sb, $"    sni: {EscapeYamlString(tuic.Sni)}");
                }

                if (tuic.Alpn.Count > 0)
                {
                    RenderStringList(sb, "    ", "alpn", tuic.Alpn);
                }

                AppendLine(sb, $"    skip-cert-verify: {FormatBool(tuic.SkipCertVerify)}");
                if (tuic.CongestionController is not null)
                {
                    AppendLine(sb, $"    congestion-controller: {EscapeYamlString(tuic.CongestionController)}");
                }

                if (tuic.UdpRelayMode is not null)
                {
                    AppendLine(sb, $"    udp-relay-mode: {EscapeYamlString(tuic.UdpRelayMode)}");
                }

                AppendLine(sb, $"    reduce-rtt: {FormatBool(tuic.ReduceRtt)}");
                break;

            default:
                throw new InvalidOperationException($"Unsupported exit protocol options type '{options.GetType().Name}'.");
        }
    }

    private static void RenderTransportOptions(
        StringBuilder sb,
        string? network,
        string? wsPath,
        string? wsHost,
        string? grpcServiceName)
    {
        if (network is not null)
        {
            AppendLine(sb, $"    network: {EscapeYamlString(network)}");
        }

        if (wsPath is not null || wsHost is not null)
        {
            AppendLine(sb, "    ws-opts:");
            if (wsPath is not null)
            {
                AppendLine(sb, $"      path: {EscapeYamlString(wsPath)}");
            }

            if (wsHost is not null)
            {
                AppendLine(sb, "      headers:");
                AppendLine(sb, $"        Host: {EscapeYamlString(wsHost)}");
            }
        }

        if (grpcServiceName is not null)
        {
            AppendLine(sb, "    grpc-opts:");
            AppendLine(sb, $"      grpc-service-name: {EscapeYamlString(grpcServiceName)}");
        }
    }

    private static void RenderProxyProvidersSection(
        StringBuilder sb,
        IReadOnlyList<ProxyProviderSpec> providers,
        string providerRootPath)
    {
        if (providers.Count == 0)
        {
            return;
        }

        // SECURITY INVARIANT: INV-NO-PRIV-DOWNLOADS
        // Both Remote and LocalFile proxy providers are materialized by unprivileged Daemon into
        // Root's fixed directory and always projected as type: file with zero external url:.
        AppendLine(sb, "proxy-providers:");
        foreach (var provider in providers)
        {
            var materializedPath = BuildMaterializedProviderPath(
                providerRootPath,
                ProxyProviderSubdirectory,
                provider.Name.Value,
                "yaml");

            AppendLine(sb, $"  {EscapeYamlString(provider.Name.Value)}:");
            AppendLine(sb, "    type: file");
            AppendLine(sb, $"    path: {EscapeYamlString(materializedPath)}");

            if (provider.HealthCheckUrl is not null)
            {
                AppendLine(sb, "    health-check:");
                AppendLine(sb, "      enable: true");
                AppendLine(sb, $"      url: {EscapeYamlString(provider.HealthCheckUrl.Value)}");
                if (provider.HealthCheckIntervalSeconds is { } interval)
                {
                    AppendLine(sb, $"      interval: {interval.ToString(CultureInfo.InvariantCulture)}");
                }

                AppendLine(sb, $"      lazy: {FormatBool(provider.HealthCheckLazy)}");
            }
        }
    }

    private static void RenderProxyGroupsSection(StringBuilder sb, NetworkConfiguration configuration)
    {
        var groups = configuration.ProxyGroups;
        var globalCandidates = configuration.Basic.Mode == RoutingMode.Global && configuration.Basic.GlobalTarget is not null
            ? configuration.BuildGlobalCandidates()
            : [];
        if (groups.Count == 0 && globalCandidates.Count == 0)
        {
            AppendLine(sb, "proxy-groups: []");
            return;
        }

        AppendLine(sb, "proxy-groups:");
        foreach (var group in groups)
        {
            AppendLine(sb, $"  - name: {EscapeYamlString(group.Name.Value)}");
            AppendLine(sb, $"    type: {FormatProxyGroupKind(group.Kind)}");

            if (group.Proxies.Count > 0)
            {
                AppendLine(sb, "    proxies:");
                foreach (var member in group.Proxies)
                {
                    AppendLine(sb, $"      - {EscapeYamlString(member.Value)}");
                }
            }

            if (group.UseProviders.Count > 0)
            {
                AppendLine(sb, "    use:");
                foreach (var provider in group.UseProviders)
                {
                    AppendLine(sb, $"      - {EscapeYamlString(provider.Value)}");
                }
            }

            if (group.HealthCheckUrl is not null)
            {
                AppendLine(sb, $"    url: {EscapeYamlString(group.HealthCheckUrl.Value)}");
            }

            if (group.HealthCheckIntervalSeconds is { } interval)
            {
                AppendLine(sb, $"    interval: {interval.ToString(CultureInfo.InvariantCulture)}");
            }

            if (group.HealthCheckTimeoutMs is { } timeoutMs)
            {
                AppendLine(sb, $"    timeout: {timeoutMs.ToString(CultureInfo.InvariantCulture)}");
            }

            AppendLine(sb, $"    lazy: {FormatBool(group.Lazy)}");

            if (group.LoadBalanceStrategy is not null)
            {
                AppendLine(sb, $"    strategy: {EscapeYamlString(group.LoadBalanceStrategy)}");
            }
        }

        if (globalCandidates.Count > 0)
        {
            // SwitchBoard owns the engine's reserved GLOBAL selector so Global routing always binds
            // to a modeled proxy group or exit and never silently falls back to DIRECT.
            AppendLine(sb, "  - name: \"GLOBAL\"");
            AppendLine(sb, "    type: select");
            AppendLine(sb, "    proxies:");
            foreach (var candidate in globalCandidates)
            {
                AppendLine(sb, $"      - {EscapeYamlString(candidate)}");
            }

            AppendLine(sb, "    lazy: false");
        }
    }

    private static void RenderRuleProvidersSection(
        StringBuilder sb,
        IReadOnlyList<RuleProviderSpec> providers,
        string providerRootPath)
    {
        if (providers.Count == 0)
        {
            return;
        }

        // SECURITY INVARIANT: INV-NO-PRIV-DOWNLOADS
        // Both Remote and LocalFile rule providers are materialized by unprivileged Daemon into
        // Root's fixed directory and always projected as type: file with zero external url:.
        AppendLine(sb, "rule-providers:");
        foreach (var provider in providers)
        {
            var extension = GetRuleProviderExtension(provider.Format);
            var materializedPath = BuildMaterializedProviderPath(
                providerRootPath,
                RuleProviderSubdirectory,
                provider.Name.Value,
                extension);

            AppendLine(sb, $"  {EscapeYamlString(provider.Name.Value)}:");
            AppendLine(sb, "    type: file");
            AppendLine(sb, $"    behavior: {FormatRuleSetBehavior(provider.Behavior)}");
            AppendLine(sb, $"    format: {FormatRuleSetFormat(provider.Format)}");
            AppendLine(sb, $"    path: {EscapeYamlString(materializedPath)}");
        }
    }

    private static void RenderRulesSection(StringBuilder sb, IReadOnlyList<RoutingRule> rules)
    {
        if (rules.Count == 0)
        {
            AppendLine(sb, "rules: []");
            return;
        }

        AppendLine(sb, "rules:");
        foreach (var rule in rules)
        {
            var rendered = rule switch
            {
                LeafRoutingRule leaf => FormatLeafRule(leaf),
                CompoundRoutingRule compound =>
                    $"{FormatCompoundOperator(compound.Operator)},{FormatConditionList(compound.Conditions)},{compound.Target.Value}",
                _ => throw new InvalidOperationException($"Unsupported routing rule type '{rule.GetType().Name}'."),
            };

            AppendLine(sb, $"  - {EscapeYamlString(rendered)}");
        }
    }

    private static string FormatLeafRule(LeafRoutingRule leaf)
    {
        var keyword = FormatRuleKeyword(leaf.Kind);
        if (leaf.Kind == RuleKind.Match)
        {
            return $"{keyword},{leaf.Target.Value}";
        }

        return leaf.NoResolve
            ? $"{keyword},{leaf.Value},{leaf.Target.Value},no-resolve"
            : $"{keyword},{leaf.Value},{leaf.Target.Value}";
    }

    private static string FormatConditionList(IReadOnlyList<RuleCondition> conditions)
    {
        var sb = new StringBuilder(64);
        AppendConditionList(sb, conditions);
        return sb.ToString();
    }

    private static void AppendConditionList(StringBuilder sb, IReadOnlyList<RuleCondition> conditions)
    {
        sb.Append('(');
        for (var i = 0; i < conditions.Count; i++)
        {
            if (i > 0)
            {
                sb.Append(',');
            }

            AppendCondition(sb, conditions[i]);
        }

        sb.Append(')');
    }

    private static void AppendCondition(StringBuilder sb, RuleCondition condition)
    {
        switch (condition)
        {
            case LeafRuleCondition leaf:
                sb.Append('(');
                sb.Append(FormatRuleKeyword(leaf.Kind));
                sb.Append(',');
                sb.Append(leaf.Value);
                if (leaf.NoResolve)
                {
                    sb.Append(",no-resolve");
                }

                sb.Append(')');
                break;

            case CompoundRuleCondition compound:
                sb.Append('(');
                sb.Append(FormatCompoundOperator(compound.Operator));
                sb.Append(',');
                AppendConditionList(sb, compound.Conditions);
                sb.Append(')');
                break;

            default:
                throw new InvalidOperationException($"Unsupported rule condition type '{condition.GetType().Name}'.");
        }
    }

    private static void RenderStringList(StringBuilder sb, string indent, string key, IReadOnlyList<string> items)
    {
        if (items.Count == 0)
        {
            AppendLine(sb, $"{indent}{key}: []");
            return;
        }

        AppendLine(sb, $"{indent}{key}:");
        foreach (var item in items)
        {
            AppendLine(sb, $"{indent}  - {EscapeYamlString(item)}");
        }
    }

    private static void RenderCidrList(StringBuilder sb, string indent, string key, IReadOnlyList<NetworkCidr> items)
    {
        if (items.Count == 0)
        {
            AppendLine(sb, $"{indent}{key}: []");
            return;
        }

        AppendLine(sb, $"{indent}{key}:");
        foreach (var item in items)
        {
            AppendLine(sb, $"{indent}  - {EscapeYamlString(item.Value)}");
        }
    }

    private static string[] ExtractCidrValues(IReadOnlyList<NetworkCidr> cidrs)
    {
        if (cidrs.Count == 0)
        {
            return [];
        }

        var values = new string[cidrs.Count];
        for (var i = 0; i < cidrs.Count; i++)
        {
            values[i] = cidrs[i].Value;
        }

        return values;
    }

    private static bool TryNormalizeProviderRootPath(string? rawRoot, out string normalized, out string error)
    {
        normalized = string.Empty;

        if (string.IsNullOrWhiteSpace(rawRoot)
            || rawRoot.Trim().Length != rawRoot.Length
            || !rawRoot.StartsWith('/')
            || rawRoot.Contains('\\', StringComparison.Ordinal)
            || MihomoConfigVerifier.ContainsPathTraversal(rawRoot)
            || ContainsDisallowedChars(rawRoot))
        {
            error = "Materialized provider root path must be a safe absolute path without '..', backslashes, or control/Bidi characters.";
            return false;
        }

        var trimmed = rawRoot.TrimEnd('/');
        if (trimmed.Length == 0)
        {
            error = "Materialized provider root path must not be the filesystem root '/'.";
            return false;
        }

        normalized = trimmed;
        error = string.Empty;
        return true;
    }

    private static bool ContainsDisallowedChars(string value)
    {
        for (var i = 0; i < value.Length; i++)
        {
            if (Rune.DecodeFromUtf16(value.AsSpan(i), out var rune, out var used) != OperationStatus.Done)
            {
                return true;
            }

            if (Rune.IsControl(rune) || MihomoConfigVerifier.IsDisallowedFormatOrBidi(rune))
            {
                return true;
            }

            i += used - 1;
        }

        return false;
    }

    private static bool IsSafePathSegment(string value)
    {
        if (value.Length is 0 or > 64)
        {
            return false;
        }

        foreach (var ch in value)
        {
            if (!char.IsAsciiLetterOrDigit(ch) && ch is not ('-' or '_'))
            {
                return false;
            }
        }

        return true;
    }

    private static bool AllAsciiLettersOrDigits(string value)
    {
        foreach (var ch in value)
        {
            if (!char.IsAsciiLetterOrDigit(ch))
            {
                return false;
            }
        }

        return true;
    }

    private static string BuildSafeSlug(string providerName)
    {
        var sb = new StringBuilder(Math.Min(providerName.Length, MaxProviderSlugLength));
        var lastWasDash = false;

        foreach (var ch in providerName)
        {
            if (sb.Length >= MaxProviderSlugLength)
            {
                break;
            }

            if (char.IsAsciiLetterOrDigit(ch))
            {
                sb.Append(char.ToLowerInvariant(ch));
                lastWasDash = false;
            }
            else if (sb.Length > 0 && !lastWasDash)
            {
                sb.Append('-');
                lastWasDash = true;
            }
        }

        while (sb.Length > 0 && sb[^1] == '-')
        {
            sb.Length--;
        }

        return sb.Length > 0 ? sb.ToString() : "provider";
    }

    private static void AppendLine(StringBuilder sb, string line)
    {
        sb.Append(line);
        sb.Append('\n');
    }

    private static string FormatBool(bool value) => value ? "true" : "false";

    private static string FormatRoutingMode(RoutingMode mode) => mode switch
    {
        RoutingMode.Rule => "rule",
        RoutingMode.Global => "global",
        RoutingMode.Direct => "direct",
        _ => throw new ArgumentOutOfRangeException(nameof(mode), mode, "Unknown routing mode."),
    };

    private static string FormatLogLevel(EngineLogLevel level) => level switch
    {
        EngineLogLevel.Silent => "silent",
        EngineLogLevel.Error => "error",
        EngineLogLevel.Warning => "warning",
        EngineLogLevel.Info => "info",
        EngineLogLevel.Debug => "debug",
        _ => throw new ArgumentOutOfRangeException(nameof(level), level, "Unknown engine log level."),
    };

    private static string FormatTunnelStack(TunnelStack stack) => stack switch
    {
        TunnelStack.System => "system",
        TunnelStack.Userspace => "gvisor",
        TunnelStack.Hybrid => "mixed",
        _ => throw new ArgumentOutOfRangeException(nameof(stack), stack, "Unknown tunnel stack."),
    };

    private static string FormatDnsResolutionMode(DnsResolutionMode mode) => mode switch
    {
        DnsResolutionMode.SyntheticIp => "fake-ip",
        DnsResolutionMode.MappedHost => "redir-host",
        _ => throw new ArgumentOutOfRangeException(nameof(mode), mode, "Unknown DNS resolution mode."),
    };

    private static string FormatSniffProtocol(SniffProtocol protocol) => protocol switch
    {
        SniffProtocol.Http => "HTTP",
        SniffProtocol.Tls => "TLS",
        SniffProtocol.Quic => "QUIC",
        _ => throw new ArgumentOutOfRangeException(nameof(protocol), protocol, "Unknown sniffer protocol."),
    };

    private static string SecretFieldKeyFor(ExitProtocol protocol) => protocol switch
    {
        ExitProtocol.VMess or ExitProtocol.VLess or ExitProtocol.Tuic => "uuid",
        ExitProtocol.WireGuard => "private-key",
        _ => "password",
    };

    private static string FormatProxyGroupKind(ProxyGroupKind kind) => kind switch
    {
        ProxyGroupKind.Select => "select",
        ProxyGroupKind.UrlTest => "url-test",
        ProxyGroupKind.Fallback => "fallback",
        ProxyGroupKind.LoadBalance => "load-balance",
        _ => throw new ArgumentOutOfRangeException(nameof(kind), kind, "Unknown proxy group kind."),
    };

    private static string FormatRuleSetBehavior(RuleSetBehavior behavior) => behavior switch
    {
        RuleSetBehavior.Domain => "domain",
        RuleSetBehavior.IpCidr => "ipcidr",
        RuleSetBehavior.Classical => "classical",
        _ => throw new ArgumentOutOfRangeException(nameof(behavior), behavior, "Unknown rule set behavior."),
    };

    private static string FormatRuleSetFormat(RuleSetFormat format) => format switch
    {
        RuleSetFormat.Structured => "yaml",
        RuleSetFormat.PlainText => "text",
        _ => throw new ArgumentOutOfRangeException(nameof(format), format, "Unsupported rule set format."),
    };

    private static string GetRuleProviderExtension(RuleSetFormat format) => format switch
    {
        RuleSetFormat.Structured => "yaml",
        RuleSetFormat.PlainText => "txt",
        _ => throw new ArgumentOutOfRangeException(nameof(format), format, "Unsupported rule set format."),
    };

    private static string FormatCompoundOperator(RuleKind op) => op switch
    {
        RuleKind.And => "AND",
        RuleKind.Or => "OR",
        RuleKind.Not => "NOT",
        _ => throw new ArgumentOutOfRangeException(nameof(op), op, "Unknown compound rule operator."),
    };

    private static string FormatRuleKeyword(RuleKind kind) => kind switch
    {
        RuleKind.Domain => "DOMAIN",
        RuleKind.DomainSuffix => "DOMAIN-SUFFIX",
        RuleKind.DomainKeyword => "DOMAIN-KEYWORD",
        RuleKind.IpCidr => "IP-CIDR",
        RuleKind.IpCidr6 => "IP-CIDR6",
        RuleKind.GeoIp => "GEOIP",
        RuleKind.GeoSite => "GEOSITE",
        RuleKind.RuleSet => "RULE-SET",
        RuleKind.ProcessName => "PROCESS-NAME",
        RuleKind.Network => "NETWORK",
        RuleKind.DstPort => "DST-PORT",
        RuleKind.Match => "MATCH",
        _ => throw new ArgumentOutOfRangeException(nameof(kind), kind, "Unknown leaf rule kind."),
    };
}
