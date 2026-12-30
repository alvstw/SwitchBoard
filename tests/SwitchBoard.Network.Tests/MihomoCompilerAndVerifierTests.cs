using System.Diagnostics;
using System.Text;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Domain.Configuration;
using SwitchBoard.Network.Internal.Configuration;
using SwitchBoard.Network.Mihomo;

namespace SwitchBoard.Network.Tests;

public sealed class MihomoCompilerAndVerifierTests
{
    private static readonly DateTimeOffset BaseUtc = new(2026, 12, 12, 0, 0, 0, TimeSpan.Zero);

    private const string LocalMihomoBinaryPath = "/opt/homebrew/bin/mihomo";

    [Theory]
    [InlineData("external-controller: 0.0.0.0:9090")]
    [InlineData("  External-Controller: 127.0.0.1:9090")]
    [InlineData("external-controller-tls: 127.0.0.1:9443")]
    [InlineData("external-controller-unix: /tmp/evil.sock")]
    [InlineData("external-controller-pipe: pipe")]
    [InlineData("external-controller-cors:\n  allow-origins:\n    - '*'")]
    [InlineData("external-doh-server: 127.0.0.1:8443")]
    [InlineData("external-ui-url: https://example.com/ui.zip")]
    [InlineData("external-ui: ui")]
    [InlineData("external-ui-name: evil-ui")]
    [InlineData("secret: \"leaked-secret\"")]
    [InlineData("  \"SECRET\": \"leaked\"")]
    [InlineData("tproxy-port: 7893")]
    [InlineData("redir-port: 7892")]
    [InlineData("geox-url:\n  geoip: \"https://example.com/geoip.dat\"")]
    public void VerifyYaml_RejectsAllForbiddenControllerListenerAndGeodataKeys(string snippet)
    {
        var yaml = $"mixed-port: 7890\ngeo-auto-update: false\n{snippet}\n";
        var result = MihomoConfigVerifier.VerifyYaml(yaml);
        Assert.True(result.IsFailure);
        Assert.IsType<SecurityViolationError>(result.Error);
        Assert.Equal(ErrorCode.SecurityViolation, result.Error.Code);
    }

    [Fact]
    public void VerifyYaml_RejectsEveryDeclaredForbiddenKey()
    {
        Assert.True(MihomoConfigVerifier.ForbiddenKeys.Count >= 40);
        foreach (var forbiddenKey in MihomoConfigVerifier.ForbiddenKeys)
        {
            var yaml = $"mixed-port: 7890\ngeo-auto-update: false\n{forbiddenKey}: \"blocked\"\n";
            var result = MihomoConfigVerifier.VerifyYaml(yaml);
            Assert.True(result.IsFailure, $"Expected forbidden key '{forbiddenKey}' to be rejected.");
            Assert.IsType<SecurityViolationError>(result.Error);
        }

        foreach (var forbiddenTopLevel in MihomoProjectionWhitelist.ForbiddenTopLevelKeys)
        {
            var yaml = $"mixed-port: 7890\ngeo-auto-update: false\n{forbiddenTopLevel}:\n  certificate: \"/etc/passwd\"\n";
            var result = MihomoConfigVerifier.VerifyYaml(yaml);
            Assert.True(result.IsFailure, $"Expected top-level forbidden key '{forbiddenTopLevel}' to be rejected.");
            Assert.IsType<SecurityViolationError>(result.Error);
        }
    }

    [Theory]
    [InlineData("tun:\n  enable: true\n  auto-route: false")]
    [InlineData("tun:\n  enable: true\n  auto-route: false\n  dns-mode: normal")]
    [InlineData("tun:\n  enable: true\n  auto-route: true\n  dns-mode: disabled")]
    [InlineData("tun:\n  enable: true\n  auto-route: true\n  dns-mode: disabled\n  route-address:\n    - \"0.0.0.0/0\"")]
    [InlineData("tun:\n  enable: true\n  auto-route: true\n  dns-mode: disabled\n  route-address:\n    - \"0.0.0.0/8\"")]
    [InlineData("tun:\n  enable: true\n  auto-route: true\n  dns-mode: disabled\n  route-address:\n    - \"::/0\"")]
    [InlineData("tun:\n  enable: true\n  auto-route: false\n  dns-mode: disabled\n  route-address:\n    - \"1.0.0.0/9\"")]
    [InlineData("tun:\n  enable: false\n  auto-route: true\n  dns-mode: disabled\n  route-address:\n    - \"1.0.0.0/9\"")]
    [InlineData("tun:\n  enable: true\n  auto-route: false\n  auto-redirect: false\n  dns-mode: disabled")]
    [InlineData("tun:\n  enable: true\n  auto-route: false\n  sendmsgx: true\n  dns-mode: disabled")]
    [InlineData("allow-lan: false\nbind-address: \"*\"")]
    [InlineData("bind-address: \"0.0.0.0\"")]
    [InlineData("Mixed-Port: 7891")]
    [InlineData("proxies:\n  - name: \"p\"\n    type: trojan\n    server: \"203.0.113.1\"\n    port: 443\n    private-key: \"/etc/passwd\"")]
    [InlineData("proxies:\n  - name: \"p\"\n    type: vmess\n    server: \"203.0.113.1\"\n    port: 443\n    private-key: \"/etc/passwd\"")]
    [InlineData("proxies:\n  - name: \"p\"\n    type: vless\n    server: \"203.0.113.1\"\n    port: 443\n    private-key: \"/etc/passwd\"")]
    [InlineData("proxies:\n  - name: \"p\"\n    type: tuic\n    server: \"203.0.113.1\"\n    port: 443\n    private-key: \"/etc/passwd\"")]
    [InlineData("proxies:\n  - name: \"p\"\n    type: socks5\n    server: \"203.0.113.1\"\n    port: 1080\n    private-key: \"/etc/passwd\"")]
    [InlineData("proxies:\n  - name: \"p\"\n    type: http\n    server: \"203.0.113.1\"\n    port: 8443\n    private-key: \"/etc/passwd\"")]
    [InlineData("proxies:\n  - name: \"p\"\n    type: trojan\n    server: \"203.0.113.1\"\n    port: 443\n    pre-shared-key: \"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\"")]
    [InlineData("proxies:\n  - name: \"p\"\n    type: ss\n    server: \"203.0.113.1\"\n    port: 8388\n    pre-shared-key: \"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\"")]
    [InlineData("proxies:\n  - name: \"p\"\n    type: trojan\n    server: \"203.0.113.1\"\n    port: 443\n    certificate: \"/etc/passwd\"")]
    [InlineData("proxies:\n  - name: \"p\"\n    type: ssh\n    server: \"203.0.113.1\"\n    port: 22")]
    [InlineData("external-controller-routing-mark: 1")]
    [InlineData("ntp:\n  enable: true")]
    public void VerifyYaml_RejectsHostileSemanticAndProtocolBypasses(string snippet)
    {
        var yaml = $"mixed-port: 7890\ngeo-auto-update: false\n{snippet}\n";
        var result = MihomoConfigVerifier.VerifyYaml(yaml);
        Assert.True(result.IsFailure, $"Expected semantic bypass to be rejected:\n{snippet}");
        Assert.IsType<SecurityViolationError>(result.Error);
    }

    [Fact]
    public void VerifyYaml_EnforcesGuardTunnelModePolicyOnFarSide()
    {
        var policy = new MihomoVerificationPolicy(ExpectedGuardMode: GuardMode.GuardTunnel);

        var autoRouteEnabled = """
            mixed-port: 7890
            allow-lan: false
            bind-address: "127.0.0.1"
            geo-auto-update: false
            tun:
              enable: true
              stack: gvisor
              auto-route: true
              dns-mode: disabled
              route-address:
                - "1.0.0.0/9"
            """;
        Assert.IsType<SecurityViolationError>(MihomoConfigVerifier.VerifyYaml(autoRouteEnabled, policy).Error);

        var missingTun = """
            mixed-port: 7890
            allow-lan: false
            bind-address: "127.0.0.1"
            geo-auto-update: false
            """;
        Assert.IsType<SecurityViolationError>(MihomoConfigVerifier.VerifyYaml(missingTun, policy).Error);

        var disabledTun = """
            mixed-port: 7890
            allow-lan: false
            bind-address: "127.0.0.1"
            geo-auto-update: false
            tun:
              enable: false
              auto-route: false
              dns-mode: disabled
            """;
        Assert.IsType<SecurityViolationError>(MihomoConfigVerifier.VerifyYaml(disabledTun, policy).Error);

        var validGuardTunnel = """
            mixed-port: 7890
            allow-lan: false
            bind-address: "127.0.0.1"
            geo-auto-update: false
            tun:
              enable: true
              stack: gvisor
              auto-route: false
              dns-mode: disabled
            """;
        Assert.True(MihomoConfigVerifier.VerifyYaml(validGuardTunnel, policy).IsSuccess);
    }

    [Fact]
    public void Whitelist_ForbiddenKeysAreDisjointFromAllowedSchemasAndPerProtocolKeysMatchUnion()
    {
        var allAllowedKeys = MihomoProjectionWhitelist.StaticSchemas.Values
            .SelectMany(static schema => schema.Keys)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        foreach (var forbidden in MihomoProjectionWhitelist.ForbiddenKeys)
        {
            Assert.DoesNotContain(forbidden, allAllowedKeys);
        }

        var protocolUnion = MihomoProjectionWhitelist.ProxyAllowedKeysByType.Values
            .SelectMany(static keys => keys)
            .ToHashSet(StringComparer.Ordinal);
        Assert.Equal(
            MihomoProjectionWhitelist.ProxyItemSchema.Keys.Order(StringComparer.Ordinal),
            protocolUnion.Order(StringComparer.Ordinal));

        // private-key and pre-shared-key are allowed exclusively on wireguard.
        foreach (var (protocol, allowedKeys) in MihomoProjectionWhitelist.ProxyAllowedKeysByType)
        {
            IReadOnlySet<string> keySet = allowedKeys;
            if (protocol == "wireguard")
            {
                Assert.Contains("private-key", keySet);
                Assert.Contains("pre-shared-key", keySet);
            }
            else
            {
                Assert.DoesNotContain("private-key", keySet);
                Assert.DoesNotContain("pre-shared-key", keySet);
            }
        }
    }

    [Fact]
    public void Whitelist_HasStrictOneToOneParityWithCompilerProjection()
    {
        var clock = new FixedTimeProvider(BaseUtc);
        var compiler = new MihomoConfigCompiler();
        var passwordSecret = SecretReference.New(clock);
        var uuidSecret = SecretReference.New(clock);
        var wgSecret = SecretReference.New(clock);
        var providerSecret = SecretReference.New(clock);
        var secrets = new Dictionary<SecretReference, string>
        {
            [passwordSecret] = ExitSecretEnvelopeCodec.Encode(ExitSecretMaterial.Create(ExitProtocol.Shadowsocks, "synthetic-parity-secret").Value),
            [uuidSecret] = ExitSecretEnvelopeCodec.Encode(ExitSecretMaterial.Create(ExitProtocol.VMess, "synthetic-parity-secret").Value),
            [wgSecret] = ExitSecretEnvelopeCodec.Encode(ExitSecretMaterial.Create(ExitProtocol.WireGuard, "synthetic-wg-private-key==", "synthetic-wg-psk==").Value),
            [providerSecret] = "https://example.com/sub.yaml",
        };

        var basic = BasicEngineSettings.Create(
            ProxyPort.Create(7890).Value,
            ListenPort.Create(7891).Value,
            ListenPort.Create(7892).Value,
            allowLan: false,
            BindHost.Loopback,
            NetworkInterfaceName.Create("en0").Value,
            RoutingMode.Rule,
            ipv6: true,
            EngineLogLevel.Info,
            unifiedDelay: true,
            tcpConcurrent: true,
            keepAliveIntervalSeconds: 30,
            geodataMode: false).Value;

        var trafficOff = TrafficSettings.Create(
            TrafficMode.Tun,
            GuardMode.Off,
            GuardFaultPolicy.HoldUntilUnseal,
            TimeSpan.FromSeconds(30),
            blockIpv6WhenEngineIpv6Disabled: true).Value;

        var dns = DnsSettings.Create(
            enable: true,
            LoopbackListenEndpoint.Default,
            ipv6: true,
            DnsResolutionMode.SyntheticIp,
            GuardRoutePolicy.DefaultSyntheticIpPool,
            fallbackFilter: DnsFallbackFilterSettings.Create(
                geoIp: true,
                geoIpCode: "CN",
                geoSite: ["cn"],
                ipCidr: [NetworkCidr.Create("198.51.100.0/24").Value],
                domain: ["example.com"]).Value).Value;

        var sniffer = SnifferSettings.Create(
            enable: true,
            forceDnsMapping: true,
            parsePureIp: true,
            overrideDestination: true,
            protocols: new Dictionary<SniffProtocol, ProtocolSniffRule>
            {
                [SniffProtocol.Http] = ProtocolSniffRule.Create(["80"], overrideDestination: true).Value,
                [SniffProtocol.Tls] = ProtocolSniffRule.Create(["443"], overrideDestination: false).Value,
                [SniffProtocol.Quic] = ProtocolSniffRule.Create(["443"], overrideDestination: true).Value,
            },
            skipDomains: ["skip.example.com"],
            forceDomains: ["force.example.com"]).Value;

        ExitSpec[] exits =
        [
            BuildExit(clock, "SS", ExitProtocol.Shadowsocks, "203.0.113.1", 8388,
                ShadowsocksExitOptions.Create("aes-256-gcm", udp: true, plugin: "obfs", pluginMode: "tls", pluginHost: "cdn.example.com").Value, passwordSecret),
            BuildExit(clock, "Trojan-WS", ExitProtocol.Trojan, "203.0.113.2", 443,
                TrojanExitOptions.Create(sni: "trojan.example.com", alpn: ["h2"], network: "ws", wsPath: "/ws", wsHost: "trojan.example.com").Value, passwordSecret),
            BuildExit(clock, "Trojan-GRPC", ExitProtocol.Trojan, "203.0.113.12", 443,
                TrojanExitOptions.Create(sni: "trojan-g.example.com", alpn: ["h2"], network: "grpc", grpcServiceName: "svc").Value, passwordSecret),
            BuildExit(clock, "VMess-WS", ExitProtocol.VMess, "203.0.113.3", 443,
                VMessExitOptions.Create(cipher: "auto", alterId: 0, tls: true, serverName: "vmess.example.com", network: "ws", wsPath: "/v", wsHost: "vmess.example.com").Value, uuidSecret),
            BuildExit(clock, "VMess-GRPC", ExitProtocol.VMess, "203.0.113.13", 443,
                VMessExitOptions.Create(cipher: "auto", alterId: 0, tls: true, serverName: "vmess-g.example.com", network: "grpc", grpcServiceName: "grpc-svc").Value, uuidSecret),
            BuildExit(clock, "VLess-WS", ExitProtocol.VLess, "203.0.113.4", 443,
                VLessExitOptions.Create(flow: "xtls-rprx-vision", serverName: "vless.example.com", network: "ws", wsPath: "/vl", wsHost: "vless.example.com", clientFingerprint: "chrome", realityPublicKey: "pubKey123", realityShortId: "deadbeef").Value, uuidSecret),
            BuildExit(clock, "VLess-GRPC", ExitProtocol.VLess, "203.0.113.14", 443,
                VLessExitOptions.Create(flow: "xtls-rprx-vision", serverName: "vless-g.example.com", network: "grpc", grpcServiceName: "vl-svc", clientFingerprint: "chrome", realityPublicKey: "pubKey123", realityShortId: "deadbeef").Value, uuidSecret),
            BuildExit(clock, "Hy2", ExitProtocol.Hysteria2, "203.0.113.5", 443,
                Hysteria2ExitOptions.Create(sni: "hy2.example.com", alpn: ["h3"], obfs: "salamander", up: "50 Mbps", down: "100 Mbps").Value, passwordSecret),
            BuildExit(clock, "WG", ExitProtocol.WireGuard, "203.0.113.6", 51820,
                WireGuardExitOptions.Create(
                    ip: "10.0.0.2",
                    publicKey: "wgPubKey==",
                    ipv6: "fd00::2",
                    mtu: 1420,
                    reserved: [1, 2, 3],
                    udp: true,
                    persistentKeepalive: 25,
                    remoteDnsResolve: true,
                    dns: ["1.1.1.1"],
                    allowedIps: [NetworkCidr.Create("0.0.0.0/0").Value]).Value, wgSecret),
            BuildExit(clock, "Socks5", ExitProtocol.Socks5, "203.0.113.7", 1080,
                Socks5ExitOptions.Create(username: "alice", tls: true).Value, passwordSecret),
            BuildExit(clock, "Http", ExitProtocol.Http, "203.0.113.8", 8443,
                HttpExitOptions.Create(username: "bob", tls: true, sni: "http.example.com").Value, passwordSecret),
            BuildExit(clock, "Tuic", ExitProtocol.Tuic, "203.0.113.9", 443,
                TuicExitOptions.Create(sni: "tuic.example.com", alpn: ["h3"], congestionController: "bbr", udpRelayMode: "native", reduceRtt: true).Value, uuidSecret),
        ];

        var proxyProvider = ProxyProviderSpec.Create(
            EntityId.NewGuidV7(clock),
            ProviderName.Create("Sub").Value,
            ProviderSourceKind.Remote,
            remoteUrlSecretRef: providerSecret,
            healthCheckUrl: GuardRoutePolicy.DefaultHealthCheckUrl,
            healthCheckIntervalSeconds: 300).Value;
        var ruleProvider = RuleProviderSpec.Create(
            EntityId.NewGuidV7(clock),
            ProviderName.Create("Rules").Value,
            ProviderSourceKind.LocalFile,
            RuleSetBehavior.Domain,
            RuleSetFormat.Structured,
            localFilePath: SafeRelativeFilePath.Create("rules/local.yaml").Value).Value;
        var lbGroup = ProxyGroupSpec.Create(
            EntityId.NewGuidV7(clock),
            GroupName.Create("LB").Value,
            ProxyGroupKind.LoadBalance,
            proxies: [exits[0].Name, ProxyName.Direct],
            useProviders: [proxyProvider.Name],
            healthCheckUrl: GuardRoutePolicy.DefaultHealthCheckUrl,
            healthCheckIntervalSeconds: 300,
            healthCheckTimeoutMs: 5000,
            lazy: true,
            loadBalanceStrategy: "round-robin").Value;
        RoutingRule[] rules =
        [
            LeafRoutingRule.Create(RuleKind.RuleSet, ruleProvider.Name.Value, lbGroup.Name.ToProxyName()).Value,
            LeafRoutingRule.CreateMatch(ProxyName.Direct).Value,
        ];

        var config = CreateConfig(
            clock,
            traffic: trafficOff,
            basic: basic,
            dns: dns,
            sniffer: sniffer,
            exits: exits,
            proxyProviders: [proxyProvider],
            proxyGroups: [lbGroup],
            ruleProviders: [ruleProvider],
            rules: rules);

        var compiled = compiler.Compile(config, secrets);
        Assert.True(compiled.IsSuccess);
        Assert.DoesNotContain("auto-redirect:", compiled.Value.Payload, StringComparison.Ordinal);

        var observedBySchema = CollectEmittedSchemaKeys(compiled.Value.Payload, out var observedByProxyType);

        foreach (var (schemaId, schema) in MihomoProjectionWhitelist.StaticSchemas)
        {
            Assert.True(observedBySchema.TryGetValue(schemaId, out var observedKeys), $"Schema '{schemaId}' was never emitted.");
            Assert.Equal(
                schema.Keys.Order(StringComparer.Ordinal),
                observedKeys.Order(StringComparer.Ordinal));
        }

        foreach (var (proxyType, allowedKeys) in MihomoProjectionWhitelist.ProxyAllowedKeysByType)
        {
            Assert.True(observedByProxyType.TryGetValue(proxyType, out var observedKeys), $"Proxy type '{proxyType}' was never emitted.");
            Assert.Equal(
                allowedKeys.Order(StringComparer.Ordinal),
                observedKeys.Order(StringComparer.Ordinal));
        }
    }

    [Fact]
    public void PublishedEngineProjectionGuide_TracksEveryWhitelistedAndForbiddenParameter()
    {
        var guidePath = Path.Combine(FindRepositoryRoot(), "guides", "engine-projection.md");
        Assert.True(File.Exists(guidePath), $"Expected published projection guide at '{guidePath}'.");
        var content = File.ReadAllText(guidePath);
        Assert.DoesNotContain("AGENTS.md", content, StringComparison.OrdinalIgnoreCase);

        foreach (var forbidden in MihomoProjectionWhitelist.ForbiddenKeys)
        {
            Assert.Contains($"`{forbidden}`", content, StringComparison.Ordinal);
        }

        foreach (var forbiddenTop in MihomoProjectionWhitelist.ForbiddenTopLevelKeys)
        {
            Assert.Contains($"`{forbiddenTop}`", content, StringComparison.Ordinal);
        }

        foreach (var schema in MihomoProjectionWhitelist.StaticSchemas.Values)
        {
            foreach (var key in schema.Keys)
            {
                Assert.Contains($"`{key}`", content, StringComparison.Ordinal);
            }
        }
    }

    [Theory]
    [InlineData("mixed-port: 7890\ngeo-auto-update: true\n")]
    [InlineData("mixed-port: 7890\ngeo-auto-update: yes\n")]
    [InlineData("mixed-port: 7890\ngeo-auto-update: \"false\"\n")]
    [InlineData("mixed-port: 7890\n")]
    [InlineData("mixed-port: 7890\ngeox-url:\n  geoip: \"https://example.com/geoip.dat\"\n")]
    public void VerifyYaml_EnforcesMandatoryUnprivilegedGeodataPolicy(string yaml)
    {
        var result = MihomoConfigVerifier.VerifyYaml(yaml);
        Assert.True(result.IsFailure);
        Assert.IsType<SecurityViolationError>(result.Error);
    }

    [Theory]
    [InlineData("proxies:\n  - &anchor\n    name: \"a\"")]
    [InlineData("proxies:\n  - *alias")]
    [InlineData("tun:\n  <<: *base")]
    public void VerifyYaml_RejectsAnchorsAliasesAndMergeKeys(string snippet)
    {
        var yaml = $"mixed-port: 7890\ngeo-auto-update: false\n{snippet}\n";
        var result = MihomoConfigVerifier.VerifyYaml(yaml);
        Assert.True(result.IsFailure);
        Assert.IsType<SecurityViolationError>(result.Error);
    }

    [Theory]
    [InlineData("tun: {enable: false}")]
    [InlineData("rules: [\"MATCH,DIRECT\"]")]
    [InlineData("proxies: [{name: \"a\", type: \"trojan\"}]")]
    [InlineData("mixed-port: []")]
    [InlineData("proxies:\n  - name: \"evil\\\\\" , external-controller: \"0.0.0.0:9090\"")]
    [InlineData("proxies:\n  - name: \"evil\\\\\" {external-controller: \"1\"}")]
    [InlineData("proxies:\n  - name: \"evil\\\\\" &anchor")]
    [InlineData("\"\\u0065xternal-controller\": \"0.0.0.0:9090\"")]
    [InlineData("mixed-port: 7891")]
    [InlineData("MIXED-PORT: 7891")]
    [InlineData("tun:\n  enable: true\n  ENABLE: false")]
    [InlineData("unknown-top-level: true")]
    [InlineData("tun:\n  enable: true\n  unknown-tun-field: 1")]
    [InlineData("---\nmixed-port: 7890")]
    [InlineData("...")]
    [InlineData("%YAML 1.2")]
    [InlineData("%TAG !e! tag:example.com,2000:app/")]
    [InlineData("proxies:\n  - name: !!str \"a\"")]
    [InlineData("tun:\n  stack: |\n    gvisor")]
    [InlineData("tun:\n  stack: >\n    gvisor")]
    [InlineData("? external-controller\n: \"0.0.0.0:9090\"")]
    [InlineData("\tmixed-port: 7891")]
    [InlineData("dns:\n  listen: \"0.0.0.0:53\"")]
    [InlineData("dns:\n  listen: \"198.51.100.10:53\"")]
    public void VerifyYaml_RejectsHostileYamlSmugglingVectors(string snippet)
    {
        var yaml = $"mixed-port: 7890\ngeo-auto-update: false\n{snippet}\n";
        var result = MihomoConfigVerifier.VerifyYaml(yaml);
        Assert.True(result.IsFailure);
        Assert.IsType<SecurityViolationError>(result.Error);
    }

    [Theory]
    [InlineData("proxy-providers:\n  \"sub\":\n    type: http\n    url: \"https://example.com/sub.yaml\"")]
    [InlineData("proxy-providers:\n  \"sub\":\n    type: file\n    url: \"https://example.com/sub.yaml\"\n    path: \"/Library/Application Support/SwitchBoard/engine/providers/proxy/sub-0123456789ab.yaml\"")]
    [InlineData("proxy-providers:\n  \"sub\":\n    type: file\n    path: \"/tmp/sub.yaml\"")]
    [InlineData("proxy-providers:\n  \"sub\":\n    type: file\n    path: \"/Library/Application Support/SwitchBoard/engine/providers/../escape.yaml\"")]
    [InlineData("proxy-providers:\n  \"sub\":\n    type: file\n    path: \"/Library/Application Support/SwitchBoard/engine/providers/\\u002e\\u002e/escape.yaml\"")]
    [InlineData("proxy-providers:\n  \"sub\":\n    type: file")]
    [InlineData("rule-providers:\n  \"ads\":\n    type: http\n    behavior: domain\n    format: yaml")]
    [InlineData("rule-providers:\n  \"ads\":\n    type: file\n    behavior: domain\n    format: yaml\n    path: \"/etc/passwd\"")]
    [InlineData("proxies:\n  - name: \"e1\"\n    type: trojan\n    ws-opts:\n      path: \"/ws/../etc\"")]
    public void VerifyYaml_EnforcesMaterializedProviderRootAndRejectsTraversal(string snippet)
    {
        var yaml = $"mixed-port: 7890\ngeo-auto-update: false\n{snippet}\n";
        var result = MihomoConfigVerifier.VerifyYaml(yaml);
        Assert.True(result.IsFailure);
        Assert.IsType<SecurityViolationError>(result.Error);
    }

    [Fact]
    public void VerifyYaml_RejectsOversizedControlBidiTabAndInvalidUtf8Payloads()
    {
        var oversized = new byte[NetworkLimits.MaxCompiledConfigBytes + 1];
        Array.Fill(oversized, (byte)'a');
        Assert.IsType<SecurityViolationError>(MihomoConfigVerifier.VerifyYaml(oversized).Error);

        Assert.IsType<SecurityViolationError>(MihomoConfigVerifier.VerifyYaml("mixed-port: 7890\ngeo-auto-update: false\0").Error);
        Assert.IsType<SecurityViolationError>(MihomoConfigVerifier.VerifyYaml("mixed-port: 7890\ngeo-auto-update: false\u202E").Error);
        Assert.IsType<SecurityViolationError>(MihomoConfigVerifier.VerifyYaml("mixed-port: 7890\ngeo-auto-update: false\t").Error);
        Assert.IsType<SecurityViolationError>(MihomoConfigVerifier.VerifyYaml([0xFF, 0xFE, (byte)':']).Error);
    }

    [Fact]
    public void VerifyProviderPayload_EnforcesClosedWhitelistAndFormatRulesForProxyAndRuleProviders()
    {
        const string validProxyProvider = """
            proxies:
              - name: "Edge-Socks"
                type: socks5
                server: "203.0.113.10"
                port: 1080
              - name: "Edge-WG"
                type: wireguard
                server: "203.0.113.11"
                port: 51820
                ip: "10.0.0.2"
                public-key: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
                private-key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
                udp: true
            """;
        Assert.True(MihomoConfigVerifier.VerifyProviderPayload("proxy", "sub.yaml", Encoding.UTF8.GetBytes(validProxyProvider)).IsSuccess);
        Assert.True(MihomoConfigVerifier.VerifyProviderPayload("rule", "rules.yaml", "payload:\n  - \"example.com\"\n"u8).IsSuccess);
        Assert.True(MihomoConfigVerifier.VerifyProviderPayload("rule", "rules.txt", "example.com\nexample.org\n"u8).IsSuccess);
        // Binary .mrs rule providers are suspended under ADR-017 2A even with valid Zstd magic.
        Assert.IsType<SecurityViolationError>(MihomoConfigVerifier.VerifyProviderPayload("rule", "rules.mrs", [0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x01]).Error);

        string[] hostileProxyPayloads =
        [
            "proxies:\n  - name: \"p\"\n    type: trojan\n    server: \"203.0.113.1\"\n    port: 443\n    private-key: \"/etc/passwd\"\n",
            "proxies:\n  - name: \"p\"\n    type: trojan\n    server: \"203.0.113.1\"\n    port: 443\n    certificate: \"/etc/passwd\"\n",
            "proxies:\n  - name: \"p\"\n    type: ssh\n    server: \"203.0.113.1\"\n    port: 22\n",
            "external-controller: \"0.0.0.0:9090\"\nproxies:\n  - name: \"p\"\n    type: socks5\n    server: \"203.0.113.1\"\n    port: 1080\n",
            "proxies:\n  - {name: \"p\", type: socks5, server: \"203.0.113.1\", port: 1080}\n",
            "proxies:\n  - &a\n    name: \"p\"\n    type: socks5\n    server: \"203.0.113.1\"\n    port: 1080\n",
            "c3M6Ly9hZXMtMjU2LWdjbTpwYXNzQDE5OC41MS4xMDAuMTo4Mzg4Cg==",
            "proxies:\n  - name: \"p\"\n    server: \"203.0.113.1\"\n",
        ];
        foreach (var hostile in hostileProxyPayloads)
        {
            Assert.IsType<SecurityViolationError>(
                MihomoConfigVerifier.VerifyProviderPayload("proxy", "sub.yaml", Encoding.UTF8.GetBytes(hostile)).Error);
        }

        Assert.IsType<InvalidValueError>(MihomoConfigVerifier.VerifyProviderPayload("proxy", "sub.txt", "example.com\n"u8).Error);
        Assert.IsType<InvalidValueError>(MihomoConfigVerifier.VerifyProviderPayload("rule", "rules.json", "{}"u8).Error);
        Assert.IsType<SecurityViolationError>(MihomoConfigVerifier.VerifyProviderPayload("rule", "rules.yaml", "external-controller: 127.0.0.1:9090\n"u8).Error);
        Assert.IsType<SecurityViolationError>(MihomoConfigVerifier.VerifyProviderPayload("rule", "rules.txt", Encoding.UTF8.GetBytes("example.com\u202E\n")).Error);
        Assert.IsType<SecurityViolationError>(MihomoConfigVerifier.VerifyProviderPayload("rule", "rules.mrs", "MRS\x01not-zstd"u8).Error);
    }

    [Fact]
    public void Compiler_GuardTunnelStrategy2_CompilesDeterministicVerifiedYamlAndRedactsToString()
    {
        var clock = new FixedTimeProvider(BaseUtc);
        var compiler = new MihomoConfigCompiler(new MihomoConfigVerifier());
        var secretRef = SecretReference.New(clock);
        const string secretMaterial = "test-only-synthetic-secret-token";

        var trojanOpts = TrojanExitOptions.Create(
            sni: "example.com",
            alpn: ["h2"],
            network: "ws",
            wsPath: "/ws",
            wsHost: "example.com").Value;
        var exit = BuildExit(clock, "Sample-Exit", ExitProtocol.Trojan, "203.0.113.10", 443, trojanOpts, secretRef);
        var group = ProxyGroupSpec.Create(
            EntityId.NewGuidV7(clock),
            GroupName.Create("Proxy").Value,
            ProxyGroupKind.Select,
            proxies: [exit.Name, ProxyName.Direct]).Value;
        RoutingRule[] rules =
        [
            CompoundRoutingRule.Create(
                RuleKind.And,
                [
                    LeafRuleCondition.Create(RuleKind.DomainSuffix, "example.com").Value,
                    LeafRuleCondition.Create(RuleKind.DstPort, "443").Value,
                ],
                group.Name.ToProxyName()).Value,
            LeafRoutingRule.Create(RuleKind.GeoIp, "CN", ProxyName.Direct).Value,
            LeafRoutingRule.CreateMatch(ProxyName.Direct).Value,
        ];

        var config = CreateConfig(clock, exits: [exit], proxyGroups: [group], rules: rules);
        var secrets = new Dictionary<SecretReference, string>
        {
            [secretRef] = ExitSecretEnvelopeCodec.Encode(ExitSecretMaterial.Create(ExitProtocol.Trojan, secretMaterial).Value),
        };

        var compiled1 = compiler.Compile(config, secrets);
        var compiled2 = compiler.Compile(config, secrets);

        Assert.True(compiled1.IsSuccess);
        Assert.True(compiled2.IsSuccess);
        Assert.Equal(compiled1.Value.Payload, compiled2.Value.Payload);
        Assert.Equal(compiled1.Value.PayloadSha256Hex, compiled2.Value.PayloadSha256Hex);
        Assert.Equal("198.18.0.2", compiled1.Value.SessionDnsTarget);
        Assert.True(compiled1.Value.RequiresProcessRestart);

        var yaml = compiled1.Value.Payload;
        Assert.Contains("mixed-port: 7890", yaml, StringComparison.Ordinal);
        Assert.Contains("  store-fake-ip: true", yaml, StringComparison.Ordinal);
        Assert.Contains("  stack: gvisor", yaml, StringComparison.Ordinal);
        Assert.Contains("  enhanced-mode: fake-ip", yaml, StringComparison.Ordinal);
        Assert.Contains("  fake-ip-range: \"198.18.0.1/16\"", yaml, StringComparison.Ordinal);
        Assert.Contains("  auto-route: false", yaml, StringComparison.Ordinal);
        Assert.Contains("  dns-mode: disabled", yaml, StringComparison.Ordinal);
        Assert.Contains("geo-auto-update: false", yaml, StringComparison.Ordinal);
        Assert.DoesNotContain("route-address:", yaml, StringComparison.Ordinal);
        Assert.DoesNotContain("route-exclude-address:", yaml, StringComparison.Ordinal);
        Assert.Contains(secretMaterial, yaml, StringComparison.Ordinal);
        Assert.Contains("\"AND,((DOMAIN-SUFFIX,example.com),(DST-PORT,443)),Proxy\"", yaml, StringComparison.Ordinal);

        Assert.Equal(
            GuardRoutePolicy.DefaultEngineIpv4Routes.Select(static c => c.Value),
            compiled1.Value.EngineTunnelRoutes);
        string[] expectedGuardRoutes =
        [
            .. GuardRoutePolicy.GuardIpv4Routes.Select(static c => c.Value),
            .. GuardRoutePolicy.GuardIpv6Routes.Select(static c => c.Value),
        ];
        Assert.Equal(expectedGuardRoutes, compiled1.Value.GuardTunnelRoutes);
        GeodataKind[] expectedGeodata = [GeodataKind.CountryMmdb];
        Assert.Equal(expectedGeodata, compiled1.Value.RequiredGeodataKinds.Order());

        // SECURITY INVARIANT: INV-SECRETS-ISOLATED
        var redacted = compiled1.Value.ToString();
        Assert.Contains(compiled1.Value.PayloadSha256Hex, redacted, StringComparison.Ordinal);
        Assert.DoesNotContain(secretMaterial, redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("password:", redacted, StringComparison.Ordinal);

        // IPv6 guard routes omitted when both Basic.Ipv6 and BlockIpv6WhenEngineIpv6Disabled are false.
        var ipv4OnlyTraffic = TrafficSettings.Create(
            TrafficMode.Tun,
            GuardMode.GuardTunnel,
            GuardFaultPolicy.HoldUntilUnseal,
            TimeSpan.FromSeconds(30),
            blockIpv6WhenEngineIpv6Disabled: false).Value;
        var ipv4OnlyConfig = CreateConfig(clock, traffic: ipv4OnlyTraffic, exits: [exit], proxyGroups: [group], rules: rules);
        var ipv4OnlyCompiled = compiler.Compile(ipv4OnlyConfig, secrets, previous: config);
        Assert.True(ipv4OnlyCompiled.IsSuccess);
        Assert.Equal(
            GuardRoutePolicy.GuardIpv4Routes.Select(static c => c.Value),
            ipv4OnlyCompiled.Value.GuardTunnelRoutes);
        Assert.True(ipv4OnlyCompiled.Value.RequiresProcessRestart);

        Assert.True(MihomoConfigVerifier.VerifyYaml(Encoding.UTF8.GetBytes(yaml)).IsSuccess);
    }

    [Fact]
    public void Compiler_GuardModeOff_ProjectsAutoRouteAndRoutesConditionally()
    {
        var clock = new FixedTimeProvider(BaseUtc);
        var compiler = new MihomoConfigCompiler(new MihomoConfigVerifier());
        var guardOffTraffic = TrafficSettings.Create(
            TrafficMode.Tun,
            GuardMode.Off,
            GuardFaultPolicy.HoldUntilUnseal,
            TimeSpan.FromSeconds(30),
            blockIpv6WhenEngineIpv6Disabled: true).Value;

        var autoRouteOn = CreateConfig(
            clock,
            traffic: guardOffTraffic,
            tunnel: TunnelSettings.Create(
                enable: true,
                TunnelStack.Hybrid,
                autoRoute: true,
                autoRedirect: false,
                autoDetectInterface: true,
                strictRoute: false,
                mtu: 1500).Value);
        var onResult = compiler.Compile(autoRouteOn, new Dictionary<SecretReference, string>());
        Assert.True(onResult.IsSuccess);
        Assert.Empty(onResult.Value.GuardTunnelRoutes);
        Assert.Contains("  stack: mixed", onResult.Value.Payload, StringComparison.Ordinal);
        Assert.Contains("  auto-route: true", onResult.Value.Payload, StringComparison.Ordinal);
        Assert.Contains("  dns-mode: disabled", onResult.Value.Payload, StringComparison.Ordinal);
        Assert.Contains("  route-address:", onResult.Value.Payload, StringComparison.Ordinal);
        Assert.Contains("  route-exclude-address:", onResult.Value.Payload, StringComparison.Ordinal);
        Assert.True(MihomoConfigVerifier.VerifyYaml(onResult.Value.Payload).IsSuccess);

        var autoRouteOff = CreateConfig(
            clock,
            traffic: guardOffTraffic,
            tunnel: TunnelSettings.Create(
                enable: true,
                TunnelStack.System,
                autoRoute: false,
                autoRedirect: false,
                autoDetectInterface: true,
                strictRoute: false,
                mtu: 1500).Value);
        var offResult = compiler.Compile(autoRouteOff, new Dictionary<SecretReference, string>());
        Assert.True(offResult.IsSuccess);
        Assert.Empty(offResult.Value.GuardTunnelRoutes);
        Assert.Contains("  stack: system", offResult.Value.Payload, StringComparison.Ordinal);
        Assert.Contains("  auto-route: false", offResult.Value.Payload, StringComparison.Ordinal);
        Assert.Contains("  dns-mode: disabled", offResult.Value.Payload, StringComparison.Ordinal);
        Assert.DoesNotContain("route-address:", offResult.Value.Payload, StringComparison.Ordinal);
        Assert.DoesNotContain("route-exclude-address:", offResult.Value.Payload, StringComparison.Ordinal);
        Assert.True(MihomoConfigVerifier.VerifyYaml(offResult.Value.Payload).IsSuccess);
    }

    [Fact]
    public void Compiler_RendersAllNineTypedExitProtocolsWithBlockYamlAndZeroFlowSyntax()
    {
        var clock = new FixedTimeProvider(BaseUtc);
        var compiler = new MihomoConfigCompiler(new MihomoConfigVerifier());
        var passwordSecret = SecretReference.New(clock);
        var uuidSecret = SecretReference.New(clock);
        var wgSecret = SecretReference.New(clock);
        var secrets = new Dictionary<SecretReference, string>
        {
            [passwordSecret] = ExitSecretEnvelopeCodec.Encode(ExitSecretMaterial.Create(ExitProtocol.Shadowsocks, "synthetic-cred-value").Value),
            [uuidSecret] = ExitSecretEnvelopeCodec.Encode(ExitSecretMaterial.Create(ExitProtocol.VMess, "synthetic-cred-value").Value),
            [wgSecret] = ExitSecretEnvelopeCodec.Encode(ExitSecretMaterial.Create(ExitProtocol.WireGuard, "synthetic-cred-value", "synthetic-wg-psk-value").Value),
        };

        ExitSpec[] exits =
        [
            BuildExit(
                clock,
                "SS",
                ExitProtocol.Shadowsocks,
                "203.0.113.1",
                8388,
                ShadowsocksExitOptions.Create("aes-256-gcm", udp: true, plugin: "obfs", pluginMode: "tls", pluginHost: "cdn.example.com").Value,
                passwordSecret),
            BuildExit(
                clock,
                "Trojan",
                ExitProtocol.Trojan,
                "203.0.113.2",
                443,
                TrojanExitOptions.Create(sni: "trojan.example.com", alpn: ["h2"], network: "ws", wsPath: "/ws", wsHost: "trojan.example.com").Value,
                passwordSecret),
            BuildExit(
                clock,
                "VMess",
                ExitProtocol.VMess,
                "203.0.113.3",
                443,
                VMessExitOptions.Create(cipher: "auto", alterId: 0, tls: true, serverName: "vmess.example.com", network: "grpc", grpcServiceName: "grpc-svc").Value,
                uuidSecret),
            BuildExit(
                clock,
                "VLess",
                ExitProtocol.VLess,
                "203.0.113.4",
                443,
                VLessExitOptions.Create(flow: "xtls-rprx-vision", serverName: "vless.example.com", clientFingerprint: "chrome", realityPublicKey: "pubKey123", realityShortId: "deadbeef").Value,
                uuidSecret),
            BuildExit(
                clock,
                "Hy2",
                ExitProtocol.Hysteria2,
                "203.0.113.5",
                443,
                Hysteria2ExitOptions.Create(sni: "hy2.example.com", alpn: ["h3"], obfs: "salamander", up: "50 Mbps", down: "100 Mbps").Value,
                passwordSecret),
            BuildExit(
                clock,
                "WG",
                ExitProtocol.WireGuard,
                "203.0.113.6",
                51820,
                WireGuardExitOptions.Create(
                    ip: "10.0.0.2",
                    publicKey: "wgPubKey==",
                    ipv6: "fd00::2",
                    mtu: 1420,
                    reserved: [1, 2, 3],
                    udp: true,
                    persistentKeepalive: 25,
                    remoteDnsResolve: true,
                    dns: ["1.1.1.1"],
                    allowedIps: [NetworkCidr.Create("0.0.0.0/0").Value, NetworkCidr.Create("::/0").Value]).Value,
                wgSecret),
            BuildExit(
                clock,
                "Socks5",
                ExitProtocol.Socks5,
                "203.0.113.7",
                1080,
                Socks5ExitOptions.Create(username: "alice", tls: true).Value,
                passwordSecret),
            BuildExit(
                clock,
                "Http",
                ExitProtocol.Http,
                "203.0.113.8",
                8443,
                HttpExitOptions.Create(username: "bob", tls: true, sni: "http.example.com").Value,
                passwordSecret),
            BuildExit(
                clock,
                "Tuic",
                ExitProtocol.Tuic,
                "203.0.113.9",
                443,
                TuicExitOptions.Create(sni: "tuic.example.com", alpn: ["h3"], congestionController: "bbr", udpRelayMode: "native", reduceRtt: true).Value,
                uuidSecret),
        ];

        var config = CreateConfig(clock, exits: exits);
        var result = compiler.Compile(config, secrets);
        Assert.True(result.IsSuccess);

        var yaml = result.Value.Payload;
        Assert.DoesNotContain("{", yaml, StringComparison.Ordinal);
        Assert.DoesNotContain("}", yaml, StringComparison.Ordinal);
        Assert.Contains("    plugin-opts:", yaml, StringComparison.Ordinal);
        Assert.Contains("    ws-opts:", yaml, StringComparison.Ordinal);
        Assert.Contains("    grpc-opts:", yaml, StringComparison.Ordinal);
        Assert.Contains("    reality-opts:", yaml, StringComparison.Ordinal);
        Assert.Contains("    private-key: \"synthetic-cred-value\"", yaml, StringComparison.Ordinal);
        Assert.Contains("    pre-shared-key: \"synthetic-wg-psk-value\"", yaml, StringComparison.Ordinal);
        Assert.Contains("    uuid: \"synthetic-cred-value\"", yaml, StringComparison.Ordinal);
        Assert.Contains("    reserved:\n      - 1\n      - 2\n      - 3\n", yaml, StringComparison.Ordinal);
        Assert.Contains("    persistent-keepalive: 25", yaml, StringComparison.Ordinal);
        Assert.Contains("    remote-dns-resolve: true", yaml, StringComparison.Ordinal);
        Assert.Contains("    dns:\n      - \"1.1.1.1\"\n", yaml, StringComparison.Ordinal);
        Assert.Contains("    allowed-ips:\n      - \"0.0.0.0/0\"\n      - \"::/0\"\n", yaml, StringComparison.Ordinal);
        Assert.True(MihomoConfigVerifier.VerifyYaml(yaml).IsSuccess);
    }

    [Fact]
    public void Compiler_MaterializesRemoteAndLocalProvidersStrictlyAsFileUnderFixedProviderRoot()
    {
        var clock = new FixedTimeProvider(BaseUtc);
        var compiler = new MihomoConfigCompiler(new MihomoConfigVerifier());
        var remoteSecretRef = SecretReference.New(clock);

        var remoteProxyProvider = ProxyProviderSpec.Create(
            EntityId.NewGuidV7(clock),
            ProviderName.Create("My Sub").Value,
            ProviderSourceKind.Remote,
            remoteUrlSecretRef: remoteSecretRef,
            healthCheckUrl: GuardRoutePolicy.DefaultHealthCheckUrl,
            healthCheckIntervalSeconds: 300).Value;
        var localProxyProvider = ProxyProviderSpec.Create(
            EntityId.NewGuidV7(clock),
            ProviderName.Create("Local Proxies").Value,
            ProviderSourceKind.LocalFile,
            localFilePath: SafeRelativeFilePath.Create("proxies/local.yaml").Value).Value;
        var group = ProxyGroupSpec.Create(
            EntityId.NewGuidV7(clock),
            GroupName.Create("Auto").Value,
            ProxyGroupKind.Select,
            proxies: [ProxyName.Direct],
            useProviders: [remoteProxyProvider.Name, localProxyProvider.Name]).Value;

        var remoteRuleProvider = RuleProviderSpec.Create(
            EntityId.NewGuidV7(clock),
            ProviderName.Create("Remote Rules").Value,
            ProviderSourceKind.Remote,
            RuleSetBehavior.Domain,
            RuleSetFormat.Structured,
            remoteUrlSecretRef: remoteSecretRef).Value;
        var localRuleProvider = RuleProviderSpec.Create(
            EntityId.NewGuidV7(clock),
            ProviderName.Create("Local Rules").Value,
            ProviderSourceKind.LocalFile,
            RuleSetBehavior.Classical,
            RuleSetFormat.PlainText,
            localFilePath: SafeRelativeFilePath.Create("rules/local.txt").Value).Value;

        RoutingRule[] rules =
        [
            LeafRoutingRule.Create(RuleKind.RuleSet, "Remote Rules", group.Name.ToProxyName()).Value,
            LeafRoutingRule.Create(RuleKind.RuleSet, "Local Rules", ProxyName.Direct).Value,
            LeafRoutingRule.CreateMatch(ProxyName.Direct).Value,
        ];

        var config = CreateConfig(
            clock,
            proxyProviders: [remoteProxyProvider, localProxyProvider],
            proxyGroups: [group],
            ruleProviders: [remoteRuleProvider, localRuleProvider],
            rules: rules);

        // Provider remote URL secrets are consumed by unprivileged Daemon prior to compilation and never enter YAML.
        var result = compiler.Compile(config, new Dictionary<SecretReference, string>());
        Assert.True(result.IsSuccess);

        var yaml = result.Value.Payload;
        Assert.DoesNotContain("type: http", yaml, StringComparison.Ordinal);
        Assert.DoesNotContain("\n    url:", yaml, StringComparison.Ordinal);

        var expectedProxyRemotePath = MihomoConfigCompiler.BuildMaterializedProviderPath(
            MihomoConstants.DefaultProviderRootPath,
            MihomoConstants.ProxyProviderSubdirectory,
            "My Sub",
            "yaml");
        var expectedRuleRemotePath = MihomoConfigCompiler.BuildMaterializedProviderPath(
            MihomoConstants.DefaultProviderRootPath,
            MihomoConstants.RuleProviderSubdirectory,
            "Remote Rules",
            "yaml");
        var expectedRuleLocalPath = MihomoConfigCompiler.BuildMaterializedProviderPath(
            MihomoConstants.DefaultProviderRootPath,
            MihomoConstants.RuleProviderSubdirectory,
            "Local Rules",
            "txt");

        Assert.StartsWith(MihomoConstants.DefaultProviderRootPath + "/proxy/my-sub-", expectedProxyRemotePath, StringComparison.Ordinal);
        Assert.EndsWith(".yaml", expectedProxyRemotePath, StringComparison.Ordinal);
        Assert.Contains($"path: \"{expectedProxyRemotePath}\"", yaml, StringComparison.Ordinal);
        Assert.Contains($"path: \"{expectedRuleRemotePath}\"", yaml, StringComparison.Ordinal);
        Assert.Contains($"path: \"{expectedRuleLocalPath}\"", yaml, StringComparison.Ordinal);
        Assert.True(MihomoConfigVerifier.VerifyYaml(yaml).IsSuccess);
    }

    [Fact]
    public void Compiler_FailsClosedWhenSecretMissingOrUnsafe_WithoutLeakingSecrets()
    {
        var clock = new FixedTimeProvider(BaseUtc);
        var compiler = new MihomoConfigCompiler(new MihomoConfigVerifier());
        var secretRef = SecretReference.New(clock);
        var exit = BuildExit(
            clock,
            "Sample-Exit",
            ExitProtocol.Trojan,
            "203.0.113.10",
            443,
            TrojanExitOptions.Create(sni: "example.com").Value,
            secretRef);
        var config = CreateConfig(clock, exits: [exit]);

        var missing = compiler.Compile(config, new Dictionary<SecretReference, string>());
        Assert.True(missing.IsFailure);
        var missingErr = Assert.IsType<MissingSecretReferenceError>(missing.Error);
        Assert.Equal(ErrorCode.NotFound, missingErr.Code);
        Assert.Equal(exit.Name, missingErr.ExitName);
        Assert.Equal(secretRef, missingErr.SecretRef);

        const string secretWithControl = "secret-marker-do-not-echo\n";
        var unsafeSecret = compiler.Compile(
            config,
            new Dictionary<SecretReference, string> { [secretRef] = secretWithControl });
        Assert.True(unsafeSecret.IsFailure);
        Assert.IsType<InvalidValueError>(unsafeSecret.Error);
        Assert.DoesNotContain("secret-marker-do-not-echo", unsafeSecret.Error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task LiveOfflineMihomoTestFlag_AcceptsFullNineProtocolStrategy2CompiledConfig()
    {
        if (!File.Exists(LocalMihomoBinaryPath))
        {
            return;
        }

        var clock = new FixedTimeProvider(BaseUtc);
        var compiler = new MihomoConfigCompiler(new MihomoConfigVerifier());
        var tempRoot = Path.Combine(Path.GetTempPath(), $"sb-mihomo-offline-{Guid.NewGuid():N}");
        var providersRoot = Path.Combine(tempRoot, "providers");

        try
        {
            Directory.CreateDirectory(providersRoot);

            var ssSecret = SecretReference.New(clock);
            var trojanSecret = SecretReference.New(clock);
            var vmessSecret = SecretReference.New(clock);
            var vlessSecret = SecretReference.New(clock);
            var hy2Secret = SecretReference.New(clock);
            var wgSecret = SecretReference.New(clock);
            var socksSecret = SecretReference.New(clock);
            var httpSecret = SecretReference.New(clock);
            var tuicSecret = SecretReference.New(clock);
            var remoteSubSecret = SecretReference.New(clock);

            var secrets = new Dictionary<SecretReference, string>
            {
                [ssSecret] = ExitSecretEnvelopeCodec.Encode(ExitSecretMaterial.Create(ExitProtocol.Shadowsocks, "synthetic-ss-password").Value),
                [trojanSecret] = ExitSecretEnvelopeCodec.Encode(ExitSecretMaterial.Create(ExitProtocol.Trojan, "synthetic-trojan-password").Value),
                [vmessSecret] = ExitSecretEnvelopeCodec.Encode(ExitSecretMaterial.Create(ExitProtocol.VMess, "00000000-0000-4000-8000-000000000003").Value),
                [vlessSecret] = ExitSecretEnvelopeCodec.Encode(ExitSecretMaterial.Create(ExitProtocol.VLess, "00000000-0000-4000-8000-000000000004").Value),
                [hy2Secret] = ExitSecretEnvelopeCodec.Encode(ExitSecretMaterial.Create(ExitProtocol.Hysteria2, "synthetic-hy2-password").Value),
                [wgSecret] = ExitSecretEnvelopeCodec.Encode(ExitSecretMaterial.Create(
                    ExitProtocol.WireGuard,
                    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=").Value),
                [socksSecret] = ExitSecretEnvelopeCodec.Encode(ExitSecretMaterial.Create(ExitProtocol.Socks5, "synthetic-socks-password").Value),
                [httpSecret] = ExitSecretEnvelopeCodec.Encode(ExitSecretMaterial.Create(ExitProtocol.Http, "synthetic-http-password").Value),
                [tuicSecret] = ExitSecretEnvelopeCodec.Encode(ExitSecretMaterial.Create(ExitProtocol.Tuic, "00000000-0000-4000-8000-000000000009").Value),
            };

            ExitSpec[] exits =
            [
                BuildExit(
                    clock,
                    "Exit-SS",
                    ExitProtocol.Shadowsocks,
                    "203.0.113.1",
                    8388,
                    ShadowsocksExitOptions.Create("aes-256-gcm", udp: true, plugin: "obfs", pluginMode: "tls", pluginHost: "cdn.example.com").Value,
                    ssSecret),
                BuildExit(
                    clock,
                    "Exit-Trojan",
                    ExitProtocol.Trojan,
                    "203.0.113.2",
                    443,
                    TrojanExitOptions.Create(sni: "trojan.example.com", alpn: ["h2"], network: "ws", wsPath: "/ws", wsHost: "trojan.example.com").Value,
                    trojanSecret),
                BuildExit(
                    clock,
                    "Exit-VMess",
                    ExitProtocol.VMess,
                    "203.0.113.3",
                    443,
                    VMessExitOptions.Create(cipher: "auto", alterId: 0, tls: true, serverName: "vmess.example.com", network: "grpc", grpcServiceName: "grpc-svc").Value,
                    vmessSecret),
                BuildExit(
                    clock,
                    "Exit-VLess",
                    ExitProtocol.VLess,
                    "203.0.113.4",
                    443,
                    VLessExitOptions.Create(
                        flow: "xtls-rprx-vision",
                        serverName: "vless.example.com",
                        clientFingerprint: "chrome",
                        realityPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                        realityShortId: "deadbeef").Value,
                    vlessSecret),
                BuildExit(
                    clock,
                    "Exit-Hy2",
                    ExitProtocol.Hysteria2,
                    "203.0.113.5",
                    443,
                    Hysteria2ExitOptions.Create(sni: "hy2.example.com", alpn: ["h3"], up: "50 Mbps", down: "100 Mbps").Value,
                    hy2Secret),
                BuildExit(
                    clock,
                    "Exit-WG",
                    ExitProtocol.WireGuard,
                    "203.0.113.6",
                    51820,
                    WireGuardExitOptions.Create(
                        ip: "10.0.0.2",
                        publicKey: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                        ipv6: "fd00::2",
                        mtu: 1420,
                        reserved: [1, 2, 3],
                        udp: true,
                        persistentKeepalive: 25,
                        remoteDnsResolve: true,
                        dns: ["1.1.1.1"],
                        allowedIps: [NetworkCidr.Create("0.0.0.0/0").Value, NetworkCidr.Create("::/0").Value]).Value,
                    wgSecret),
                BuildExit(
                    clock,
                    "Exit-Socks5",
                    ExitProtocol.Socks5,
                    "203.0.113.7",
                    1080,
                    Socks5ExitOptions.Create(username: "alice", tls: true).Value,
                    socksSecret),
                BuildExit(
                    clock,
                    "Exit-Http",
                    ExitProtocol.Http,
                    "203.0.113.8",
                    8443,
                    HttpExitOptions.Create(username: "bob", tls: true, sni: "http.example.com").Value,
                    httpSecret),
                BuildExit(
                    clock,
                    "Exit-Tuic",
                    ExitProtocol.Tuic,
                    "203.0.113.9",
                    443,
                    TuicExitOptions.Create(sni: "tuic.example.com", alpn: ["h3"], congestionController: "bbr", udpRelayMode: "native", reduceRtt: true).Value,
                    tuicSecret),
            ];

            var proxyProvider = ProxyProviderSpec.Create(
                EntityId.NewGuidV7(clock),
                ProviderName.Create("Remote Sub").Value,
                ProviderSourceKind.Remote,
                remoteUrlSecretRef: remoteSubSecret,
                healthCheckUrl: GuardRoutePolicy.DefaultHealthCheckUrl,
                healthCheckIntervalSeconds: 300).Value;

            var yamlRuleProvider = RuleProviderSpec.Create(
                EntityId.NewGuidV7(clock),
                ProviderName.Create("Domain Rules").Value,
                ProviderSourceKind.Remote,
                RuleSetBehavior.Domain,
                RuleSetFormat.Structured,
                remoteUrlSecretRef: remoteSubSecret).Value;

            var textRuleProvider = RuleProviderSpec.Create(
                EntityId.NewGuidV7(clock),
                ProviderName.Create("Text Rules").Value,
                ProviderSourceKind.LocalFile,
                RuleSetBehavior.Domain,
                RuleSetFormat.PlainText,
                localFilePath: SafeRelativeFilePath.Create("rules/text.txt").Value).Value;

            ProxyName[] groupMembers = [.. exits.Select(static e => e.Name), ProxyName.Direct];
            var proxyGroup = ProxyGroupSpec.Create(
                EntityId.NewGuidV7(clock),
                GroupName.Create("Proxy").Value,
                ProxyGroupKind.Select,
                proxies: groupMembers,
                useProviders: [proxyProvider.Name]).Value;

            RoutingRule[] rules =
            [
                CompoundRoutingRule.Create(
                    RuleKind.And,
                    [
                        LeafRuleCondition.Create(RuleKind.DomainSuffix, "example.com").Value,
                        LeafRuleCondition.Create(RuleKind.DstPort, "443").Value,
                    ],
                    proxyGroup.Name.ToProxyName()).Value,
                CompoundRoutingRule.Create(
                    RuleKind.Or,
                    [
                        LeafRuleCondition.Create(RuleKind.Network, "TCP").Value,
                        LeafRuleCondition.Create(RuleKind.IpCidr, "198.51.100.0/24", noResolve: true).Value,
                    ],
                    proxyGroup.Name.ToProxyName()).Value,
                CompoundRoutingRule.Create(
                    RuleKind.Not,
                    [LeafRuleCondition.Create(RuleKind.Domain, "blocked.example.com").Value],
                    ProxyName.Direct).Value,
                LeafRoutingRule.Create(RuleKind.RuleSet, yamlRuleProvider.Name.Value, proxyGroup.Name.ToProxyName()).Value,
                LeafRoutingRule.Create(RuleKind.RuleSet, textRuleProvider.Name.Value, ProxyName.Direct).Value,
                LeafRoutingRule.CreateMatch(ProxyName.Direct).Value,
            ];

            var config = CreateConfig(
                clock,
                exits: exits,
                proxyProviders: [proxyProvider],
                proxyGroups: [proxyGroup],
                ruleProviders: [yamlRuleProvider, textRuleProvider],
                rules: rules);

            var compiled = compiler.Compile(config, secrets, materializedProviderRootPath: providersRoot);
            Assert.True(compiled.IsSuccess);
            Assert.True(MihomoConfigVerifier.VerifyYaml(compiled.Value.Payload, providersRoot).IsSuccess);

            var proxyProviderPath = MihomoConfigCompiler.BuildMaterializedProviderPath(
                providersRoot,
                MihomoConstants.ProxyProviderSubdirectory,
                proxyProvider.Name.Value,
                "yaml");
            var yamlRuleProviderPath = MihomoConfigCompiler.BuildMaterializedProviderPath(
                providersRoot,
                MihomoConstants.RuleProviderSubdirectory,
                yamlRuleProvider.Name.Value,
                "yaml");
            var textRuleProviderPath = MihomoConfigCompiler.BuildMaterializedProviderPath(
                providersRoot,
                MihomoConstants.RuleProviderSubdirectory,
                textRuleProvider.Name.Value,
                "txt");

            WriteFileWithParentDirs(
                proxyProviderPath,
                "proxies:\n  - name: \"Sub-Exit\"\n    type: socks5\n    server: \"203.0.113.50\"\n    port: 1080\n");
            WriteFileWithParentDirs(yamlRuleProviderPath, "payload:\n  - \"example.com\"\n");
            WriteFileWithParentDirs(textRuleProviderPath, "example.org\n");

            var configPath = Path.Combine(tempRoot, "config.yaml");
            File.WriteAllText(configPath, compiled.Value.Payload, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));

            var startInfo = new ProcessStartInfo(LocalMihomoBinaryPath)
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
            };
            startInfo.ArgumentList.Add("-d");
            startInfo.ArgumentList.Add(tempRoot);
            startInfo.ArgumentList.Add("-t");
            startInfo.ArgumentList.Add("-f");
            startInfo.ArgumentList.Add(configPath);

            using var process = Process.Start(startInfo);
            Assert.NotNull(process);

            var stdoutTask = process.StandardOutput.ReadToEndAsync();
            var stderrTask = process.StandardError.ReadToEndAsync();
            var exited = process.WaitForExit(15_000);
            if (!exited)
            {
                process.Kill(entireProcessTree: true);
                process.WaitForExit(5_000);
            }

            var stdout = await stdoutTask;
            var stderr = await stderrTask;

            if (!exited)
            {
                Assert.Fail($"mihomo -t timed out. stdout={stdout} stderr={stderr}");
            }

            if (process.ExitCode != 0)
            {
                Assert.Fail($"mihomo -t exited with {process.ExitCode}. stdout={stdout} stderr={stderr}");
            }
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    private static void WriteFileWithParentDirs(string path, string content)
    {
        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        File.WriteAllText(path, content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
    }

    private static ExitSpec BuildExit(
        TimeProvider clock,
        string name,
        ExitProtocol protocol,
        string server,
        int port,
        ExitProtocolOptions options,
        SecretReference? secretRef = null) =>
        ExitSpec.Create(
            EntityId.NewGuidV7(clock),
            ProxyName.Create(name).Value,
            protocol,
            HostEndpoint.Create(server).Value,
            ListenPort.Create(port).Value,
            udp: true,
            excludeFromAutoProbe: false,
            options,
            secretRef).Value;

    private static NetworkConfiguration CreateConfig(
        TimeProvider clock,
        TrafficSettings? traffic = null,
        BasicEngineSettings? basic = null,
        EngineProfileSettings? profile = null,
        TunnelSettings? tunnel = null,
        DnsSettings? dns = null,
        SnifferSettings? sniffer = null,
        IReadOnlyList<ExitSpec>? exits = null,
        IReadOnlyList<ProxyProviderSpec>? proxyProviders = null,
        IReadOnlyList<RuleProviderSpec>? ruleProviders = null,
        IReadOnlyList<ProxyGroupSpec>? proxyGroups = null,
        IReadOnlyList<RoutingRule>? rules = null) =>
        NetworkConfiguration.Create(
            traffic ?? TrafficSettings.CreateDefault(),
            basic ?? BasicEngineSettings.CreateDefault(),
            profile ?? EngineProfileSettings.CreateDefault(),
            tunnel ?? TunnelSettings.CreateDefault(),
            dns ?? DnsSettings.CreateDefault(),
            sniffer ?? SnifferSettings.CreateDefault(),
            exits ?? [],
            proxyProviders ?? [],
            ruleProviders ?? [],
            proxyGroups ?? [],
            rules ?? [],
            clock).Value;

    private static Dictionary<MihomoProjectionWhitelist.SchemaId, HashSet<string>> CollectEmittedSchemaKeys(
        string yaml,
        out Dictionary<string, HashSet<string>> observedByProxyType)
    {
        var bySchema = new Dictionary<MihomoProjectionWhitelist.SchemaId, HashSet<string>>();
        observedByProxyType = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        var stack = new Stack<(MihomoProjectionWhitelist.SchemaId Schema, int Indent, bool IsSeq, List<string>? ProxyKeys, string? ProxyType)>();
        stack.Push((MihomoProjectionWhitelist.SchemaId.Root, 0, false, null, null));

        void FlushProxy((MihomoProjectionWhitelist.SchemaId Schema, int Indent, bool IsSeq, List<string>? ProxyKeys, string? ProxyType) popped,
            Dictionary<string, HashSet<string>> proxyMap)
        {
            if (popped.Schema == MihomoProjectionWhitelist.SchemaId.ProxyItem && popped.ProxyType is not null && popped.ProxyKeys is not null)
            {
                if (!proxyMap.TryGetValue(popped.ProxyType, out var set))
                {
                    set = new HashSet<string>(StringComparer.Ordinal);
                    proxyMap[popped.ProxyType] = set;
                }

                set.UnionWith(popped.ProxyKeys);
            }
        }

        foreach (var rawLine in yaml.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var indent = 0;
            while (indent < rawLine.Length && rawLine[indent] == ' ')
            {
                indent++;
            }

            var content = rawLine.AsSpan(indent).TrimEnd();
            var isSeq = content.StartsWith("- ", StringComparison.Ordinal);

            while (stack.Count > 1)
            {
                var top = stack.Peek();
                if (top.Indent < 0)
                {
                    break;
                }

                if (indent < top.Indent || (indent == top.Indent && top.IsSeq && !isSeq))
                {
                    FlushProxy(stack.Pop(), observedByProxyType);
                    continue;
                }

                break;
            }

            var current = stack.Pop();
            if (current.Indent < 0)
            {
                current.Indent = indent;
            }

            stack.Push(current);

            if (current.IsSeq)
            {
                if (current.Schema == MihomoProjectionWhitelist.SchemaId.Root)
                {
                    continue;
                }

                var entry = content[2..];
                var itemFrame = (current.Schema, indent + 2, false,
                    current.Schema == MihomoProjectionWhitelist.SchemaId.ProxyItem ? new List<string>() : null,
                    (string?)null);
                stack.Push(itemFrame);
                ProcessKeyLine(entry, indent + 2);
                continue;
            }

            ProcessKeyLine(content, indent);
        }

        while (stack.Count > 0)
        {
            FlushProxy(stack.Pop(), observedByProxyType);
        }

        return bySchema;

        void ProcessKeyLine(ReadOnlySpan<char> line, int lineIndent)
        {
            var colon = line.IndexOf(':');
            Assert.True(colon > 0, $"Malformed YAML line: '{line.ToString()}'");
            var key = line[..colon].Trim().Trim('"').ToString();
            var rest = line[(colon + 1)..].Trim();

            var frame = stack.Pop();
            if (frame.Schema is not (MihomoProjectionWhitelist.SchemaId.ProxyProvidersMap or MihomoProjectionWhitelist.SchemaId.RuleProvidersMap))
            {
                if (!bySchema.TryGetValue(frame.Schema, out var keys))
                {
                    keys = new HashSet<string>(StringComparer.Ordinal);
                    bySchema[frame.Schema] = keys;
                }

                keys.Add(key);
            }

            if (frame.ProxyKeys is not null)
            {
                frame.ProxyKeys.Add(key);
                if (key == "type")
                {
                    frame.ProxyType = rest.Trim('"').ToString();
                }
            }

            stack.Push(frame);

            Assert.True(MihomoProjectionWhitelist.TryResolveFieldSpec(frame.Schema, key, out var spec),
                $"Compiler emitted key '{key}' not in whitelist for schema '{frame.Schema}'.");

            if (spec.Kind == MihomoProjectionWhitelist.ValueKind.Mapping)
            {
                stack.Push((spec.ChildSchema, -1, false, null, null));
            }
            else if (spec.Kind is MihomoProjectionWhitelist.ValueKind.SequenceOfScalars or MihomoProjectionWhitelist.ValueKind.SequenceOfMappings
                     && rest is not "[]")
            {
                stack.Push((spec.ChildSchema, -1, true, null, null));
            }
        }
    }

    [Fact]
    public void MihomoGeodataCatalog_DecodesEscapedRuleScalarsAndUsesUpstreamCountryMmdbCasing()
    {
        const string yaml = """
            geodata-mode: false
            geo-auto-update: false
            rules:
              - "\u0047EOIP,CN,DIRECT"
              - "\x47EOSITE,cn,DIRECT"
              - "IP-ASN,13335,DIRECT"
            """;

        var assets = MihomoGeodataCatalog.RequiredAssets(yaml);
        Assert.Equal(["Country.mmdb", "geosite.dat", "ASN.mmdb"],
            assets.Select(static a => a.EngineFileName).ToArray());
    }

    [Fact]
    public void GeodataCatalog_VerifiesMmdbAndV2RayProtobufStructureAndScansRuleProviders()
    {
        var validMmdb = BuildSpecValidMmdb("GeoLite2-Country", withPointerDedup: false);
        var validMmdbWithPointers = BuildSpecValidMmdb("GeoLite2-ASN", withPointerDedup: true);
        Assert.True(MihomoGeodataCatalog.VerifyGeodataIntegrity(GeodataKind.CountryMmdb, validMmdb).IsSuccess);
        Assert.True(MihomoGeodataCatalog.VerifyGeodataIntegrity(GeodataKind.AsnMmdb, validMmdbWithPointers).IsSuccess);
        Assert.IsType<SecurityViolationError>(MihomoGeodataCatalog.VerifyGeodataIntegrity(GeodataKind.CountryMmdb, "not-an-mmdb"u8).Error);

        // Old fake ASCII metadata substring must be rejected by the real binary MMDB metadata decoder.
        byte[] fakeAsciiMmdb = [.. new byte[32], 0xAB, 0xCD, 0xEF, .. "MaxMind.com"u8, 0xE2, .. "node_count record_size"u8];
        Assert.IsType<SecurityViolationError>(MihomoGeodataCatalog.VerifyGeodataIntegrity(GeodataKind.CountryMmdb, fakeAsciiMmdb).Error);

        // Non-zero 16-byte separator after the search tree must be rejected.
        var badSeparator = validMmdb.ToArray();
        badSeparator[6] = 0xFF;
        Assert.IsType<SecurityViolationError>(MihomoGeodataCatalog.VerifyGeodataIntegrity(GeodataKind.CountryMmdb, badSeparator).Error);

        // Trailing garbage after the MMDB metadata map must be rejected.
        byte[] trailingMmdb = [.. validMmdb, 0x00];
        Assert.IsType<SecurityViolationError>(MihomoGeodataCatalog.VerifyGeodataIntegrity(GeodataKind.CountryMmdb, trailingMmdb).Error);

        // Incompatible types for recognized maxminddb-golang Metadata fields must be rejected for BOTH MMDB kinds.
        var badDbType = BuildMmdbWithCustomField(("database_type", [0xA1, 0x2A]));
        var badBuildEpoch = BuildMmdbWithCustomField(("build_epoch", [0x41, (byte)'1']));
        var badLanguagesType = BuildMmdbWithCustomField(("languages", [0xA1, 0x01]));
        var badLanguagesElem = BuildMmdbWithCustomField(("languages", [0x01, 0x04, 0xA1, 0x01]));
        var badDescriptionType = BuildMmdbWithCustomField(("description", [0x42, (byte)'e', (byte)'n']));
        var badDescriptionVal = BuildMmdbWithCustomField(("description", [0xE1, 0x42, (byte)'e', (byte)'n', 0xA1, 0x01]));
        var validBuildEpoch = BuildMmdbWithCustomField(("build_epoch", [0x04, 0x02, 0x65, 0x53, 0xF1, 0x00]));
        Assert.True(MihomoGeodataCatalog.VerifyGeodataIntegrity(GeodataKind.CountryMmdb, validBuildEpoch).IsSuccess);
        foreach (var badMmdb in new[] { badDbType, badBuildEpoch, badLanguagesType, badLanguagesElem, badDescriptionType, badDescriptionVal })
        {
            Assert.IsType<SecurityViolationError>(MihomoGeodataCatalog.VerifyGeodataIntegrity(GeodataKind.CountryMmdb, badMmdb).Error);
            Assert.IsType<SecurityViolationError>(MihomoGeodataCatalog.VerifyGeodataIntegrity(GeodataKind.AsnMmdb, badMmdb).Error);
        }

        // Rich valid V2Ray GeoIP (CN + CIDR IPv4) and GeoSite (CN + Domain + Attribute).
        byte[] validGeoIp =
        [
            0x0A, 0x10,
            0x0A, 0x02, (byte)'C', (byte)'N',
            0x12, 0x08, 0x0A, 0x04, 198, 51, 100, 0, 0x10, 24,
            0x18, 0x00,
        ];
        byte[] validGeoSite =
        [
            0x0A, 0x1B,
            0x0A, 0x02, (byte)'C', (byte)'N',
            0x12, 0x15,
            0x08, 0x02,
            0x12, 0x0A, .. "example.cn"u8,
            0x1A, 0x05, 0x0A, 0x01, (byte)'a', 0x10, 0x01,
        ];
        Assert.True(MihomoGeodataCatalog.VerifyGeodataIntegrity(GeodataKind.GeoIp, validGeoIp).IsSuccess);
        Assert.True(MihomoGeodataCatalog.VerifyGeodataIntegrity(GeodataKind.GeoSite, validGeoSite).IsSuccess);
        Assert.IsType<SecurityViolationError>(MihomoGeodataCatalog.VerifyGeodataIntegrity(GeodataKind.GeoIp, [0x08, 0x01]).Error);
        Assert.IsType<SecurityViolationError>(MihomoGeodataCatalog.VerifyGeodataIntegrity(GeodataKind.GeoSite, [0x0A, 0x10, 0x0A, 0x02]).Error);

        // Missing CN entry (US-only) must be rejected because upstream mihomo verifies both datasets by loading "cn".
        byte[] usOnlyDat = [0x0A, 0x04, 0x0A, 0x02, (byte)'U', (byte)'S'];
        Assert.IsType<SecurityViolationError>(MihomoGeodataCatalog.VerifyGeodataIntegrity(GeodataKind.GeoIp, usOnlyDat).Error);
        Assert.IsType<SecurityViolationError>(MihomoGeodataCatalog.VerifyGeodataIntegrity(GeodataKind.GeoSite, usOnlyDat).Error);

        // Unusable GeoSite entries (empty Domain, empty Full, leading dot ".cn", bad regex "[", Perl lookahead "(?=a)") must be rejected.
        byte[] emptyDomain = [0x0A, 0x08, 0x0A, 0x02, (byte)'C', (byte)'N', 0x12, 0x02, 0x08, 0x02];
        byte[] emptyFull = [0x0A, 0x08, 0x0A, 0x02, (byte)'C', (byte)'N', 0x12, 0x02, 0x08, 0x03];
        byte[] leadingDotDomain = [0x0A, 0x0D, 0x0A, 0x02, (byte)'C', (byte)'N', 0x12, 0x07, 0x08, 0x02, 0x12, 0x03, (byte)'.', (byte)'c', (byte)'n'];
        byte[] invalidRegex = [0x0A, 0x0B, 0x0A, 0x02, (byte)'C', (byte)'N', 0x12, 0x05, 0x08, 0x01, 0x12, 0x01, (byte)'['];
        byte[] perlLookaheadRegex = [0x0A, 0x0F, 0x0A, 0x02, (byte)'C', (byte)'N', 0x12, 0x09, 0x08, 0x01, 0x12, 0x05, .. "(?=a)"u8];
        foreach (var badSite in new[] { emptyDomain, emptyFull, leadingDotDomain, invalidRegex, perlLookaheadRegex })
        {
            Assert.IsType<SecurityViolationError>(MihomoGeodataCatalog.VerifyGeodataIntegrity(GeodataKind.GeoSite, badSite).Error);
        }

        // Trailing corrupt/unknown field after country_code (bad IP length 3, IPv4 prefix 33, unknown domain enum 4) must be rejected.
        byte[] badIpLen = [0x0A, 0x0D, 0x0A, 0x02, (byte)'C', (byte)'N', 0x12, 0x07, 0x0A, 0x03, 1, 2, 3, 0x10, 24];
        byte[] badPrefix = [0x0A, 0x0E, 0x0A, 0x02, (byte)'C', (byte)'N', 0x12, 0x08, 0x0A, 0x04, 1, 2, 3, 4, 0x10, 33];
        byte[] badDomainEnum = [0x0A, 0x0A, 0x0A, 0x02, (byte)'C', (byte)'N', 0x12, 0x04, 0x08, 0x04, 0x12, 0x00];
        Assert.IsType<SecurityViolationError>(MihomoGeodataCatalog.VerifyGeodataIntegrity(GeodataKind.GeoIp, badIpLen).Error);
        Assert.IsType<SecurityViolationError>(MihomoGeodataCatalog.VerifyGeodataIntegrity(GeodataKind.GeoIp, badPrefix).Error);
        Assert.IsType<SecurityViolationError>(MihomoGeodataCatalog.VerifyGeodataIntegrity(GeodataKind.GeoSite, badDomainEnum).Error);

        // Rule scanning must trim whitespace around rule tokens (matching upstream mihomo rules/common/base.go).
        var yamlProvider = "payload:\n  - \"SRC-GEOIP , CN\"\n  - \"(AND,( GEOSITE , ads ),( DOMAIN , a.test ))\"\n  - \"SRC-IP-ASN , 13335\"\n"u8;
        var mmdbAssets = MihomoGeodataCatalog.RequiredAssetsForRuleProvider("rules.yaml", yamlProvider, geodataMode: false);
        Assert.Equal([GeodataKind.CountryMmdb, GeodataKind.GeoSite, GeodataKind.AsnMmdb], mmdbAssets.Select(a => a.Kind).ToArray());

        var datAssets = MihomoGeodataCatalog.RequiredAssetsForRuleProvider("rules.txt", "  GEOIP , US\n"u8, geodataMode: true);
        Assert.Equal([GeodataKind.GeoIp], datAssets.Select(a => a.Kind).ToArray());

        const string configYaml = """
            rule-providers:
              a:
                type: file
                behavior: classical
                format: yaml
                path: "/Library/Application Support/SwitchBoard/engine/providers/rule/a.yaml"
            """;
        Assert.Equal(["/Library/Application Support/SwitchBoard/engine/providers/rule/a.yaml"],
            MihomoGeodataCatalog.ReferencedRuleProviderPaths(configYaml));
    }

    private static byte[] BuildMmdbWithCustomField((string Key, byte[] EncodedValue) extra)
    {
        using var ms = new MemoryStream();
        ms.Write([0x00, 0x00, 0x01, 0x00, 0x00, 0x01]);
        ms.Write(new byte[16]);
        ms.Write([0xAB, 0xCD, 0xEF, .. "MaxMind.com"u8]);
        void WriteStr(string s)
        {
            var utf8 = Encoding.UTF8.GetBytes(s);
            ms.WriteByte((byte)(0x40 | utf8.Length));
            ms.Write(utf8);
        }

        var replacesDbType = extra.Key == "database_type";
        ms.WriteByte(replacesDbType ? (byte)0xE6 : (byte)0xE7);
        WriteStr("node_count");
        ms.Write([0xC1, 0x01]);
        WriteStr("record_size");
        ms.Write([0xA1, 0x18]);
        WriteStr("ip_version");
        ms.Write([0xA1, 0x06]);
        WriteStr("binary_format_major_version");
        ms.Write([0xA1, 0x02]);
        WriteStr("binary_format_minor_version");
        ms.Write([0xA0]);
        if (!replacesDbType)
        {
            WriteStr("database_type");
            WriteStr("GeoLite2-Country");
        }

        WriteStr(extra.Key);
        ms.Write(extra.EncodedValue);
        return ms.ToArray();
    }

    private static byte[] BuildSpecValidMmdb(string databaseType, bool withPointerDedup)
    {
        using var ms = new MemoryStream();
        // 6-byte search tree (node_count=1, record_size=24: left=1, right=1) + 16-byte all-zero data separator.
        ms.Write([0x00, 0x00, 0x01, 0x00, 0x00, 0x01]);
        ms.Write(new byte[16]);
        ms.Write([0xAB, 0xCD, 0xEF, .. "MaxMind.com"u8]);
        var metadataStart = (int)ms.Position;

        void WriteStr(string s)
        {
            var utf8 = Encoding.UTF8.GetBytes(s);
            ms.WriteByte((byte)(0x40 | utf8.Length));
            ms.Write(utf8);
        }

        ms.WriteByte(withPointerDedup ? (byte)0xE8 : (byte)0xE6);
        WriteStr("node_count");
        ms.Write([0xC1, 0x01]); // uint32(1)
        WriteStr("record_size");
        ms.Write([0xA1, 0x18]); // uint16(24)
        WriteStr("ip_version");
        ms.Write([0xA1, 0x06]); // uint16(6)
        WriteStr("binary_format_major_version");
        ms.Write([0xA1, 0x02]); // uint16(2)
        WriteStr("binary_format_minor_version");
        ms.Write([0xA0]); // uint16(0)
        WriteStr("database_type");
        WriteStr(databaseType);
        if (withPointerDedup)
        {
            WriteStr("languages");
            ms.Write([0x01, 0x04]); // extended type 11 (Array), size 1 -> ctrl=0x01, ext=4
            var enOffset = (int)ms.Position - metadataStart;
            WriteStr("en");
            WriteStr("description");
            ms.WriteByte(0xE1); // map with 1 entry whose key is an MMDB pointer to "en"
            ms.Write([(byte)(0x20 | ((enOffset >> 8) & 0x07)), (byte)(enOffset & 0xFF)]);
            WriteStr("Synthetic DB");
        }

        return ms.ToArray();
    }

    [Fact]
    public void BinaryMrsRuleProvidersAreRejectedAcrossDomainAndYamlVerifier()
    {
        var clock = new FixedTimeProvider(BaseUtc);
        var domainResult = RuleProviderSpec.Create(
            EntityId.NewGuidV7(clock),
            ProviderName.Create("BinarySet").Value,
            ProviderSourceKind.LocalFile,
            RuleSetBehavior.Domain,
            RuleSetFormat.Binary,
            localFilePath: SafeRelativeFilePath.Create("rules/set.mrs").Value);
        Assert.IsType<InvalidValueError>(domainResult.Error);

        const string mrsYaml = """
            mixed-port: 7890
            allow-lan: false
            bind-address: "127.0.0.1"
            mode: rule
            rule-providers:
              bin:
                type: file
                behavior: domain
                format: mrs
                path: "/Library/Application Support/SwitchBoard/engine/providers/rule/set.mrs"
            rules:
              - "MATCH,DIRECT"
            """;
        Assert.IsType<SecurityViolationError>(MihomoConfigVerifier.VerifyYaml(mrsYaml).Error);
    }

    [Fact]
    public void ExitSecretEnvelopeCodec_EnforcesSchemaVersionProtocolFieldsAndZeroSecretEcho()
    {
        var wgWithPsk = ExitSecretMaterial.Create(ExitProtocol.WireGuard, "privKey==", "pskKey==").Value;
        Assert.DoesNotContain("privKey==", wgWithPsk.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("pskKey==", wgWithPsk.ToString(), StringComparison.Ordinal);

        var wgJson = ExitSecretEnvelopeCodec.Encode(wgWithPsk);
        Assert.Equal("{\"schemaVersion\":1,\"privateKey\":\"privKey==\",\"preSharedKey\":\"pskKey==\"}", wgJson);
        Assert.Equal(wgWithPsk, ExitSecretEnvelopeCodec.Decode(ExitProtocol.WireGuard, wgJson).Value);

        var wgNoPsk = ExitSecretMaterial.Create(ExitProtocol.WireGuard, "privKey==").Value;
        var wgNoPskJson = ExitSecretEnvelopeCodec.Encode(wgNoPsk);
        Assert.Equal("{\"schemaVersion\":1,\"privateKey\":\"privKey==\"}", wgNoPskJson);
        Assert.Equal(wgNoPsk, ExitSecretEnvelopeCodec.Decode(ExitProtocol.WireGuard, wgNoPskJson).Value);

        const string secretSentinel = "do-not-echo-secret-999";
        (ExitProtocol Protocol, string BadJson)[] invalidCases =
        [
            (ExitProtocol.Trojan, secretSentinel),
            (ExitProtocol.Trojan, $"{{\"password\":\"{secretSentinel}\"}}"),
            (ExitProtocol.Trojan, $"{{\"schemaVersion\":2,\"password\":\"{secretSentinel}\"}}"),
            (ExitProtocol.Trojan, $"{{\"schemaVersion\":1,\"privateKey\":\"{secretSentinel}\"}}"),
            (ExitProtocol.Trojan, $"{{\"schemaVersion\":1,\"password\":\"{secretSentinel}\",\"preSharedKey\":\"psk\"}}"),
            (ExitProtocol.WireGuard, $"{{\"schemaVersion\":1,\"privateKey\":\"{secretSentinel}\",\"preSharedKey\":null}}"),
            (ExitProtocol.WireGuard, $"{{\"schemaVersion\":1,\"privateKey\":\"{secretSentinel}\",\"extra\":\"x\"}}"),
            (ExitProtocol.WireGuard, $"{{\"schemaVersion\":1,\"privateKey\":\"{secretSentinel}\",\"privateKey\":\"dup\"}}"),
            (ExitProtocol.WireGuard, $"{{\"schemaVersion\":1,\"preSharedKey\":\"{secretSentinel}\"}}"),
            (ExitProtocol.VLess, $"{{\"schemaVersion\":1,\"password\":\"{secretSentinel}\"}}"),
        ];

        foreach (var (protocol, badJson) in invalidCases)
        {
            var decoded = ExitSecretEnvelopeCodec.Decode(protocol, badJson);
            Assert.True(decoded.IsFailure, $"Expected rejection for {protocol}: {badJson}");
            Assert.IsType<InvalidValueError>(decoded.Error);
            Assert.DoesNotContain(secretSentinel, decoded.Error.Message, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Compile_GlobalModeSynthesizesManagedGlobalSelectorAndRuleModeOmitsIt()
    {
        var clock = new FixedTimeProvider(BaseUtc);
        var edgeA = BuildExit(clock, "EdgeA", ExitProtocol.Socks5, "203.0.113.10", 1080,
            Socks5ExitOptions.Create(tls: true, udp: false).Value);
        var edgeB = BuildExit(clock, "EdgeB", ExitProtocol.Socks5, "203.0.113.11", 1080,
            Socks5ExitOptions.Create(tls: true, udp: false).Value);
        var group = ProxyGroupSpec.Create(EntityId.NewGuidV7(clock), GroupName.Create("Primary").Value,
            ProxyGroupKind.Select, [edgeA.Name, edgeB.Name], []).Value;

        var ruleYaml = new MihomoConfigCompiler().Compile(
            CreateConfig(clock, exits: [edgeA, edgeB], proxyGroups: [group]),
            new Dictionary<SecretReference, string>()).Value.Payload;
        Assert.DoesNotContain("name: \"GLOBAL\"", ruleYaml, StringComparison.Ordinal);

        var globalBasic = BasicEngineSettings.Create(
            ProxyPort.Default, null, null, false, BindHost.Loopback, null,
            RoutingMode.Global, false, EngineLogLevel.Info, true, true, 30, false, edgeB.Name).Value;
        var globalCompiled = new MihomoConfigCompiler().Compile(
            CreateConfig(clock, basic: globalBasic, exits: [edgeA, edgeB], proxyGroups: [group]),
            new Dictionary<SecretReference, string>());
        Assert.True(globalCompiled.IsSuccess, globalCompiled.IsFailure ? globalCompiled.Error.Message : null);
        var globalYaml = globalCompiled.Value.Payload;
        Assert.Contains("mode: global", globalYaml, StringComparison.Ordinal);
        Assert.Contains("  - name: \"GLOBAL\"\n    type: select\n    proxies:\n      - \"EdgeB\"\n      - \"Primary\"\n      - \"EdgeA\"\n    lazy: false",
            globalYaml, StringComparison.Ordinal);
        Assert.True(MihomoConfigVerifier.VerifyYaml(globalYaml).IsSuccess);

        var zeroGroupsBasic = BasicEngineSettings.Create(
            ProxyPort.Default, null, null, false, BindHost.Loopback, null,
            RoutingMode.Global, false, EngineLogLevel.Info, true, true, 30, false, edgeA.Name).Value;
        var zeroGroupsCompiled = new MihomoConfigCompiler().Compile(
            CreateConfig(clock, basic: zeroGroupsBasic, exits: [edgeA], proxyGroups: []),
            new Dictionary<SecretReference, string>());
        Assert.True(zeroGroupsCompiled.IsSuccess, zeroGroupsCompiled.IsFailure ? zeroGroupsCompiled.Error.Message : null);
        Assert.Contains("proxy-groups:\n  - name: \"GLOBAL\"\n    type: select\n    proxies:\n      - \"EdgeA\"\n    lazy: false",
            zeroGroupsCompiled.Value.Payload, StringComparison.Ordinal);
        Assert.True(MihomoConfigVerifier.VerifyYaml(zeroGroupsCompiled.Value.Payload).IsSuccess);
    }

    private static string FindRepositoryRoot()
    {
        var current = new DirectoryInfo(AppContext.BaseDirectory);
        while (current is not null)
        {
            if (File.Exists(Path.Combine(current.FullName, "SwitchBoard.slnx")))
            {
                return current.FullName;
            }

            current = current.Parent;
        }

        throw new InvalidOperationException("Could not locate SwitchBoard repository root.");
    }

    private sealed class FixedTimeProvider(DateTimeOffset initialUtc) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => initialUtc;
    }
}
