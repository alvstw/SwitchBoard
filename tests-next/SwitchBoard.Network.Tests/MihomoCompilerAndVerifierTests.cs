using System.Diagnostics;
using System.Text;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Domain.Configuration;
using SwitchBoard.Network.Mihomo;
using SwitchBoard.Network.Mihomo.Compiler;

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
        Assert.Equal(13, MihomoConfigVerifier.ForbiddenKeys.Count);
        foreach (var forbiddenKey in MihomoConfigVerifier.ForbiddenKeys)
        {
            var yaml = $"mixed-port: 7890\ngeo-auto-update: false\n{forbiddenKey}: \"blocked\"\n";
            var result = MihomoConfigVerifier.VerifyYaml(yaml);
            Assert.True(result.IsFailure, $"Expected forbidden key '{forbiddenKey}' to be rejected.");
            Assert.IsType<SecurityViolationError>(result.Error);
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
        var secrets = new Dictionary<SecretReference, string> { [secretRef] = secretMaterial };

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
        var secretRef = SecretReference.New(clock);
        var secrets = new Dictionary<SecretReference, string> { [secretRef] = "synthetic-cred-value" };

        ExitSpec[] exits =
        [
            BuildExit(
                clock,
                "SS",
                ExitProtocol.Shadowsocks,
                "203.0.113.1",
                8388,
                ShadowsocksExitOptions.Create("aes-256-gcm", udp: true, plugin: "obfs", pluginMode: "tls", pluginHost: "cdn.example.com").Value,
                secretRef),
            BuildExit(
                clock,
                "Trojan",
                ExitProtocol.Trojan,
                "203.0.113.2",
                443,
                TrojanExitOptions.Create(sni: "trojan.example.com", alpn: ["h2"], network: "ws", wsPath: "/ws", wsHost: "trojan.example.com").Value,
                secretRef),
            BuildExit(
                clock,
                "VMess",
                ExitProtocol.VMess,
                "203.0.113.3",
                443,
                VMessExitOptions.Create(cipher: "auto", alterId: 0, tls: true, serverName: "vmess.example.com", network: "grpc", grpcServiceName: "grpc-svc").Value,
                secretRef),
            BuildExit(
                clock,
                "VLess",
                ExitProtocol.VLess,
                "203.0.113.4",
                443,
                VLessExitOptions.Create(flow: "xtls-rprx-vision", serverName: "vless.example.com", clientFingerprint: "chrome", realityPublicKey: "pubKey123", realityShortId: "deadbeef").Value,
                secretRef),
            BuildExit(
                clock,
                "Hy2",
                ExitProtocol.Hysteria2,
                "203.0.113.5",
                443,
                Hysteria2ExitOptions.Create(sni: "hy2.example.com", alpn: ["h3"], obfs: "salamander", up: "50 Mbps", down: "100 Mbps").Value,
                secretRef),
            BuildExit(
                clock,
                "WG",
                ExitProtocol.WireGuard,
                "203.0.113.6",
                51820,
                WireGuardExitOptions.Create(ip: "10.0.0.2", publicKey: "wgPubKey==", ipv6: "fd00::2", mtu: 1420, reserved: [1, 2, 3], udp: true).Value,
                secretRef),
            BuildExit(
                clock,
                "Socks5",
                ExitProtocol.Socks5,
                "203.0.113.7",
                1080,
                Socks5ExitOptions.Create(username: "alice", tls: true).Value,
                secretRef),
            BuildExit(
                clock,
                "Http",
                ExitProtocol.Http,
                "203.0.113.8",
                8443,
                HttpExitOptions.Create(username: "bob", tls: true, sni: "http.example.com").Value,
                secretRef),
            BuildExit(
                clock,
                "Tuic",
                ExitProtocol.Tuic,
                "203.0.113.9",
                443,
                TuicExitOptions.Create(sni: "tuic.example.com", alpn: ["h3"], congestionController: "bbr", udpRelayMode: "native", reduceRtt: true).Value,
                secretRef),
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
        Assert.Contains("    uuid: \"synthetic-cred-value\"", yaml, StringComparison.Ordinal);
        Assert.Contains("    reserved:\n      - 1\n      - 2\n      - 3\n", yaml, StringComparison.Ordinal);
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
            RuleSetFormat.Binary,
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
            "mrs");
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
                [ssSecret] = "synthetic-ss-password",
                [trojanSecret] = "synthetic-trojan-password",
                [vmessSecret] = "00000000-0000-4000-8000-000000000003",
                [vlessSecret] = "00000000-0000-4000-8000-000000000004",
                [hy2Secret] = "synthetic-hy2-password",
                [wgSecret] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                [socksSecret] = "synthetic-socks-password",
                [httpSecret] = "synthetic-http-password",
                [tuicSecret] = "00000000-0000-4000-8000-000000000009",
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
                        udp: true).Value,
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

    private sealed class FixedTimeProvider(DateTimeOffset initialUtc) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => initialUtc;
    }
}
