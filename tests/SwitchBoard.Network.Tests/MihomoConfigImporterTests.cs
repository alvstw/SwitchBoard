using System.Collections;
using System.Reflection;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Domain.Configuration;
using SwitchBoard.Network.Internal.Configuration;
using SwitchBoard.Network.Mihomo;
using SwitchBoard.Network.Mihomo.Importer;

namespace SwitchBoard.Network.Tests;

public sealed class MihomoConfigImporterTests
{
    private static readonly TimeProvider Clock = new FixedTimeProvider(new(2026, 12, 12, 0, 0, 0, TimeSpan.Zero));

    private const string ProviderRoot = "/Library/Application Support/SwitchBoard/engine/providers";
    private const string ControllerSecret = "synthetic-controller-credential";
    private const string ProxyUrl = "https://feeds.example.com/sub?token=synthetic-proxy-token";
    private const string RuleUrl = "https://feeds.example.com/domains?token=synthetic-rule-token";

    private const string Exits = """
        proxies:
          - name: Shadowsocks
            type: ss
            server: 203.0.113.1
            port: 8388
            cipher: aes-256-gcm
            password: 'synthetic-ss #1'
            udp: false
            plugin: obfs
            plugin-opts: {mode: tls, host: cdn.example.com}
          - name: Trojan
            type: trojan
            server: 203.0.113.2
            port: 443
            password: synthetic-trojan-password
            sni: trojan.example.com
            alpn: [h2, http/1.1]
            network: ws
            ws-opts:
              path: /stream
              headers: {Host: edge.example.com}
          - name: VMess
            type: vmess
            server: 203.0.113.3
            port: 443
            uuid: 12345678-1234-4000-8000-000000000003
            cipher: aes-128-gcm
            alterId: 7
            tls: true
            servername: vmess.example.com
            network: grpc
            grpc-opts: {grpc-service-name: tunnel}
          - name: VLess
            type: vless
            server: 203.0.113.4
            port: 443
            uuid: 12345678-1234-4000-8000-000000000004
            flow: xtls-rprx-vision
            tls: true
            servername: vless.example.com
            client-fingerprint: chrome
            reality-opts: {public-key: syntheticPublicKey, short-id: deadbeef}
          - name: Hysteria
            type: hysteria2
            server: 203.0.113.5
            port: 8443
            password: synthetic-hysteria-password
            sni: hy.example.com
            alpn: [h3]
            obfs: salamander
            up: 50 Mbps
            down: 100 Mbps
          - name: WireGuard
            type: wireguard
            server: 203.0.113.6
            port: 51820
            private-key: syntheticPrivateKey==
            pre-shared-key: syntheticPreSharedKey==
            public-key: syntheticPeerKey==
            ip: 10.0.0.2
            ipv6: "fd00::2"
            mtu: 1420
            reserved: [0, 127, 255]
            persistent-keepalive: 25
            remote-dns-resolve: true
            dns: [1.1.1.1, "https://dns.example.com/dns-query"]
            allowed-ips: [0.0.0.0/0, "::/0"]
          - {name: Socks, type: socks5, server: 203.0.113.7, port: 1080, username: alice, password: synthetic-socks-password, tls: true, udp: false}
          - {name: Web, type: http, server: 203.0.113.8, port: 8443, username: bob, password: synthetic-http-password, tls: true, skip-cert-verify: true, sni: web.example.com}
          - name: Tuic
            type: tuic
            server: 203.0.113.9
            port: 443
            uuid: 12345678-1234-4000-8000-000000000009
            sni: tuic.example.com
            alpn: [h3]
            congestion-controller: bbr
            udp-relay-mode: native
            reduce-rtt: true
        """;

    private const string Providers = $$"""
        proxy-providers:
          Subscription:
            type: http
            url: "{{ProxyUrl}}"
            path: old-cache.yaml
            interval: 3600
            health-check: {enable: true, url: https://check.example.com/ping, interval: 120, lazy: false}
          Offline: {type: file, path: proxies/local.yaml}
        rule-providers:
          Domains: {type: http, url: "{{RuleUrl}}", interval: 7200, behavior: domain, format: yaml}
          Networks: {type: file, path: rules/local.txt, behavior: ipcidr, format: text}
          Custom: {type: file, path: rules/custom.yaml, behavior: classical, format: yaml}
        """;

    private const string Routing = """
        proxy-groups:
          - {name: Choose, type: select, proxies: [Fast, Backup, Pool, DIRECT]}
          - name: Fast
            type: url-test
            use: [Subscription, Offline]
            url: https://check.example.com/ping
            interval: 60
            timeout: 2000
            lazy: false
          - {name: Backup, type: fallback, proxies: [Trojan, Web], url: https://check.example.com/ping, interval: 180}
          - {name: Pool, type: load-balance, proxies: [Socks, VMess], strategy: round-robin}
        rules:
          - DOMAIN,one.example.com,Choose
          - DOMAIN-SUFFIX,internal.example.com,DIRECT
          - DOMAIN-KEYWORD,tracking,REJECT
          - IP-CIDR,192.0.2.0/24,Backup,no-resolve
          - IP-CIDR6,2001:db8::/32,Fast,no-resolve
          - GEOIP,US,Pool,no-resolve
          - GEOSITE,private,DIRECT
          - RULE-SET,Domains,Choose
          - AND,((NETWORK,TCP),(OR,((IP-CIDR,198.51.100.0/24,no-resolve),(NOT,((DOMAIN,skip.example.com)))))),Fast
          - MATCH,DIRECT
        """;

    private const string Managed = $$"""
        external-controller: 127.0.0.1:9090
        external-controller-unix: /tmp/legacy.sock
        external-controller-tls: 127.0.0.1:9443
        external-controller-cors:
          allow-origins: ['*']
        external-controller-pipe: legacy-pipe
        external-doh-server: /dns-query
        external-ui: old-ui
        external-ui-name: legacy
        external-ui-url: https://ui.example.com/archive.zip
        secret: {{ControllerSecret}}
        geo-auto-update: true
        geox-url: {geoip: https://geo.example.com/geoip.dat}
        tun:
          dns-mode: hijack
          enable: true
          stack: mixed
        """;

    [Fact]
    public void Import_MapsAllNineExitsAndBindsEachCredentialToItsOwnReference()
    {
        var imported = Import(Exits);
        Assert.Empty(imported.Warnings);
        Assert.Empty(imported.StrippedManagedKeys);
        Assert.Equal(9, imported.ExtractedSecrets.Count);

        Assert.Collection(imported.Configuration.Exits,
            exit => CheckExit(exit, "Shadowsocks", "203.0.113.1", 8388, "synthetic-ss #1",
                ShadowsocksExitOptions.Create("aes-256-gcm", false, "obfs", "tls", "cdn.example.com").Value, udp: false),
            exit => CheckExit(exit, "Trojan", "203.0.113.2", 443, "synthetic-trojan-password",
                TrojanExitOptions.Create("trojan.example.com", ["h2", "http/1.1"],
                    network: "ws", wsPath: "/stream", wsHost: "edge.example.com").Value),
            exit => CheckExit(exit, "VMess", "203.0.113.3", 443, "12345678-1234-4000-8000-000000000003",
                VMessExitOptions.Create("aes-128-gcm", 7, tls: true, serverName: "vmess.example.com",
                    network: "grpc", grpcServiceName: "tunnel").Value),
            exit => CheckExit(exit, "VLess", "203.0.113.4", 443, "12345678-1234-4000-8000-000000000004",
                VLessExitOptions.Create("xtls-rprx-vision", tls: true, serverName: "vless.example.com",
                    clientFingerprint: "chrome", realityPublicKey: "syntheticPublicKey", realityShortId: "deadbeef").Value),
            exit => CheckExit(exit, "Hysteria", "203.0.113.5", 8443, "synthetic-hysteria-password",
                Hysteria2ExitOptions.Create("hy.example.com", ["h3"], obfs: "salamander", up: "50 Mbps", down: "100 Mbps").Value),
            exit => CheckExit(exit, "WireGuard", "203.0.113.6", 51820, "syntheticPrivateKey==",
                WireGuardExitOptions.Create(
                    "10.0.0.2",
                    "syntheticPeerKey==",
                    "fd00::2",
                    1420,
                    [0, 127, 255],
                    udp: true,
                    persistentKeepalive: 25,
                    remoteDnsResolve: true,
                    dns: ["1.1.1.1", "https://dns.example.com/dns-query"],
                    allowedIps: [NetworkCidr.Create("0.0.0.0/0").Value, NetworkCidr.Create("::/0").Value]).Value,
                preSharedKey: "syntheticPreSharedKey=="),
            exit => CheckExit(exit, "Socks", "203.0.113.7", 1080, "synthetic-socks-password",
                Socks5ExitOptions.Create("alice", tls: true, udp: false).Value, udp: false),
            exit => CheckExit(exit, "Web", "203.0.113.8", 8443, "synthetic-http-password",
                HttpExitOptions.Create("bob", tls: true, skipCertVerify: true, sni: "web.example.com").Value),
            exit => CheckExit(exit, "Tuic", "203.0.113.9", 443, "12345678-1234-4000-8000-000000000009",
                TuicExitOptions.Create("tuic.example.com", ["h3"], congestionController: "bbr",
                    udpRelayMode: "native", reduceRtt: true).Value));

        void CheckExit(ExitSpec exit, string name, string server, int port, string credential,
            ExitProtocolOptions options, bool udp = true, string? preSharedKey = null)
        {
            Assert.Equal(name, exit.Name.Value);
            Assert.Equal(server, exit.Server.Value);
            Assert.Equal(port, exit.Port.Value);
            Assert.Equal(udp, exit.Udp);
            Assert.Equal(options.Protocol, exit.Protocol);
            Assert.Equal(options, exit.Options);
            Assert.NotNull(exit.SecretRef);
            var decoded = ExitSecretEnvelopeCodec.Decode(exit.Protocol, imported.ExtractedSecrets[exit.SecretRef.Value]);
            Assert.True(decoded.IsSuccess);
            Assert.Equal(credential, decoded.Value.Primary);
            Assert.Equal(preSharedKey, decoded.Value.PreSharedKey);
        }
    }

    [Fact]
    public void Import_SeparatesSubscriptionUrlsFromLocalPathsAndHealthChecks()
    {
        var imported = Import(Providers);
        Assert.Equal(2, imported.ExtractedSecrets.Count);
        Assert.Contains("cache", Assert.Single(imported.Warnings), StringComparison.Ordinal);

        var proxies = imported.Configuration.ProxyProviders;
        Assert.Equal(["Subscription", "Offline"], proxies.Select(p => p.Name.Value));
        Assert.Equal(ProviderSourceKind.Remote, proxies[0].SourceKind);
        Assert.Null(proxies[0].RemoteUrl);
        Assert.Null(proxies[0].LocalFilePath);
        Assert.Equal(ProxyUrl, imported.ExtractedSecrets[Assert.IsType<SecretReference>(proxies[0].RemoteUrlSecretRef)]);
        Assert.Equal(3600, proxies[0].RefreshIntervalSeconds);
        Assert.Equal("https://check.example.com/ping", proxies[0].HealthCheckUrl?.Value);
        Assert.Equal(120, proxies[0].HealthCheckIntervalSeconds);
        Assert.False(proxies[0].HealthCheckLazy);
        Assert.Equal(ProviderSourceKind.LocalFile, proxies[1].SourceKind);
        Assert.Equal("proxies/local.yaml", proxies[1].LocalFilePath?.Value);
        Assert.Null(proxies[1].RemoteUrlSecretRef);
        Assert.Null(proxies[1].RemoteUrl);

        var rules = imported.Configuration.RuleProviders;
        Assert.Equal(["Domains", "Networks", "Custom"], rules.Select(p => p.Name.Value));
        Assert.Equal(ProviderSourceKind.Remote, rules[0].SourceKind);
        Assert.Null(rules[0].RemoteUrl);
        Assert.Null(rules[0].LocalFilePath);
        Assert.Equal(RuleUrl, imported.ExtractedSecrets[Assert.IsType<SecretReference>(rules[0].RemoteUrlSecretRef)]);
        Assert.Equal(7200, rules[0].RefreshIntervalSeconds);
        Assert.Equal(RuleSetBehavior.Domain, rules[0].Behavior);
        Assert.Equal(RuleSetFormat.Structured, rules[0].Format);
        Assert.Equal(ProviderSourceKind.LocalFile, rules[1].SourceKind);
        Assert.Equal("rules/local.txt", rules[1].LocalFilePath?.Value);
        Assert.Null(rules[1].RemoteUrlSecretRef);
        Assert.Null(rules[1].RemoteUrl);
        Assert.Equal(RuleSetBehavior.IpCidr, rules[1].Behavior);
        Assert.Equal(RuleSetFormat.PlainText, rules[1].Format);
        Assert.Equal(RuleSetBehavior.Classical, rules[2].Behavior);
        Assert.Equal(RuleSetFormat.Structured, rules[2].Format);
    }

    [Fact]
    public void Import_PreservesGroupMembershipAndHealthCheckSettings()
    {
        var groups = Import(Exits + "\n" + Providers + "\n" + Routing).Configuration.ProxyGroups;
        Assert.Equal(["Choose", "Fast", "Backup", "Pool"], groups.Select(group => group.Name.Value));
        Assert.Equal(ProxyGroupKind.Select, groups[0].Kind);
        Assert.Equal(["Fast", "Backup", "Pool", "DIRECT"], groups[0].Proxies.Select(p => p.Value));
        Assert.Equal(ProxyGroupKind.UrlTest, groups[1].Kind);
        Assert.Empty(groups[1].Proxies);
        Assert.Equal(["Subscription", "Offline"], groups[1].UseProviders.Select(p => p.Value));
        Assert.Equal("https://check.example.com/ping", groups[1].HealthCheckUrl?.Value);
        Assert.Equal(60, groups[1].HealthCheckIntervalSeconds);
        Assert.Equal(2000, groups[1].HealthCheckTimeoutMs);
        Assert.False(groups[1].Lazy);
        Assert.Equal(ProxyGroupKind.Fallback, groups[2].Kind);
        Assert.Equal(["Trojan", "Web"], groups[2].Proxies.Select(p => p.Value));
        Assert.Equal(180, groups[2].HealthCheckIntervalSeconds);
        Assert.Equal(ProxyGroupKind.LoadBalance, groups[3].Kind);
        Assert.Equal(["Socks", "VMess"], groups[3].Proxies.Select(p => p.Value));
        Assert.Equal("round-robin", groups[3].LoadBalanceStrategy);
    }

    [Fact]
    public void Import_PreservesMatcherOrderTargetsAndNestedConditions()
    {
        var rules = Import(Exits + "\n" + Providers + "\n" + Routing).Configuration.Rules;
        Assert.Collection(rules,
            rule => CheckLeaf(rule, RuleKind.Domain, "one.example.com", "Choose"),
            rule => CheckLeaf(rule, RuleKind.DomainSuffix, "internal.example.com", "DIRECT"),
            rule => CheckLeaf(rule, RuleKind.DomainKeyword, "tracking", "REJECT"),
            rule => CheckLeaf(rule, RuleKind.IpCidr, "192.0.2.0/24", "Backup", noResolve: true),
            rule => CheckLeaf(rule, RuleKind.IpCidr6, "2001:db8::/32", "Fast", noResolve: true),
            rule => CheckLeaf(rule, RuleKind.GeoIp, "US", "Pool", noResolve: true),
            rule => CheckLeaf(rule, RuleKind.GeoSite, "private", "DIRECT"),
            rule => CheckLeaf(rule, RuleKind.RuleSet, "Domains", "Choose"),
            rule => Assert.Equal(CompoundRoutingRule.Create(RuleKind.And,
                [
                    LeafRuleCondition.Create(RuleKind.Network, "TCP").Value,
                    CompoundRuleCondition.Create(RuleKind.Or,
                    [
                        LeafRuleCondition.Create(RuleKind.IpCidr, "198.51.100.0/24", noResolve: true).Value,
                        CompoundRuleCondition.Create(RuleKind.Not,
                            [LeafRuleCondition.Create(RuleKind.Domain, "skip.example.com").Value]).Value,
                    ]).Value,
                ], ProxyName.Create("Fast").Value).Value, rule),
            rule => CheckLeaf(rule, RuleKind.Match, null, "DIRECT"));

        static void CheckLeaf(RoutingRule rule, RuleKind kind, string? value, string target, bool noResolve = false)
        {
            var leaf = Assert.IsType<LeafRoutingRule>(rule);
            Assert.Equal(kind, leaf.Kind);
            Assert.Equal(value, leaf.Value);
            Assert.Equal(target, leaf.Target.Value);
            Assert.Equal(noResolve, leaf.NoResolve);
        }
    }

    [Fact]
    public void Import_StripsOnlyManagedKeysAndDiscardsTheControllerSecret()
    {
        var imported = Import(Managed);
        string[] expected =
        [
            "external-controller", "external-controller-unix", "external-controller-tls",
            "external-controller-cors", "external-controller-pipe", "external-doh-server",
            "external-ui", "external-ui-name", "external-ui-url", "secret",
            "geo-auto-update", "geox-url", "tun.dns-mode",
        ];
        Assert.Equal(expected.Order(StringComparer.Ordinal), imported.StrippedManagedKeys.Order(StringComparer.Ordinal));
        Assert.Empty(imported.ExtractedSecrets);
        Assert.Empty(imported.Warnings);
        Assert.True(imported.Configuration.Tunnel.Enable);
        Assert.Equal(TunnelStack.Hybrid, imported.Configuration.Tunnel.Stack);
    }

    [Fact]
    public void Import_WarnsWithoutRepeatingUnknownFieldNamesThatMatchCredentials()
    {
        var imported = Import($$"""
            secret: {{ControllerSecret}}
            proxies: [{name: Exit, type: http, server: proxy.example.com, port: 8080, password: synthetic-exit-password}]
            {{ControllerSecret}}: ignored
            synthetic-exit-password: ignored
            """);
        Assert.Equal(2, imported.Warnings.Count);
        var secretPayload = Assert.Single(imported.ExtractedSecrets).Value;
        Assert.Equal("synthetic-exit-password", ExitSecretEnvelopeCodec.Decode(ExitProtocol.Http, secretPayload).Value.Primary);
    }

    [Fact]
    public void Import_Compile_Verify_ResolvesExitCredentialsAndMaterializesProvidersUnderTheExpectedRoot()
    {
        var imported = Import(Managed + "\n" + Exits + "\n" + Providers + "\n" + Routing);
        Assert.Equal(11, imported.ExtractedSecrets.Count);
        Assert.NotEmpty(imported.Warnings);
        Assert.NotEmpty(imported.StrippedManagedKeys);
        var compiled = new MihomoConfigCompiler().Compile(imported.Configuration, imported.ExtractedSecrets,
            materializedProviderRootPath: ProviderRoot);
        Assert.True(compiled.IsSuccess);
        var payload = compiled.Value.Payload;
        Assert.True(new MihomoConfigVerifier().Verify(payload, ProviderRoot).IsSuccess);
        Assert.Contains(ProviderRoot + "/proxy/", payload, StringComparison.Ordinal);
        Assert.Contains(ProviderRoot + "/rule/", payload, StringComparison.Ordinal);
        Assert.Contains("geo-auto-update: false", payload, StringComparison.Ordinal);
        Assert.Contains("dns-mode: disabled", payload, StringComparison.Ordinal);
        Assert.DoesNotContain(ControllerSecret, payload, StringComparison.Ordinal);
        Assert.DoesNotContain("synthetic-proxy-token", payload, StringComparison.Ordinal);
        Assert.DoesNotContain("synthetic-rule-token", payload, StringComparison.Ordinal);
        Assert.All(imported.Configuration.Exits, exit =>
        {
            Assert.NotNull(exit.SecretRef);
            var decoded = ExitSecretEnvelopeCodec.Decode(exit.Protocol, imported.ExtractedSecrets[exit.SecretRef.Value]).Value;
            Assert.Contains(decoded.Primary, payload, StringComparison.Ordinal);
            if (decoded.PreSharedKey is not null)
            {
                Assert.Contains(decoded.PreSharedKey, payload, StringComparison.Ordinal);
            }
        });
        Assert.DoesNotContain("schemaVersion", payload, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("tproxy-port: 7893")]
    [InlineData("redir-port: 7892")]
    [InlineData("REDIR-PORT: 0")]
    [InlineData("ignored: &defaults value")]
    [InlineData("ignored: *defaults")]
    [InlineData("ignored:\n  <<: {mode: direct}")]
    [InlineData("ignored: {'<<': {mode: direct}}")]
    [InlineData("mode: direct\nmode: global")]
    [InlineData("mode: direct\nMODE: global")]
    [InlineData("tun:\n  enable: true\n  enable: false")]
    [InlineData("tun: {enable: true, enable: false}")]
    [InlineData("ignored: [unclosed")]
    [InlineData("ignored: 'unterminated")]
    [InlineData("mode: rule\n---\nmode: direct")]
    [InlineData("mixed-port: 65536")]
    [InlineData("dns: {listen: '0.0.0.0:53'}")]
    [InlineData("tun: {route-address: [192.0.2.0/33]}")]
    [InlineData("rules: ['IP-CIDR,192.0.2.0/33,DIRECT']")]
    [InlineData("rules: ['IP-CIDR6,2001:db8::/129,DIRECT']")]
    [InlineData("rules: ['UNKNOWN,example.com,DIRECT']")]
    [InlineData("rules: ['DOMAIN,example.com,DIRECT,no-resolve']")]
    [InlineData("rules: ['AND,((NETWORK,TCP)),DIRECT']")]
    [InlineData("rules: ['NOT,((MATCH,DIRECT)),DIRECT']")]
    [InlineData("rules: ['OR,((NETWORK,TCP),(NETWORK,UDP),DIRECT']")]
    public void Import_RejectsUnsafeOrMalformedDocumentsWithoutDisclosingControllerSecret(string snippet)
    {
        AssertInvalid($"secret: {ControllerSecret}\n{snippet}");
    }

    [Theory]
    [InlineData("")]
    [InlineData("   \n  \r\n ")]
    [InlineData("# empty document\n")]
    public void Import_RejectsMissingDocuments(string input) => AssertInvalid(input);

    [Theory]
    [InlineData("type: tuic, port: 443, uuid: first-credential, password: second-credential")]
    [InlineData("type: trojan, port: 443, password: first-credential, private-key: second-credential")]
    [InlineData("type: vmess, port: 443, password: first-credential")]
    [InlineData("type: unknown, port: 443, password: first-credential")]
    [InlineData("type: http, port: 0, password: first-credential")]
    [InlineData("type: http, port: 65536, password: first-credential")]
    [InlineData("type: http, port: 443, password: first-credential, password: second-credential")]
    public void Import_RejectsInvalidExitsWithoutDisclosingEitherCredential(string fields)
    {
        AssertInvalid($"secret: {ControllerSecret}\nproxies: [{{name: Exit, server: proxy.example.com, {fields}}}]",
            "first-credential", "second-credential");
    }

    [Theory]
    [InlineData("proxy-providers", "")]
    [InlineData("rule-providers", "behavior: domain")]
    public void Import_RefusesUnsupportedProviderHeadersWithoutDisclosingAuthorizationOrUrl(string section, string options)
    {
        AssertInvalid($"""
            {section}:
              Feed:
                type: http
                url: {ProxyUrl}
                header:
                  Authorization: ['Bearer synthetic-header-token']
                {options}
            """, "synthetic-header-token", "synthetic-proxy-token");
    }

    [Fact]
    public void Import_RedactsReferenceErrorsThatWouldQuoteSensitiveValues()
    {
        AssertInvalid($"secret: {ControllerSecret}\nrules: ['MATCH,{ControllerSecret}']");
        AssertInvalid("""
            proxies: [{name: Web, type: http, server: proxy.example.com, port: 8080, password: synthetic-exit-password}]
            rules: ['MATCH,synthetic-exit-password']
            """, "synthetic-exit-password");
    }

    [Fact]
    public void Import_EnforcesFourMiBInUtf8IncludingComments()
    {
        const int limit = 4 * 1024 * 1024;
        const string prefix = "secret: " + ControllerSecret + "\n#";
        var atLimit = prefix + new string('x', limit - prefix.Length);
        Import(atLimit);
        AssertInvalid(atLimit + "x");
        AssertInvalid(atLimit[..^1] + "é");
    }

    [Fact]
    public void Import_BoundsYamlDepthEvenUnderIgnoredKeys()
    {
        static string Nested(int levels) =>
            $"secret: {ControllerSecret}\nignored: " + new string('[', levels) + "value" + new string(']', levels);

        Assert.Single(Import(Nested(15)).Warnings);
        AssertInvalid(Nested(16));
    }

    [Fact]
    public void Import_BoundsRecursiveRuleDepthIndependentlyOfYamlDepth()
    {
        var expression = "DOMAIN,example.com";
        for (var depth = 0; depth < 8; depth++)
        {
            expression = $"NOT,(({expression}))";
        }

        Assert.Single(Import($"rules: ['{expression},DIRECT']").Configuration.Rules);
        AssertInvalid($"secret: {ControllerSecret}\nrules: ['NOT,(({expression})),DIRECT']");
    }

    private static void AssertInvalid(string yaml, params string[] credentials)
    {
        var result = new MihomoConfigImporter().Import(yaml, Clock);
        Assert.True(result.IsFailure);
        var error = Assert.IsType<InvalidValueError>(result.Error);
        Assert.False(string.IsNullOrWhiteSpace(error.Message));
        foreach (var credential in credentials.Append(ControllerSecret))
        {
            Assert.DoesNotContain(credential, error.Message, StringComparison.Ordinal);
            Assert.DoesNotContain(credential, error.Detail ?? string.Empty, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Import_RejectsSuspendedBinaryMrsRuleProviderFormat()
    {
        const string yaml = """
            rule-providers:
              Blocked:
                type: file
                path: rules/blocked.mrs
                behavior: domain
                format: mrs
            rules:
              - MATCH,DIRECT
            """;
        var result = new MihomoConfigImporter().Import(yaml, Clock);
        Assert.IsType<InvalidValueError>(result.Error);
    }

    [Fact]
    public void Import_WireGuardPreSharedKeyIsolationAndUnsupportedFieldNameDiagnostics()
    {
        // Zero persistent-keepalive normalizes cleanly to null; pre-shared-key never leaks into canonical snapshot.
        const string wgYaml = """
            proxies:
              - name: WG-PSK
                type: wireguard
                server: 203.0.113.10
                port: 51820
                ip: 10.10.0.2/32
                private-key: syntheticPrivKey==
                public-key: syntheticPubKey==
                pre-shared-key: syntheticPskSecret==
                persistent-keepalive: 0
            """;
        var imported = Import(wgYaml);
        var snapshot = CanonicalConfigJsonCodec.Serialize(imported.Configuration);
        Assert.DoesNotContain("syntheticPrivKey==", snapshot, StringComparison.Ordinal);
        Assert.DoesNotContain("syntheticPskSecret==", snapshot, StringComparison.Ordinal);
        var wgExit = Assert.Single(imported.Configuration.Exits);
        var wgOpts = Assert.IsType<WireGuardExitOptions>(wgExit.Options);
        Assert.Null(wgOpts.PersistentKeepalive);

        // pre-shared-key on non-WireGuard or without private-key is rejected.
        var nonWgPsk = new MihomoConfigImporter().Import("""
            proxies:
              - name: BadTrojan
                type: trojan
                server: 203.0.113.10
                port: 443
                password: pass
                pre-shared-key: syntheticPskSecret==
            """, Clock);
        Assert.IsType<InvalidValueError>(nonWgPsk.Error);

        var orphanPsk = new MihomoConfigImporter().Import("""
            proxies:
              - name: BadWG
                type: wireguard
                server: 203.0.113.10
                port: 51820
                ip: 10.10.0.2
                public-key: syntheticPubKey==
                pre-shared-key: syntheticPskSecret==
            """, Clock);
        Assert.IsType<InvalidValueError>(orphanPsk.Error);

        // Unsupported nested field names are surfaced when safe, and omitted if matching a secret value.
        var namedUnsupported = new MihomoConfigImporter().Import("""
            proxies:
              - name: BadField
                type: wireguard
                server: 203.0.113.10
                port: 51820
                ip: 10.10.0.2
                private-key: syntheticPrivKey==
                public-key: syntheticPubKey==
                unknown-wg-field: true
            """, Clock);
        Assert.IsType<InvalidValueError>(namedUnsupported.Error);
        Assert.Contains("'unknown-wg-field'", namedUnsupported.Error.Message, StringComparison.Ordinal);

        var secretKeyUnsupported = new MihomoConfigImporter().Import("""
            proxies:
              - name: RedactedField
                type: trojan
                server: 203.0.113.10
                port: 443
                password: secret-key-name
                secret-key-name: true
            """, Clock);
        Assert.IsType<InvalidValueError>(secretKeyUnsupported.Error);
        Assert.DoesNotContain("secret-key-name", secretKeyUnsupported.Error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Import_NormalizesLegacyGlobalGroupAndEnforcesGlobalTarget()
    {
        var withLegacyGlobal = Import("""
            mode: global
            proxies:
              - {name: EdgeA, type: socks5, server: edge-a.example.test, port: 1080, tls: true}
              - {name: EdgeB, type: socks5, server: edge-b.example.test, port: 1080, tls: true}
            proxy-groups:
              - name: GLOBAL
                type: select
                proxies: [DIRECT, EdgeB, EdgeA]
              - name: Primary
                type: select
                proxies: [EdgeA, EdgeB]
            """);
        Assert.Equal(RoutingMode.Global, withLegacyGlobal.Configuration.Basic.Mode);
        Assert.Equal("EdgeB", withLegacyGlobal.Configuration.Basic.GlobalTarget?.Value);
        Assert.Single(withLegacyGlobal.Configuration.ProxyGroups);
        Assert.Equal("Primary", withLegacyGlobal.Configuration.ProxyGroups[0].Name.Value);
        Assert.Contains(withLegacyGlobal.Warnings, w => w.Contains("basic.globalTarget", StringComparison.Ordinal));

        var withoutLegacyGlobal = Import("""
            mode: global
            proxies:
              - {name: EdgeA, type: socks5, server: edge-a.example.test, port: 1080, tls: true}
            proxy-groups:
              - name: Primary
                type: select
                proxies: [EdgeA]
            """);
        Assert.Equal("Primary", withoutLegacyGlobal.Configuration.Basic.GlobalTarget?.Value);
        Assert.Contains(withoutLegacyGlobal.Warnings, w => w.Contains("basic.globalTarget", StringComparison.Ordinal));

        var emptyGlobal = new MihomoConfigImporter().Import("mode: global\n", Clock);
        Assert.True(emptyGlobal.IsFailure);
        Assert.IsType<GlobalTargetRequiredError>(emptyGlobal.Error);

        var danglingRule = Import("""
            mode: rule
            proxies:
              - {name: EdgeA, type: socks5, server: edge-a.example.test, port: 1080, tls: true}
            proxy-groups:
              - name: GLOBAL
                type: select
                proxies: [MissingGroup]
            """);
        Assert.Null(danglingRule.Configuration.Basic.GlobalTarget);
        Assert.Contains(danglingRule.Warnings, w => w.Contains("did not match any imported proxy", StringComparison.Ordinal));

        var danglingGlobal = Import("""
            mode: global
            proxies:
              - {name: EdgeA, type: socks5, server: edge-a.example.test, port: 1080, tls: true}
            proxy-groups:
              - name: GLOBAL
                type: select
                proxies: [MissingGroup]
            """);
        Assert.Equal("EdgeA", danglingGlobal.Configuration.Basic.GlobalTarget?.Value);
        Assert.Contains(danglingGlobal.Warnings, w => w.Contains("did not match any imported proxy", StringComparison.Ordinal));
        Assert.Contains(danglingGlobal.Warnings, w => w.Contains("Selected 'EdgeA' as basic.globalTarget instead", StringComparison.Ordinal));
    }

    private static EngineConfigImportResult Import(string yaml)
    {
        var result = new MihomoConfigImporter().Import(yaml, Clock);
        Assert.True(result.IsSuccess, result.IsFailure ? result.Error.Message : null);
        var imported = result.Value;
        Assert.DoesNotContain(ControllerSecret, imported.ExtractedSecrets.Values);

        // Inspect concrete options and nested conditions too. Their base types omit protocol and matcher fields.
        var visible = PublicStrings(imported.Configuration)
            .Concat(imported.Warnings)
            .Concat(imported.StrippedManagedKeys)
            .Append(imported.ToString())
            .ToArray();
        foreach (var credential in imported.ExtractedSecrets.Values.Append(ControllerSecret)
                     .Append("synthetic-proxy-token").Append("synthetic-rule-token"))
        {
            Assert.DoesNotContain(visible, value => value.Contains(credential, StringComparison.Ordinal));
        }

        return imported;
    }

    private static IEnumerable<string> PublicStrings(object? value) => value switch
    {
        null => [],
        string text => [text],
        IEnumerable items => items.Cast<object?>().SelectMany(PublicStrings),
        _ => value.GetType().GetProperties(BindingFlags.Public | BindingFlags.Instance)
            .SelectMany(property => PublicStrings(property.GetValue(value))),
    };

    private sealed class FixedTimeProvider(DateTimeOffset initialUtc) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => initialUtc;
    }
}
