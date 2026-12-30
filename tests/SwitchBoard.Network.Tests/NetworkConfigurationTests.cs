using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Configuration;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Domain.Routing;
using SwitchBoard.Network.Internal.Configuration;

namespace SwitchBoard.Network.Tests;

public sealed class NetworkConfigurationTests
{
    private static readonly DateTimeOffset BaseUtc = new(2026, 12, 12, 0, 0, 0, TimeSpan.Zero);

    private static readonly string ValidDigestHex =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    [Fact]
    public void PrimitiveValueObjects_ValidateBoundsAndRejectHostileInput()
    {
        var clock = new FixedTimeProvider(BaseUtc);

        var configId = NetworkConfigurationId.New(clock);
        Assert.Equal(7, configId.Value.Version);
        Assert.True(NetworkConfigurationId.Create(configId.Value).IsSuccess);
        Assert.IsType<InvalidValueError>(NetworkConfigurationId.Create(Guid.Empty).Error);

        Assert.False(ProxyPort.Disabled.IsEnabled);
        Assert.True(ProxyPort.Default.IsEnabled);
        Assert.Same(ProxyPort.Disabled, ProxyPort.Create(0).Value);
        Assert.Same(ProxyPort.Default, ProxyPort.Create(7890).Value);
        Assert.Equal(1, ProxyPort.Create(1).Value.Value);
        Assert.Equal(65535, ProxyPort.Create(65535).Value.Value);
        Assert.IsType<InvalidValueError>(ProxyPort.Create(-1).Error);
        Assert.IsType<InvalidValueError>(ProxyPort.Create(65536).Error);

        Assert.Equal(1, ListenPort.Create(1).Value.Value);
        Assert.Equal(65535, ListenPort.Create(65535).Value.Value);
        Assert.IsType<InvalidValueError>(ListenPort.Create(0).Error);
        Assert.IsType<InvalidValueError>(ListenPort.Create(-5).Error);
        Assert.IsType<InvalidValueError>(ListenPort.Create(65536).Error);

        Assert.Same(BindHost.Loopback, BindHost.Create("127.0.0.1").Value);
        Assert.Same(BindHost.LoopbackIpv6, BindHost.Create("::1").Value);
        Assert.Same(BindHost.Wildcard, BindHost.Create("*").Value);
        var nonLoopbackBind = BindHost.Create("203.0.113.5").Value;
        Assert.False(nonLoopbackBind.IsLoopback);
        Assert.Equal("203.0.113.5", nonLoopbackBind.Value);
        Assert.IsType<InvalidValueError>(BindHost.Create(null).Error);
        Assert.IsType<InvalidValueError>(BindHost.Create(" ").Error);
        Assert.IsType<InvalidValueError>(BindHost.Create("example.com").Error);
        Assert.IsType<InvalidValueError>(BindHost.Create("01.2.3.4").Error);
        Assert.IsType<InvalidValueError>(BindHost.Create("127.0.0.1\n").Error);

        Assert.Equal("en0", NetworkInterfaceName.Create("en0").Value.Value);
        Assert.Equal("utun9", NetworkInterfaceName.Create("utun9").Value.Value);
        Assert.Equal("en0_v-1.2", NetworkInterfaceName.Create("en0_v-1.2").Value.Value);
        Assert.IsType<InvalidValueError>(NetworkInterfaceName.Create(null).Error);
        Assert.IsType<InvalidValueError>(NetworkInterfaceName.Create(string.Empty).Error);
        Assert.IsType<InvalidValueError>(NetworkInterfaceName.Create("abcdefghijklmnop").Error);
        Assert.IsType<InvalidValueError>(NetworkInterfaceName.Create("en 0").Error);
        Assert.IsType<InvalidValueError>(NetworkInterfaceName.Create("en0/1").Error);

        Assert.Same(ProxyName.Direct, ProxyName.Create("DIRECT").Value);
        Assert.Same(ProxyName.Reject, ProxyName.Create("REJECT").Value);
        Assert.True(ProxyName.Direct.IsBuiltIn);
        Assert.True(ProxyName.Reject.IsBuiltIn);
        var trimmedProxy = ProxyName.Create("  Exit-One  ").Value;
        Assert.Equal("Exit-One", trimmedProxy.Value);
        Assert.False(trimmedProxy.IsBuiltIn);
        Assert.IsType<InvalidValueError>(ProxyName.Create(" ").Error);
        Assert.IsType<InvalidValueError>(ProxyName.Create("bad#name").Error);
        Assert.IsType<InvalidValueError>(ProxyName.Create("bad,name").Error);
        Assert.IsType<InvalidValueError>(ProxyName.Create("bad\u202Ename").Error);
        Assert.IsType<InvalidValueError>(ProxyName.Create(new string('a', NetworkLimits.MaxNameLength + 1)).Error);

        var groupName = GroupName.Create("Proxy").Value;
        Assert.Equal("Proxy", groupName.ToProxyName().Value);
        Assert.IsType<ReservedNameError>(GroupName.Create("DIRECT").Error);
        Assert.IsType<ReservedNameError>(GroupName.Create("reject").Error);
        Assert.IsType<ReservedNameError>(GroupName.Create("PASS").Error);
        Assert.IsType<ReservedNameError>(GroupName.Create("GLOBAL").Error);
        Assert.IsType<ReservedNameError>(GroupName.Create("global").Error);
        Assert.IsType<InvalidValueError>(GroupName.Create("bad#group").Error);
        Assert.IsType<InvalidValueError>(GroupName.Create(" ").Error);

        Assert.Equal("My Sub", ProviderName.Create("My Sub").Value.Value);
        Assert.IsType<InvalidValueError>(ProviderName.Create("sub#1").Error);
        Assert.IsType<InvalidValueError>(ProviderName.Create("sub,1").Error);
        Assert.IsType<InvalidValueError>(ProviderName.Create("sub\x07").Error);

        var ipHost = HostEndpoint.Create("203.0.113.10").Value;
        Assert.True(ipHost.IsIpLiteral);
        var ipv6Host = HostEndpoint.Create("2001:db8::1").Value;
        Assert.True(ipv6Host.IsIpLiteral);
        var dnsHost = HostEndpoint.Create("proxy.example.com").Value;
        Assert.False(dnsHost.IsIpLiteral);
        Assert.IsType<InvalidValueError>(HostEndpoint.Create("bad host").Error);
        Assert.IsType<InvalidValueError>(HostEndpoint.Create("-bad.example.com").Error);
        Assert.IsType<InvalidValueError>(HostEndpoint.Create("198.51.100.1\r\n").Error);
        Assert.IsType<InvalidValueError>(HostEndpoint.Create("123.456").Error);

        var httpsUrl = SafeHttpUrl.Create("https://example.com/sub.yaml").Value;
        Assert.True(httpsUrl.IsHttps);
        Assert.False(httpsUrl.IsLoopbackHost);
        Assert.True(httpsUrl.IsAllowedHealthCheckUrl);
        var loopbackHttp = SafeHttpUrl.Create("http://127.0.0.1:8080/health").Value;
        Assert.False(loopbackHttp.IsHttps);
        Assert.True(loopbackHttp.IsLoopbackHost);
        Assert.True(loopbackHttp.IsAllowedHealthCheckUrl);
        var remoteHttp = SafeHttpUrl.Create("http://example.com/sub.yaml").Value;
        Assert.False(remoteHttp.IsAllowedHealthCheckUrl);
        Assert.IsType<InvalidValueError>(SafeHttpUrl.Create("ftp://example.com/sub.yaml").Error);
        Assert.IsType<InvalidValueError>(SafeHttpUrl.Create("https://example.com/a b").Error);
        Assert.IsType<InvalidValueError>(SafeHttpUrl.Create("https://example.com/\u202E").Error);
        Assert.IsType<InvalidValueError>(SafeHttpUrl.Create("/relative/path").Error);

        Assert.Equal("proxies/sub.yaml", SafeRelativeFilePath.Create("proxies/sub.yaml").Value.Value);
        Assert.IsType<InvalidValueError>(SafeRelativeFilePath.Create("/etc/passwd").Error);
        Assert.IsType<InvalidValueError>(SafeRelativeFilePath.Create("../evil.yaml").Error);
        Assert.IsType<InvalidValueError>(SafeRelativeFilePath.Create("proxies/../evil.yaml").Error);
        Assert.IsType<InvalidValueError>(SafeRelativeFilePath.Create("proxies\\sub.yaml").Error);
        Assert.IsType<InvalidValueError>(SafeRelativeFilePath.Create(" proxies/sub.yaml").Error);
        Assert.IsType<InvalidValueError>(SafeRelativeFilePath.Create("proxies/sub\u202E.yaml").Error);

        var secretRef = SecretReference.New(clock);
        Assert.Equal(7, secretRef.Value.Version);
        Assert.StartsWith("secret-ref:", secretRef.ToString(), StringComparison.Ordinal);
        Assert.True(SecretReference.Create(secretRef.Value).IsSuccess);
        Assert.IsType<InvalidValueError>(SecretReference.Create(Guid.Empty).Error);

        Assert.Equal(ValidDigestHex, ContentDigest.Create(ValidDigestHex).Value.Value);
        Assert.IsType<InvalidValueError>(ContentDigest.Create(ValidDigestHex.ToUpperInvariant()).Error);
        Assert.IsType<InvalidValueError>(ContentDigest.Create(ValidDigestHex[..63]).Error);
        Assert.IsType<InvalidValueError>(ContentDigest.Create(new string('g', 64)).Error);
        Assert.IsType<InvalidValueError>(ContentDigest.Create(null).Error);

        Assert.Same(ConfigRevisionNumber.Initial, ConfigRevisionNumber.Create(1).Value);
        Assert.Equal(2L, ConfigRevisionNumber.Initial.Next().Value);
        Assert.IsType<InvalidValueError>(ConfigRevisionNumber.Create(0).Error);
        Assert.IsType<InvalidValueError>(ConfigRevisionNumber.Create(-1).Error);
    }

    [Theory]
    [InlineData("0.0.0.0:53", false)]
    [InlineData("198.51.100.10:53", false)]
    [InlineData("203.0.113.1:5353", false)]
    [InlineData("localhost:53", false)]
    [InlineData("::1:53", false)]
    [InlineData("[127.0.0.1]:53", false)]
    [InlineData("127.0.0.1:0", false)]
    [InlineData("127.0.0.1:65536", false)]
    [InlineData("127.0.0.1:53", true)]
    [InlineData("127.0.0.1:5353", true)]
    [InlineData("[::1]:5353", true)]
    public void LoopbackListenEndpoint_RequiresStrictLoopbackLiteralAndValidPort(string raw, bool expectedValid)
    {
        var result = LoopbackListenEndpoint.Create(raw);
        Assert.Equal(expectedValid, result.IsSuccess);
        if (!expectedValid)
        {
            Assert.IsType<InvalidValueError>(result.Error);
        }
    }

    [Fact]
    public void SyntheticIpPool_ExposesHostOneAndSessionDns_AndRejectsGuardLinkOverlap()
    {
        var validPool = SyntheticIpPool.Create("198.18.0.0/16");
        Assert.True(validPool.IsSuccess);
        Assert.Equal("198.18.0.1/16", validPool.Value.HostOneCidr);
        Assert.Equal("198.18.0.2", validPool.Value.SessionDnsIpv4);

        var overlappingSupernet = SyntheticIpPool.Create("198.18.0.0/15");
        Assert.True(overlappingSupernet.IsFailure);
        Assert.IsType<GuardLinkOverlapError>(overlappingSupernet.Error);

        var overlapping24 = SyntheticIpPool.Create("198.19.255.0/24");
        Assert.True(overlapping24.IsFailure);
        Assert.IsType<GuardLinkOverlapError>(overlapping24.Error);

        Assert.IsType<InvalidValueError>(SyntheticIpPool.Create("198.18.0.0/11").Error);
        Assert.IsType<InvalidValueError>(SyntheticIpPool.Create("198.18.0.0/25").Error);
        Assert.IsType<InvalidValueError>(SyntheticIpPool.Create("fd00::/16").Error);
    }

    [Fact]
    public void NetworkCidrAndCidrAlgebra_HandleNormalizationUnionSubtractionAndZeroNetworks()
    {
        var normalizedV4 = NetworkCidr.Create("198.51.100.42/24").Value;
        Assert.Equal("198.51.100.0/24", normalizedV4.Value);
        Assert.Equal("198.51.100.1/24", normalizedV4.DeriveHostOneCidr());
        Assert.Equal("198.51.100.2", normalizedV4.DeriveHostTwoIp());
        Assert.False(normalizedV4.IsZeroNetwork);

        var normalizedV6 = NetworkCidr.Create("2001:db8::1/32").Value;
        Assert.Equal("2001:db8::/32", normalizedV6.Value);
        Assert.Null(normalizedV6.DeriveHostOneCidr());
        Assert.Null(normalizedV6.DeriveHostTwoIp());
        Assert.False(normalizedV4.Overlaps(normalizedV6));

        Assert.True(NetworkCidr.Create("0.0.0.0/0").Value.IsZeroNetwork);
        Assert.True(NetworkCidr.Create("0.0.0.0/1").Value.IsZeroNetwork);
        Assert.True(NetworkCidr.Create("::/2").Value.IsZeroNetwork);
        Assert.IsType<InvalidValueError>(NetworkCidr.Create("198.51.100.1").Error);
        Assert.IsType<InvalidValueError>(NetworkCidr.Create("198.51.100.0/33").Error);
        Assert.IsType<InvalidValueError>(NetworkCidr.Create("198.51.100.0/08").Error);
        Assert.IsType<InvalidValueError>(NetworkCidr.Create("::/129").Error);

        // Adjacent prefix union coalesces cleanly.
        var coalescedV4 = CidrAlgebra.SubtractAndNormalizeIpv4(
            [ParseCidr("198.51.100.0/25"), ParseCidr("198.51.100.128/25")],
            []);
        string[] expectedCoalescedV4 = ["198.51.100.0/24"];
        Assert.Equal(expectedCoalescedV4, coalescedV4.Select(static c => c.Value));

        var coalescedV6Zero = CidrAlgebra.SubtractAndNormalizeIpv6(
            [ParseCidr("::/2"), ParseCidr("4000::/2")],
            []);
        var singleV6 = Assert.Single(coalescedV6Zero);
        Assert.Equal("::/1", singleV6.Value);
        Assert.True(CidrAlgebra.IsZeroNetwork(singleV6));

        // Subtraction removes excluded sub-prefix and preserves exact remainder.
        var subtracted = CidrAlgebra.SubtractAndNormalizeIpv4(
            [ParseCidr("198.51.100.0/24")],
            [ParseCidr("198.51.100.0/25")]);
        string[] expectedSubtracted = ["198.51.100.128/25"];
        Assert.Equal(expectedSubtracted, subtracted.Select(static c => c.Value));
        Assert.True(CidrAlgebra.Covers(subtracted, ParseCidr("198.51.100.128/25")));
        Assert.False(CidrAlgebra.Covers(subtracted, ParseCidr("198.51.100.0/24")));

        // Strategy 2 invariant: every default engine split prefix is strictly narrower than its overlapping guard route.
        foreach (var engineRoute in GuardRoutePolicy.DefaultEngineIpv4Routes)
        {
            Assert.False(engineRoute.IsZeroNetwork);
            var overlappingGuard = Assert.Single(GuardRoutePolicy.GuardIpv4Routes, g => g.Overlaps(engineRoute));
            Assert.True(engineRoute.PrefixLength > overlappingGuard.PrefixLength);
        }

        foreach (var engineRoute in GuardRoutePolicy.DefaultEngineIpv6Routes)
        {
            Assert.False(engineRoute.IsZeroNetwork);
            var overlappingGuard = Assert.Single(GuardRoutePolicy.GuardIpv6Routes, g => g.Overlaps(engineRoute));
            Assert.True(engineRoute.PrefixLength > overlappingGuard.PrefixLength);
        }
    }

    [Fact]
    public void ExitProtocolOptions_ValidateAllNineClosedFactoriesAndRejectInvalidInputs()
    {
        var clock = new FixedTimeProvider(BaseUtc);

        var ss = ShadowsocksExitOptions.Create("aes-256-gcm", udp: true, plugin: "obfs", pluginMode: "tls", pluginHost: "cdn.example.com");
        var trojan = TrojanExitOptions.Create(sni: "example.com", alpn: ["h2", "http/1.1"], network: "ws", wsPath: "/ws", wsHost: "example.com");
        var vmess = VMessExitOptions.Create(cipher: "auto", alterId: 0, tls: true, serverName: "vmess.example.com", network: "grpc", grpcServiceName: "tun");
        var vless = VLessExitOptions.Create(flow: "xtls-rprx-vision", serverName: "vless.example.com", clientFingerprint: "chrome", realityPublicKey: "pubKeySample123", realityShortId: "a1b2c3d4");
        var hy2 = Hysteria2ExitOptions.Create(sni: "hy2.example.com", alpn: ["h3"], obfs: "salamander", up: "100 Mbps", down: "200 Mbps");
        var wg = WireGuardExitOptions.Create(
            ip: "10.0.0.2",
            publicKey: "wgPubKeySample==",
            ipv6: "fd00::2",
            mtu: 1420,
            reserved: [1, 2, 3],
            udp: true,
            persistentKeepalive: 25,
            remoteDnsResolve: true,
            dns: ["1.1.1.1", "https://dns.example.com/dns-query"],
            allowedIps: [NetworkCidr.Create("0.0.0.0/0").Value, NetworkCidr.Create("::/0").Value]);
        var socks5 = Socks5ExitOptions.Create(username: "alice", tls: true);
        var http = HttpExitOptions.Create(username: "bob", tls: true, sni: "proxy.example.com");
        var tuic = TuicExitOptions.Create(sni: "tuic.example.com", alpn: ["h3"], congestionController: "bbr", udpRelayMode: "native", reduceRtt: true);

        Assert.True(ss.IsSuccess);
        Assert.True(trojan.IsSuccess);
        Assert.True(vmess.IsSuccess);
        Assert.True(vless.IsSuccess);
        Assert.True(hy2.IsSuccess);
        Assert.True(wg.IsSuccess);
        Assert.True(socks5.IsSuccess);
        Assert.True(http.IsSuccess);
        Assert.True(tuic.IsSuccess);

        ExitSpec[] exits =
        [
            BuildExit(clock, "Exit-SS", ExitProtocol.Shadowsocks, "203.0.113.1", 8388, ss.Value),
            BuildExit(clock, "Exit-Trojan", ExitProtocol.Trojan, "203.0.113.2", 443, trojan.Value),
            BuildExit(clock, "Exit-VMess", ExitProtocol.VMess, "203.0.113.3", 443, vmess.Value),
            BuildExit(clock, "Exit-VLess", ExitProtocol.VLess, "203.0.113.4", 443, vless.Value),
            BuildExit(clock, "Exit-Hy2", ExitProtocol.Hysteria2, "203.0.113.5", 443, hy2.Value),
            BuildExit(clock, "Exit-WG", ExitProtocol.WireGuard, "203.0.113.6", 51820, wg.Value),
            BuildExit(clock, "Exit-Socks5", ExitProtocol.Socks5, "203.0.113.7", 1080, socks5.Value),
            BuildExit(clock, "Exit-Http", ExitProtocol.Http, "203.0.113.8", 8443, http.Value),
            BuildExit(clock, "Exit-Tuic", ExitProtocol.Tuic, "203.0.113.9", 443, tuic.Value),
        ];

        var config = CreateConfig(clock, exits: exits);
        Assert.True(config.IsSuccess);
        Assert.Equal(9, config.Value.Exits.Count);

        // Invalid option cases across all 9 protocol factories.
        Assert.IsType<InvalidValueError>(ShadowsocksExitOptions.Create("  ").Error);
        Assert.IsType<InvalidValueError>(ShadowsocksExitOptions.Create("aes-256-gcm", plugin: "../obfs").Error);
        Assert.IsType<InvalidValueError>(TrojanExitOptions.Create(sni: "bad\r\nsni").Error);
        Assert.IsType<InvalidValueError>(TrojanExitOptions.Create(wsPath: "/ws/../etc").Error);
        Assert.IsType<CollectionCapExceededError>(TrojanExitOptions.Create(alpn: Enumerable.Repeat("h2", 17).ToArray()).Error);
        Assert.IsType<InvalidValueError>(VMessExitOptions.Create(alterId: -1).Error);
        Assert.IsType<InvalidValueError>(VMessExitOptions.Create(cipher: " ").Error);
        Assert.IsType<InvalidValueError>(VLessExitOptions.Create(flow: "bad flow").Error);
        Assert.IsType<InvalidValueError>(VLessExitOptions.Create(realityPublicKey: "bad\nkey").Error);
        Assert.IsType<InvalidValueError>(Hysteria2ExitOptions.Create(obfs: "bad obfs").Error);
        Assert.IsType<InvalidValueError>(Hysteria2ExitOptions.Create(up: "100\nMbps").Error);
        Assert.IsType<InvalidValueError>(WireGuardExitOptions.Create(ip: "fd00::1", publicKey: "wgPubKey==").Error);
        Assert.IsType<InvalidValueError>(WireGuardExitOptions.Create(ip: "10.0.0.2", publicKey: string.Empty).Error);
        Assert.IsType<InvalidValueError>(WireGuardExitOptions.Create(ip: "10.0.0.2", publicKey: "wgPubKey==", ipv6: "10.0.0.1").Error);
        Assert.IsType<InvalidValueError>(WireGuardExitOptions.Create(ip: "10.0.0.2", publicKey: "wgPubKey==", mtu: 1200).Error);
        Assert.IsType<InvalidValueError>(WireGuardExitOptions.Create(ip: "10.0.0.2", publicKey: "wgPubKey==", reserved: [1, 2]).Error);
        Assert.IsType<InvalidValueError>(WireGuardExitOptions.Create(ip: "10.0.0.2", publicKey: "wgPubKey==", persistentKeepalive: 0).Error);
        Assert.IsType<InvalidValueError>(WireGuardExitOptions.Create(ip: "10.0.0.2", publicKey: "wgPubKey==", persistentKeepalive: 65536).Error);
        Assert.IsType<InvalidValueError>(WireGuardExitOptions.Create(ip: "10.0.0.2", publicKey: "wgPubKey==", dns: ["1.1.1.1#Proxy"]).Error);
        Assert.IsType<CollectionCapExceededError>(WireGuardExitOptions.Create(ip: "10.0.0.2", publicKey: "wgPubKey==", dns: Enumerable.Repeat("1.1.1.1", 17).ToArray()).Error);
        Assert.IsType<CollectionCapExceededError>(WireGuardExitOptions.Create(ip: "10.0.0.2", publicKey: "wgPubKey==", allowedIps: Enumerable.Repeat(NetworkCidr.Create("0.0.0.0/0").Value, 65).ToArray()).Error);
        Assert.IsType<InvalidValueError>(ExitSecretMaterial.Create(ExitProtocol.Trojan, "pass", preSharedKey: "psk==").Error);
        Assert.IsType<InvalidValueError>(ExitSecretMaterial.Create(ExitProtocol.WireGuard, "bad key").Error);
        Assert.IsType<InvalidValueError>(ExitSecretMaterial.Create(ExitProtocol.WireGuard, "goodKey==", preSharedKey: "bad psk").Error);
        Assert.IsType<InvalidValueError>(Socks5ExitOptions.Create(username: "bad\x00user").Error);
        Assert.IsType<InvalidValueError>(HttpExitOptions.Create(sni: "bad sni").Error);
        Assert.IsType<InvalidValueError>(TuicExitOptions.Create(congestionController: "bad cc").Error);

        // ExitSpec rejects protocol mismatch and reserved built-in names.
        var mismatch = ExitSpec.Create(
            EntityId.NewGuidV7(clock),
            ProxyName.Create("Mismatch-Exit").Value,
            ExitProtocol.Trojan,
            HostEndpoint.Create("203.0.113.10").Value,
            ListenPort.Create(443).Value,
            udp: true,
            excludeFromAutoProbe: false,
            ss.Value);
        Assert.IsType<ExitOptionsProtocolMismatchError>(mismatch.Error);

        var reserved = ExitSpec.Create(
            EntityId.NewGuidV7(clock),
            ProxyName.Direct,
            ExitProtocol.Shadowsocks,
            HostEndpoint.Create("203.0.113.10").Value,
            ListenPort.Create(8388).Value,
            udp: true,
            excludeFromAutoProbe: false,
            ss.Value);
        Assert.IsType<ReservedNameError>(reserved.Error);
    }

    [Fact]
    public void RoutingRules_EnforceArityNoNestedMatchNoResolveScopeAndMaxDepth8()
    {
        var clock = new FixedTimeProvider(BaseUtc);

        // NoResolve is allowed only on IpCidr, IpCidr6, and GeoIp.
        Assert.True(LeafRoutingRule.Create(RuleKind.IpCidr, "198.51.100.0/24", ProxyName.Direct, noResolve: true).IsSuccess);
        Assert.True(LeafRoutingRule.Create(RuleKind.IpCidr6, "2001:db8::/32", ProxyName.Direct, noResolve: true).IsSuccess);
        Assert.True(LeafRoutingRule.Create(RuleKind.GeoIp, "CN", ProxyName.Direct, noResolve: true).IsSuccess);
        Assert.IsType<InvalidValueError>(LeafRoutingRule.Create(RuleKind.Domain, "example.com", ProxyName.Direct, noResolve: true).Error);
        Assert.IsType<InvalidValueError>(LeafRoutingRule.Create(RuleKind.DomainSuffix, "example.com", ProxyName.Direct, noResolve: true).Error);
        Assert.IsType<InvalidValueError>(LeafRoutingRule.Create(RuleKind.GeoSite, "category-ads", ProxyName.Direct, noResolve: true).Error);
        Assert.IsType<InvalidValueError>(LeafRoutingRule.Create(RuleKind.Match, null, ProxyName.Direct, noResolve: true).Error);
        Assert.IsType<InvalidValueError>(LeafRoutingRule.Create(RuleKind.Match, "extra", ProxyName.Direct).Error);
        Assert.IsType<InvalidValueError>(LeafRoutingRule.Create(RuleKind.IpCidr, "2001:db8::/32", ProxyName.Direct).Error);
        Assert.IsType<InvalidValueError>(LeafRoutingRule.Create(RuleKind.IpCidr6, "198.51.100.0/24", ProxyName.Direct).Error);
        Assert.IsType<InvalidValueError>(LeafRoutingRule.Create(RuleKind.Network, "ICMP", ProxyName.Direct).Error);
        Assert.IsType<InvalidValueError>(LeafRoutingRule.Create(RuleKind.DstPort, "8080-8000", ProxyName.Direct).Error);

        // Depth 8 is allowed; depth 9 is rejected with RuleDepthExceededError.
        RuleCondition condition = LeafRuleCondition.Create(RuleKind.Domain, "example.com").Value;
        for (var i = 0; i < 7; i++)
        {
            condition = CompoundRuleCondition.Create(RuleKind.Not, [condition]).Value;
        }

        var depth8Rule = CompoundRoutingRule.Create(RuleKind.Not, [condition], ProxyName.Direct);
        Assert.True(depth8Rule.IsSuccess);
        Assert.True(CreateConfig(clock, rules: [depth8Rule.Value]).IsSuccess);

        var depth8Condition = CompoundRuleCondition.Create(RuleKind.Not, [condition]);
        Assert.True(depth8Condition.IsSuccess);
        var depth9Rule = CompoundRoutingRule.Create(RuleKind.Not, [depth8Condition.Value], ProxyName.Direct);
        Assert.IsType<RuleDepthExceededError>(depth9Rule.Error);

        // Arity rules: AND/OR >= 2, NOT == 1.
        var leafDomain = LeafRuleCondition.Create(RuleKind.Domain, "example.com").Value;
        var leafTcp = LeafRuleCondition.Create(RuleKind.Network, "TCP").Value;
        Assert.IsType<InvalidCompoundRuleArityError>(CompoundRoutingRule.Create(RuleKind.And, [leafDomain], ProxyName.Direct).Error);
        Assert.IsType<InvalidCompoundRuleArityError>(CompoundRoutingRule.Create(RuleKind.Or, [leafDomain], ProxyName.Direct).Error);
        Assert.IsType<InvalidCompoundRuleArityError>(CompoundRoutingRule.Create(RuleKind.Not, [leafDomain, leafTcp], ProxyName.Direct).Error);
        Assert.IsType<InvalidCompoundRuleArityError>(CompoundRoutingRule.Create(RuleKind.Not, [], ProxyName.Direct).Error);
        Assert.True(CompoundRoutingRule.Create(RuleKind.And, [leafDomain, leafTcp], ProxyName.Direct).IsSuccess);
        Assert.True(CompoundRoutingRule.Create(RuleKind.Or, [leafDomain, leafTcp], ProxyName.Direct).IsSuccess);

        // MATCH cannot appear inside compound expressions.
        Assert.IsType<MatchInsideCompoundError>(LeafRuleCondition.Create(RuleKind.Match, null).Error);
    }

    [Fact]
    public void DefaultConfig_HasExpectedSafeDefaultsAndZeroDiagnostics()
    {
        var clock = new FixedTimeProvider(BaseUtc);
        var config = NetworkConfiguration.CreateDefault(clock);

        Assert.Equal(NetworkLimits.CurrentSchemaVersion, config.SchemaVersion);
        Assert.Equal(TrafficMode.Tun, config.Traffic.Mode);
        Assert.Equal(GuardMode.GuardTunnel, config.Traffic.GuardMode);
        Assert.Equal(GuardFaultPolicy.HoldUntilUnseal, config.Traffic.GuardFaultPolicy);
        Assert.Equal(TimeSpan.FromSeconds(30), config.Traffic.GuardFaultReleaseTimeout);
        Assert.True(config.Traffic.BlockIpv6WhenEngineIpv6Disabled);
        Assert.Equal<string>(
            ["127.0.0.1", "localhost", "*.localhost", "::1", "*.local", "169.254/16"],
            config.Traffic.SystemProxyBypassHosts);
        Assert.Equal<string>(["localhost", "*.localhost", "*.local", "*.lan"], config.Dns.SyntheticIpBypassPatterns);
        Assert.True(config.Profile.StoreSelected);
        Assert.True(config.Profile.StoreSyntheticIpMap);
        Assert.Equal("198.18.0.2", config.DeriveSessionDnsTarget());
        Assert.Empty(config.Warnings);
        Assert.Empty(config.RequiredGeodataKinds);

        var badSchema = CreateConfig(clock, schemaVersion: 99);
        Assert.IsType<UnsupportedSchemaVersionError>(badSchema.Error);
    }

    [Fact]
    public void SystemProxyBypassHosts_AppendOnlyMissingLoopbackEntries()
    {
        Assert.Equal<string>(
            ["127.0.0.1", "localhost", "*.localhost", "::1"],
            TrafficWithBypasses([]).Value.SystemProxyBypassHosts);
        Assert.Equal<string>(
            ["corp.example", "127.0.0.1", "localhost", "*.localhost", "::1"],
            TrafficWithBypasses(["corp.example"]).Value.SystemProxyBypassHosts);
        Assert.Equal<string>(
            ["LOCALHOST", "corp.example", "127.0.0.1", "*.localhost", "::1"],
            TrafficWithBypasses(["LOCALHOST", "corp.example"]).Value.SystemProxyBypassHosts);

        string[] complete = ["::1", "*.LOCALHOST", "corp.example", "localhost", "127.0.0.1"];
        var settings = TrafficWithBypasses(complete).Value;
        Assert.Equal(complete, settings.SystemProxyBypassHosts);
        complete[0] = "changed.example";
        Assert.Equal("::1", settings.SystemProxyBypassHosts[0]);
    }

    [Fact]
    public void SyntheticIpBypassPatterns_AppendOnlyMissingLoopbackEntries()
    {
        Assert.Equal<string>(["localhost", "*.localhost"], DnsWithBypasses([]).Value.SyntheticIpBypassPatterns);
        Assert.Equal<string>(
            ["*.corp.example", "localhost", "*.localhost"],
            DnsWithBypasses(["*.corp.example"]).Value.SyntheticIpBypassPatterns);
        Assert.Equal<string>(
            ["*.LOCALHOST", "*.corp.example", "localhost"],
            DnsWithBypasses(["*.LOCALHOST", "*.corp.example"]).Value.SyntheticIpBypassPatterns);

        string[] complete = ["*.localhost", "LOCALHOST"];
        var settings = DnsWithBypasses(complete).Value;
        Assert.Equal(complete, settings.SyntheticIpBypassPatterns);
        complete[0] = "*.changed.example";
        Assert.Equal("*.localhost", settings.SyntheticIpBypassPatterns[0]);
    }

    [Fact]
    public void SystemProxyBypassHosts_ApplyCapAfterAddingMissingLoopbackEntries()
    {
        const int limit = NetworkLimits.MaxBypassHosts;
        var hosts = Enumerable.Range(0, limit - 4).Select(i => $"host{i}.example").ToArray();
        Assert.Equal(limit, TrafficWithBypasses(hosts).Value.SystemProxyBypassHosts.Count);
        var overflow = TrafficWithBypasses([.. hosts, "LOCALHOST", "extra.example"]);
        Assert.Equal(
            new CollectionCapExceededError("traffic.systemProxyBypassHosts", limit + 1, limit),
            Assert.IsType<CollectionCapExceededError>(overflow.Error));
    }

    [Fact]
    public void SyntheticIpBypassPatterns_ApplyCapAfterAddingMissingLoopbackEntries()
    {
        const int limit = NetworkLimits.MaxSyntheticIpBypassPatterns;
        var patterns = Enumerable.Range(0, limit - 2).Select(i => $"*.zone{i}.example").ToArray();
        Assert.Equal(limit, DnsWithBypasses(patterns).Value.SyntheticIpBypassPatterns.Count);
        var overflow = DnsWithBypasses([.. patterns, "LOCALHOST", "*.extra.example"]);
        Assert.Equal(
            new CollectionCapExceededError("dns.syntheticIpBypassPatterns", limit + 1, limit),
            Assert.IsType<CollectionCapExceededError>(overflow.Error));
    }

    [Fact]
    public void CustomBypasses_ValidateCallerEntriesBeforeReportingOverflow()
    {
        var hosts = Enumerable.Repeat("corp.example", NetworkLimits.MaxBypassHosts);
        var patterns = Enumerable.Repeat("*.corp.example", NetworkLimits.MaxSyntheticIpBypassPatterns);
        Assert.IsType<InvalidValueError>(TrafficWithBypasses([.. hosts, "localhost\n"]).Error);
        Assert.IsType<InvalidValueError>(DnsWithBypasses([.. patterns, "*.localhost\n"]).Error);
    }

    [Fact]
    public void SystemProxy_RequiresEnabledListener_AndDistinctPorts()
    {
        var clock = new FixedTimeProvider(BaseUtc);
        var systemProxyTraffic = TrafficSettings.Create(
            TrafficMode.SystemProxy,
            GuardMode.Off,
            GuardFaultPolicy.HoldUntilUnseal,
            TimeSpan.FromSeconds(30),
            blockIpv6WhenEngineIpv6Disabled: true).Value;

        var zeroPortsBasic = CreateBasic(proxyPort: ProxyPort.Disabled, httpPort: null, socksPort: null);
        var zeroResult = CreateConfig(clock, traffic: systemProxyTraffic, basic: zeroPortsBasic);
        Assert.IsType<SystemProxyListenerRequiredError>(zeroResult.Error);

        Assert.True(CreateConfig(clock, traffic: systemProxyTraffic, basic: CreateBasic(proxyPort: ProxyPort.Disabled, httpPort: ListenPort.Create(8080).Value)).IsSuccess);
        Assert.True(CreateConfig(clock, traffic: systemProxyTraffic, basic: CreateBasic(proxyPort: ProxyPort.Disabled, socksPort: ListenPort.Create(1080).Value)).IsSuccess);
        Assert.True(CreateConfig(clock, traffic: systemProxyTraffic, basic: CreateBasic(proxyPort: ProxyPort.Default)).IsSuccess);

        // Distinct listener ports enforced at BasicEngineSettings creation.
        var mixedHttpCollision = BasicEngineSettings.Create(
            ProxyPort.Default,
            ListenPort.Create(7890).Value,
            socksPort: null,
            allowLan: false,
            BindHost.Loopback,
            interfaceName: null,
            RoutingMode.Rule,
            ipv6: false,
            EngineLogLevel.Info,
            unifiedDelay: true,
            tcpConcurrent: true,
            keepAliveIntervalSeconds: 30,
            geodataMode: false);
        Assert.IsType<PortCollisionError>(mixedHttpCollision.Error);

        var httpSocksCollision = BasicEngineSettings.Create(
            ProxyPort.Disabled,
            ListenPort.Create(8080).Value,
            ListenPort.Create(8080).Value,
            allowLan: false,
            BindHost.Loopback,
            interfaceName: null,
            RoutingMode.Rule,
            ipv6: false,
            EngineLogLevel.Info,
            unifiedDelay: true,
            tcpConcurrent: true,
            keepAliveIntervalSeconds: 30,
            geodataMode: false);
        Assert.IsType<PortCollisionError>(httpSocksCollision.Error);

        // Non-loopback bind without AllowLan is rejected.
        var badBind = BasicEngineSettings.Create(
            ProxyPort.Default,
            httpPort: null,
            socksPort: null,
            allowLan: false,
            BindHost.Wildcard,
            interfaceName: null,
            RoutingMode.Rule,
            ipv6: false,
            EngineLogLevel.Info,
            unifiedDelay: true,
            tcpConcurrent: true,
            keepAliveIntervalSeconds: 30,
            geodataMode: false);
        Assert.IsType<InvalidValueError>(badBind.Error);

        // Unsupported GuardMode enum rejected.
        var badGuardMode = TrafficSettings.Create(
            TrafficMode.Tun,
            (GuardMode)99,
            GuardFaultPolicy.HoldUntilUnseal,
            TimeSpan.FromSeconds(30),
            blockIpv6WhenEngineIpv6Disabled: true);
        Assert.IsType<InvalidValueError>(badGuardMode.Error);
    }

    [Fact]
    public void GuardTunnel_RequiresEnabledTunnelAndDnsWithUsableSessionTarget()
    {
        var clock = new FixedTimeProvider(BaseUtc);

        var tunDisabled = CreateConfig(clock, tunnel: CreateTunnel(enable: false));
        Assert.IsType<TunnelRequiredError>(tunDisabled.Error);

        var dnsDisabled = CreateConfig(clock, dns: CreateDns(enable: false));
        Assert.IsType<GuardRequiresDnsError>(dnsDisabled.Error);

        var mappedBadPort = CreateConfig(
            clock,
            dns: CreateDns(resolutionMode: DnsResolutionMode.MappedHost, listen: LoopbackListenEndpoint.Create("127.0.0.1:5353").Value));
        Assert.IsType<GuardUnusableDnsTargetError>(mappedBadPort.Error);

        var mappedIpv6 = CreateConfig(
            clock,
            dns: CreateDns(resolutionMode: DnsResolutionMode.MappedHost, listen: LoopbackListenEndpoint.Create("[::1]:53").Value));
        Assert.IsType<GuardUnusableDnsTargetError>(mappedIpv6.Error);

        var mappedValid = CreateConfig(
            clock,
            dns: CreateDns(resolutionMode: DnsResolutionMode.MappedHost, listen: LoopbackListenEndpoint.Default));
        Assert.True(mappedValid.IsSuccess);
        Assert.Equal("127.0.0.1", mappedValid.Value.DeriveSessionDnsTarget());

        var syntheticValid = CreateConfig(
            clock,
            dns: CreateDns(resolutionMode: DnsResolutionMode.SyntheticIp, listen: LoopbackListenEndpoint.Create("127.0.0.1:5353").Value));
        Assert.True(syntheticValid.IsSuccess);
        Assert.Equal("198.18.0.2", syntheticValid.Value.DeriveSessionDnsTarget());
    }

    [Theory]
    [InlineData("0.0.0.0/0")]
    [InlineData("0.0.0.0/1")]
    [InlineData("1.0.0.0/8")]
    [InlineData("128.0.0.0/1")]
    [InlineData("::/1")]
    [InlineData("::/2")]
    [InlineData("2000::/3")]
    [InlineData("fc00::/7")]
    public void GuardTunnel_RouteAddresses_RejectsZeroNetworksAndGuardRouteCollisions(string cidr)
    {
        var clock = new FixedTimeProvider(BaseUtc);
        var result = CreateConfig(clock, tunnel: CreateTunnel(routeAddresses: [ParseCidr(cidr)]));
        Assert.IsType<GuardRouteCollisionError>(result.Error);
    }

    [Fact]
    public void GuardTunnel_RouteAddresses_AcceptsStrategy2SplitPrefixes()
    {
        var clock = new FixedTimeProvider(BaseUtc);
        NetworkCidr[] splitPrefixes =
        [
            .. GuardRoutePolicy.DefaultEngineIpv4Routes,
            .. GuardRoutePolicy.DefaultEngineIpv6Routes,
        ];

        var result = CreateConfig(
            clock,
            basic: CreateBasic(ipv6: true),
            tunnel: CreateTunnel(routeAddresses: splitPrefixes));
        Assert.True(result.IsSuccess);
        Assert.Empty(result.Value.Warnings);
    }

    [Theory]
    [InlineData("198.18.0.0/16")]
    [InlineData("198.18.0.0/24")]
    public void GuardTunnel_ExclusionRemovingSyntheticIpPool_IsRejected(string excludeCidr)
    {
        var clock = new FixedTimeProvider(BaseUtc);
        var result = CreateConfig(clock, tunnel: CreateTunnel(routeExcludeAddresses: [ParseCidr(excludeCidr)]));
        Assert.IsType<SyntheticIpPoolExcludedError>(result.Error);
    }

    [Fact]
    public void GuardOff_CustomRoutesCoalescingToZeroNetwork_AreRejected()
    {
        var clock = new FixedTimeProvider(BaseUtc);
        var guardOffTraffic = TrafficSettings.Create(
            TrafficMode.Tun,
            GuardMode.Off,
            GuardFaultPolicy.HoldUntilUnseal,
            TimeSpan.FromSeconds(30),
            blockIpv6WhenEngineIpv6Disabled: true).Value;

        var coalescedV6 = CreateConfig(
            clock,
            traffic: guardOffTraffic,
            tunnel: CreateTunnel(routeAddresses: [ParseCidr("::/2"), ParseCidr("4000::/2")]));
        Assert.IsType<ZeroNetworkRouteError>(coalescedV6.Error);

        var zeroV4 = CreateConfig(
            clock,
            traffic: guardOffTraffic,
            tunnel: CreateTunnel(routeAddresses: [ParseCidr("0.0.0.0/1")]));
        Assert.IsType<ZeroNetworkRouteError>(zeroV4.Error);

        var coalescedV4 = CreateConfig(
            clock,
            traffic: guardOffTraffic,
            tunnel: CreateTunnel(routeAddresses: [ParseCidr("0.0.0.0/2"), ParseCidr("64.0.0.0/2")]));
        Assert.IsType<ZeroNetworkRouteError>(coalescedV4.Error);

        var nonZeroV4 = CreateConfig(
            clock,
            traffic: guardOffTraffic,
            tunnel: CreateTunnel(routeAddresses: [ParseCidr("1.0.0.0/9"), ParseCidr("1.128.0.0/9")]));
        Assert.True(nonZeroV4.IsSuccess);
    }

    [Fact]
    public void UniqueNames_ProxyGroupDag_DnsEgressTags_AndRuleReferences_AreEnforced()
    {
        var clock = new FixedTimeProvider(BaseUtc);
        var ssOpts = ShadowsocksExitOptions.Create("aes-256-gcm").Value;
        var exitA = BuildExit(clock, "Exit-A", ExitProtocol.Shadowsocks, "203.0.113.20", 8388, ssOpts);
        var dupExitA = BuildExit(clock, "Exit-A", ExitProtocol.Shadowsocks, "203.0.113.21", 8388, ssOpts);

        // Duplicate exit name rejected.
        Assert.IsType<DuplicateConfigurationNameError>(CreateConfig(clock, exits: [exitA, dupExitA]).Error);

        // Proxy group colliding with exit name rejected.
        var collidingGroup = ProxyGroupSpec.Create(
            EntityId.NewGuidV7(clock),
            GroupName.Create("Exit-A").Value,
            ProxyGroupKind.Select,
            proxies: [ProxyName.Direct]).Value;
        Assert.IsType<ProxyNameCollisionError>(CreateConfig(clock, exits: [exitA], proxyGroups: [collidingGroup]).Error);

        // Duplicate proxy group name rejected.
        var gDup1 = ProxyGroupSpec.Create(EntityId.NewGuidV7(clock), GroupName.Create("G1").Value, ProxyGroupKind.Select, proxies: [ProxyName.Direct]).Value;
        var gDup2 = ProxyGroupSpec.Create(EntityId.NewGuidV7(clock), GroupName.Create("G1").Value, ProxyGroupKind.Select, proxies: [ProxyName.Direct]).Value;
        Assert.IsType<DuplicateConfigurationNameError>(CreateConfig(clock, proxyGroups: [gDup1, gDup2]).Error);

        // Empty proxy group and self-referencing group rejected at spec creation.
        Assert.IsType<EmptyProxyGroupError>(ProxyGroupSpec.Create(EntityId.NewGuidV7(clock), GroupName.Create("Empty").Value, ProxyGroupKind.Select).Error);
        Assert.IsType<ProxyGroupSelfReferenceError>(
            ProxyGroupSpec.Create(
                EntityId.NewGuidV7(clock),
                GroupName.Create("Self").Value,
                ProxyGroupKind.Select,
                proxies: [ProxyName.Create("Self").Value]).Error);

        // Duplicate provider names rejected.
        var secretRef = SecretReference.New(clock);
        var pp1 = ProxyProviderSpec.Create(EntityId.NewGuidV7(clock), ProviderName.Create("Sub").Value, ProviderSourceKind.Remote, remoteUrlSecretRef: secretRef).Value;
        var pp2 = ProxyProviderSpec.Create(EntityId.NewGuidV7(clock), ProviderName.Create("Sub").Value, ProviderSourceKind.LocalFile, localFilePath: SafeRelativeFilePath.Create("proxies/sub.yaml").Value).Value;
        Assert.IsType<DuplicateConfigurationNameError>(CreateConfig(clock, proxyProviders: [pp1, pp2]).Error);

        var rp1 = RuleProviderSpec.Create(EntityId.NewGuidV7(clock), ProviderName.Create("Ads").Value, ProviderSourceKind.Remote, RuleSetBehavior.Domain, RuleSetFormat.Structured, remoteUrlSecretRef: secretRef).Value;
        var rp2 = RuleProviderSpec.Create(EntityId.NewGuidV7(clock), ProviderName.Create("Ads").Value, ProviderSourceKind.LocalFile, RuleSetBehavior.Domain, RuleSetFormat.PlainText, localFilePath: SafeRelativeFilePath.Create("rules/ads.txt").Value).Value;
        Assert.IsType<DuplicateConfigurationNameError>(CreateConfig(clock, ruleProviders: [rp1, rp2]).Error);

        // Provider specs require RemoteUrl/SecretRef or LocalFilePath respectively.
        Assert.IsType<InvalidValueError>(ProxyProviderSpec.Create(EntityId.NewGuidV7(clock), ProviderName.Create("BadRemote").Value, ProviderSourceKind.Remote).Error);
        Assert.IsType<InvalidValueError>(ProxyProviderSpec.Create(EntityId.NewGuidV7(clock), ProviderName.Create("BadFile").Value, ProviderSourceKind.LocalFile).Error);
        Assert.IsType<InvalidValueError>(RuleProviderSpec.Create(EntityId.NewGuidV7(clock), ProviderName.Create("BadRuleRemote").Value, ProviderSourceKind.Remote, RuleSetBehavior.Domain, RuleSetFormat.Structured).Error);
        Assert.IsType<InvalidValueError>(RuleProviderSpec.Create(EntityId.NewGuidV7(clock), ProviderName.Create("BadRuleFile").Value, ProviderSourceKind.LocalFile, RuleSetBehavior.Domain, RuleSetFormat.Structured).Error);

        // Proxy group cycle rejected; DAG accepted.
        var cycleG1 = ProxyGroupSpec.Create(EntityId.NewGuidV7(clock), GroupName.Create("G1").Value, ProxyGroupKind.Select, proxies: [ProxyName.Create("G2").Value]).Value;
        var cycleG2 = ProxyGroupSpec.Create(EntityId.NewGuidV7(clock), GroupName.Create("G2").Value, ProxyGroupKind.Select, proxies: [ProxyName.Create("G1").Value, exitA.Name]).Value;
        Assert.IsType<ProxyGroupCycleError>(CreateConfig(clock, exits: [exitA], proxyGroups: [cycleG1, cycleG2]).Error);

        var dagG2 = ProxyGroupSpec.Create(EntityId.NewGuidV7(clock), GroupName.Create("G2").Value, ProxyGroupKind.Select, proxies: [exitA.Name]).Value;
        Assert.True(CreateConfig(clock, exits: [exitA], proxyGroups: [cycleG1, dagG2]).IsSuccess);

        // Dangling DNS egress #GroupName rejected; valid group accepted.
        var danglingDns = CreateDns(nameservers: ["https://1.1.1.1/dns-query#MissingGroup"]);
        Assert.IsType<DanglingDnsEgressTagError>(CreateConfig(clock, dns: danglingDns).Error);

        var validTaggedDns = CreateDns(nameservers: ["https://1.1.1.1/dns-query#G1"]);
        Assert.True(CreateConfig(clock, exits: [exitA], proxyGroups: [cycleG1, dagG2], dns: validTaggedDns).IsSuccess);

        // Dangling rule target and RuleSet provider references (leaf and compound) rejected.
        var danglingTargetRule = LeafRoutingRule.Create(RuleKind.DomainSuffix, "example.com", ProxyName.Create("MissingTarget").Value).Value;
        Assert.IsType<DanglingProxyTargetError>(CreateConfig(clock, rules: [danglingTargetRule]).Error);

        var danglingLeafProviderRule = LeafRoutingRule.Create(RuleKind.RuleSet, "MissingRules", ProxyName.Direct).Value;
        Assert.IsType<DanglingProviderReferenceError>(CreateConfig(clock, rules: [danglingLeafProviderRule]).Error);

        var danglingCompoundProviderRule = CompoundRoutingRule.Create(
            RuleKind.Not,
            [LeafRuleCondition.Create(RuleKind.RuleSet, "MissingRules").Value],
            ProxyName.Direct).Value;
        Assert.IsType<DanglingProviderReferenceError>(CreateConfig(clock, rules: [danglingCompoundProviderRule]).Error);

        var validProviderRule = LeafRoutingRule.Create(RuleKind.RuleSet, "Ads", ProxyName.Direct).Value;
        Assert.True(CreateConfig(clock, ruleProviders: [rp1], rules: [validProviderRule]).IsSuccess);
    }

    [Fact]
    public void Warnings_RequiredGeodataKinds_AndRequiresProcessRestart_WorkAsSpecified()
    {
        var clock = new FixedTimeProvider(BaseUtc);

        // Unreachable rule after MATCH + interface conflict emit warnings without failing validation.
        var warningConfig = CreateConfig(
            clock,
            basic: CreateBasic(interfaceName: NetworkInterfaceName.Create("en0").Value),
            tunnel: CreateTunnel(autoDetectInterface: true, autoRedirect: true),
            rules:
            [
                LeafRoutingRule.CreateMatch(ProxyName.Direct).Value,
                LeafRoutingRule.Create(RuleKind.DomainSuffix, "example.com", ProxyName.Reject).Value,
            ]);
        Assert.True(warningConfig.IsSuccess);
        Assert.Contains(warningConfig.Value.Warnings, static w => w.Contains("Basic.InterfaceName", StringComparison.Ordinal));
        Assert.Contains(warningConfig.Value.Warnings, static w => w.Contains("AutoRedirect", StringComparison.Ordinal));
        Assert.Contains(warningConfig.Value.Warnings, static w => w.Contains("index 1", StringComparison.Ordinal) && w.Contains("unreachable", StringComparison.OrdinalIgnoreCase));

        // RequiredGeodataKinds reflects GeodataMode, rules, nested conditions, and DNS FallbackFilter.
        var geoIpRule = LeafRoutingRule.Create(RuleKind.GeoIp, "CN", ProxyName.Direct).Value;
        var mmdbConfig = CreateConfig(clock, basic: CreateBasic(geodataMode: false), rules: [geoIpRule]).Value;
        GeodataKind[] expectedMmdb = [GeodataKind.CountryMmdb];
        Assert.Equal(expectedMmdb, mmdbConfig.RequiredGeodataKinds.Order());

        var geoIpDatConfig = CreateConfig(clock, basic: CreateBasic(geodataMode: true), rules: [geoIpRule]).Value;
        GeodataKind[] expectedGeoIp = [GeodataKind.GeoIp];
        Assert.Equal(expectedGeoIp, geoIpDatConfig.RequiredGeodataKinds.Order());

        var nestedGeoSiteRule = CompoundRoutingRule.Create(
            RuleKind.Not,
            [LeafRuleCondition.Create(RuleKind.GeoSite, "category-ads-all").Value],
            ProxyName.Direct).Value;
        var geoIpFallback = DnsFallbackFilterSettings.Create(geoIp: true, geoIpCode: "CN").Value;
        var mmdbAndSite = CreateConfig(
            clock,
            basic: CreateBasic(geodataMode: false),
            dns: CreateDns(fallbackFilter: geoIpFallback),
            rules: [nestedGeoSiteRule]).Value;
        GeodataKind[] expectedSiteAndMmdb = [GeodataKind.GeoSite, GeodataKind.CountryMmdb];
        Assert.Equal(expectedSiteAndMmdb, mmdbAndSite.RequiredGeodataKinds.Order());

        var datAndSite = CreateConfig(
            clock,
            basic: CreateBasic(geodataMode: true),
            dns: CreateDns(fallbackFilter: geoIpFallback),
            rules: [nestedGeoSiteRule]).Value;
        GeodataKind[] expectedGeoIpAndSite = [GeodataKind.GeoIp, GeodataKind.GeoSite];
        Assert.Equal(expectedGeoIpAndSite, datAndSite.RequiredGeodataKinds.Order());

        // RequiresProcessRestart distinguishes hot-reload fields from restart-required fields.
        var baseline = NetworkConfiguration.CreateDefault(clock);
        Assert.True(NetworkConfiguration.RequiresProcessRestart(null, baseline));

        var exitForGlobal = BuildExit(clock, "EdgeA", ExitProtocol.Socks5, "203.0.113.10", 1080,
            Socks5ExitOptions.Create(tls: true, udp: false).Value);
        var exitBForGlobal = BuildExit(clock, "EdgeB", ExitProtocol.Socks5, "203.0.113.11", 1080,
            Socks5ExitOptions.Create(tls: true, udp: false).Value);
        var modeChanged = CreateConfig(
            clock,
            basic: CreateBasic(mode: RoutingMode.Global, logLevel: EngineLogLevel.Debug, globalTarget: exitForGlobal.Name),
            exits: [exitForGlobal]).Value;
        var globalTargetChanged = CreateConfig(
            clock,
            basic: CreateBasic(mode: RoutingMode.Global, logLevel: EngineLogLevel.Debug, globalTarget: exitBForGlobal.Name),
            exits: [exitForGlobal, exitBForGlobal]).Value;
        var dnsNameserverChanged = CreateConfig(clock, dns: CreateDns(nameservers: ["https://9.9.9.9/dns-query"])).Value;
        var rulesChanged = CreateConfig(clock, rules: [LeafRoutingRule.CreateMatch(ProxyName.Direct).Value]).Value;
        var snifferChanged = CreateConfig(
            clock,
            sniffer: SnifferSettings.Create(enable: true, forceDnsMapping: true, parsePureIp: true, overrideDestination: true).Value).Value;

        Assert.False(NetworkConfiguration.RequiresProcessRestart(baseline, modeChanged));
        Assert.False(NetworkConfiguration.RequiresProcessRestart(modeChanged, globalTargetChanged));
        Assert.False(NetworkConfiguration.RequiresProcessRestart(baseline, dnsNameserverChanged));
        Assert.False(NetworkConfiguration.RequiresProcessRestart(baseline, rulesChanged));
        Assert.False(NetworkConfiguration.RequiresProcessRestart(baseline, snifferChanged));

        var systemProxyTraffic = TrafficSettings.Create(
            TrafficMode.SystemProxy,
            GuardMode.Off,
            GuardFaultPolicy.HoldUntilUnseal,
            TimeSpan.FromSeconds(30),
            blockIpv6WhenEngineIpv6Disabled: true).Value;
        Assert.True(NetworkConfiguration.RequiresProcessRestart(baseline, CreateConfig(clock, traffic: systemProxyTraffic).Value));
        Assert.True(NetworkConfiguration.RequiresProcessRestart(baseline, CreateConfig(clock, basic: CreateBasic(proxyPort: ProxyPort.Create(7891).Value)).Value));
        Assert.True(NetworkConfiguration.RequiresProcessRestart(baseline, CreateConfig(clock, basic: CreateBasic(ipv6: true)).Value));
        Assert.True(NetworkConfiguration.RequiresProcessRestart(baseline, CreateConfig(clock, profile: EngineProfileSettings.Create(storeSelected: true, storeSyntheticIpMap: false).Value).Value));
        Assert.True(NetworkConfiguration.RequiresProcessRestart(baseline, CreateConfig(clock, tunnel: CreateTunnel(strictRoute: true)).Value));
        Assert.True(NetworkConfiguration.RequiresProcessRestart(baseline, CreateConfig(clock, dns: CreateDns(listen: LoopbackListenEndpoint.Create("127.0.0.1:1053").Value)).Value));

        // Domain event recording helpers stamp explicit clock timestamps.
        var digest = ContentDigest.Create(ValidDigestHex).Value;
        var validatedEvt = baseline.RecordValidated(clock);
        Assert.Equal(baseline.Id, validatedEvt.ConfigurationId);
        Assert.Equal(BaseUtc, validatedEvt.OccurredAtUtc);

        var stagedEvt = modeChanged.RecordStaged(ConfigRevisionNumber.Initial, digest, baseline, clock);
        Assert.False(stagedEvt.RequiresProcessRestart);

        var appliedEvt = modeChanged.RecordApplied(ConfigRevisionNumber.Initial, digest, null, clock);
        Assert.True(appliedEvt.RequiresProcessRestart);
    }

    [Fact]
    public void ProxyGroupAggregate_ValidatesManualSelectionAndMembership()
    {
        var clock = new FixedTimeProvider(BaseUtc);
        var groupName = GroupName.Create("Proxy").Value;
        var exitA = ProxyName.Create("Exit-A").Value;
        var exitB = ProxyName.Create("Exit-B").Value;
        var unknown = ProxyName.Create("Exit-Missing").Value;

        // Initial selected proxy must be a candidate.
        var badInitial = ProxyGroup.Create(groupName, ProxyGroupKind.Select, [exitA, exitB], unknown, clock);
        Assert.IsType<ProxyNotInGroupError>(badInitial.Error);

        var group = ProxyGroup.Create(groupName, ProxyGroupKind.Select, [exitA, exitB, ProxyName.Direct], exitA, clock).Value;
        Assert.True(group.AcceptsManualSelection);
        Assert.Equal(exitA, group.SelectedProxy);

        clock.Advance(TimeSpan.FromSeconds(5));
        var selected = group.Select(exitB, clock);
        Assert.True(selected.IsSuccess);
        Assert.Equal(group.Id, selected.Value.GroupId);
        Assert.Equal(groupName, selected.Value.Group);
        Assert.Equal(exitA, selected.Value.PreviousProxy);
        Assert.Equal(exitB, selected.Value.SelectedProxy);
        Assert.Equal(BaseUtc.AddSeconds(5), selected.Value.OccurredAtUtc);
        Assert.Equal(exitB, group.SelectedProxy);

        var missing = group.Select(unknown, clock);
        Assert.IsType<ProxyNotInGroupError>(missing.Error);
        Assert.Equal(exitB, group.SelectedProxy);

        var autoGroup = ProxyGroup.Create(GroupName.Create("Auto").Value, ProxyGroupKind.UrlTest, [exitA, exitB], exitA, clock).Value;
        Assert.False(autoGroup.AcceptsManualSelection);
        var notSelectable = autoGroup.Select(exitB, clock);
        Assert.IsType<ProxyGroupNotSelectableError>(notSelectable.Error);
        Assert.Equal(exitA, autoGroup.SelectedProxy);
    }

    [Fact]
    public void RecoveryPolicyAggregate_PreservesCircuitTrippedAcrossModeTogglesAndRequiresExplicitReset()
    {
        var clock = new FixedTimeProvider(BaseUtc);
        var policy = RecoveryPolicy.CreateDefault(clock);

        Assert.Equal(RecoveryMode.Off, policy.Mode);
        Assert.False(policy.CircuitTripped);
        Assert.Equal(BaseUtc, policy.UpdatedAtUtc);

        // Cannot reset a circuit that is not tripped.
        Assert.IsType<RecoveryCircuitNotTrippedError>(policy.ResetCircuit("local-operator", clock).Error);

        clock.Advance(TimeSpan.FromSeconds(10));
        var toAuto = policy.ChangeMode(RecoveryMode.Auto, clock);
        Assert.True(toAuto.IsSuccess);
        Assert.Equal(RecoveryMode.Off, toAuto.Value.PreviousMode);
        Assert.Equal(RecoveryMode.Auto, toAuto.Value.CurrentMode);
        Assert.False(toAuto.Value.CircuitTripped);
        Assert.Equal(RecoveryMode.Auto, policy.Mode);

        // Trip circuit -> second trip rejected.
        clock.Advance(TimeSpan.FromSeconds(10));
        var tripped = policy.TripCircuit(clock);
        Assert.True(tripped.IsSuccess);
        Assert.True(policy.CircuitTripped);
        Assert.Equal(RecoveryMode.Auto, tripped.Value.Mode);
        Assert.IsType<RecoveryCircuitAlreadyTrippedError>(policy.TripCircuit(clock).Error);

        // Toggling to Watch and Off preserves CircuitTripped and refuses re-enabling Auto.
        clock.Advance(TimeSpan.FromSeconds(10));
        var toWatch = policy.ChangeMode(RecoveryMode.Watch, clock);
        Assert.True(toWatch.IsSuccess);
        Assert.True(policy.CircuitTripped);
        Assert.True(toWatch.Value.CircuitTripped);
        Assert.IsType<RecoveryCircuitOpenError>(policy.ChangeMode(RecoveryMode.Auto, clock).Error);

        var toOff = policy.ChangeMode(RecoveryMode.Off, clock);
        Assert.True(toOff.IsSuccess);
        Assert.True(policy.CircuitTripped);
        Assert.IsType<RecoveryCircuitOpenError>(policy.ChangeMode(RecoveryMode.Auto, clock).Error);

        // Invalid actor rejected on ResetCircuit.
        Assert.IsType<InvalidValueError>(policy.ResetCircuit("   ", clock).Error);
        Assert.IsType<InvalidValueError>(policy.ResetCircuit("admin\nfake", clock).Error);

        // Explicit ResetCircuit clears latch and allows Auto again.
        clock.Advance(TimeSpan.FromSeconds(10));
        var reset = policy.ResetCircuit("  local-operator  ", clock);
        Assert.True(reset.IsSuccess);
        Assert.Equal("local-operator", reset.Value.Actor);
        Assert.False(policy.CircuitTripped);

        var rearmed = policy.ChangeMode(RecoveryMode.Auto, clock);
        Assert.True(rearmed.IsSuccess);
        Assert.Equal(RecoveryMode.Auto, policy.Mode);

        // Rehydrate fails closed on unrecognized stored mode while keeping CircuitTripped intact.
        var rehydrated = RecoveryPolicy.Rehydrate(policy.Id, (RecoveryMode)99, circuitTripped: true, BaseUtc);
        Assert.Equal(RecoveryMode.Off, rehydrated.Mode);
        Assert.True(rehydrated.CircuitTripped);
        Assert.IsType<RecoveryCircuitOpenError>(rehydrated.ChangeMode(RecoveryMode.Auto, clock).Error);
    }

    [Fact]
    public void GlobalRoutingTarget_EnforcesClosedMembershipAndCanonicalCodecCompatibility()
    {
        var clock = new FixedTimeProvider(BaseUtc);
        var exitA = BuildExit(clock, "EdgeA", ExitProtocol.Socks5, "203.0.113.10", 1080,
            Socks5ExitOptions.Create(tls: true, udp: false).Value);
        var exitB = BuildExit(clock, "EdgeB", ExitProtocol.Socks5, "203.0.113.11", 1080,
            Socks5ExitOptions.Create(tls: true, udp: false).Value);
        var group = ProxyGroupSpec.Create(EntityId.NewGuidV7(clock), GroupName.Create("Primary").Value,
            ProxyGroupKind.Select, [exitA.Name, exitB.Name], []).Value;

        Assert.IsType<ReservedNameError>(ExitSpec.Create(
            EntityId.NewGuidV7(clock),
            ProxyName.Create("GLOBAL").Value,
            ExitProtocol.Socks5,
            HostEndpoint.Create("203.0.113.10").Value,
            ListenPort.Create(1080).Value,
            udp: false,
            excludeFromAutoProbe: true,
            Socks5ExitOptions.Create(tls: true, udp: false).Value).Error);

        Assert.IsType<GlobalTargetRequiredError>(BasicEngineSettings.Create(
            ProxyPort.Default, null, null, allowLan: false, BindHost.Loopback, null,
            RoutingMode.Global, ipv6: false, EngineLogLevel.Info, true, true, 30, false).Error);

        foreach (var forbidden in new[] { "DIRECT", "REJECT", "PASS", "GLOBAL", "global" })
        {
            Assert.IsType<GlobalTargetNotAllowedError>(BasicEngineSettings.Create(
                ProxyPort.Default, null, null, allowLan: false, BindHost.Loopback, null,
                RoutingMode.Global, ipv6: false, EngineLogLevel.Info, true, true, 30, false,
                ProxyName.Create(forbidden).Value).Error);
        }

        Assert.IsType<DanglingProxyTargetError>(CreateConfig(
            clock,
            basic: CreateBasic(mode: RoutingMode.Global, globalTarget: ProxyName.Create("Missing").Value),
            exits: [exitA],
            proxyGroups: [group]).Error);

        var withGroup = CreateConfig(
            clock,
            basic: CreateBasic(mode: RoutingMode.Global, globalTarget: group.Name.ToProxyName()),
            exits: [exitA, exitB],
            proxyGroups: [group]).Value;
        Assert.Equal("Primary", withGroup.Basic.GlobalTarget?.Value);

        var withExit = CreateConfig(
            clock,
            basic: CreateBasic(mode: RoutingMode.Global, globalTarget: exitA.Name),
            exits: [exitA, exitB],
            proxyGroups: [group]).Value;
        Assert.Equal("EdgeA", withExit.Basic.GlobalTarget?.Value);

        // Byte-level v1 compatibility: omit "globalTarget" when null and round-trip legacy JSON unchanged.
        var ruleConfig = CreateConfig(clock, exits: [exitA, exitB], proxyGroups: [group]).Value;
        var legacyJson = CanonicalConfigJsonCodec.Serialize(ruleConfig);
        Assert.DoesNotContain("globalTarget", legacyJson, StringComparison.Ordinal);
        var restored = CanonicalConfigJsonCodec.Deserialize(legacyJson, requireCanonicalEncoding: true);
        Assert.True(restored.IsSuccess, restored.IsFailure ? restored.Error.Message : null);
        Assert.Null(restored.Value.Basic.GlobalTarget);
        Assert.Equal(legacyJson, CanonicalConfigJsonCodec.Serialize(restored.Value));

        var globalJson = CanonicalConfigJsonCodec.Serialize(withGroup);
        Assert.Contains("\"globalTarget\":\"Primary\"", globalJson, StringComparison.Ordinal);
        var restoredGlobal = CanonicalConfigJsonCodec.Deserialize(globalJson, requireCanonicalEncoding: true);
        Assert.True(restoredGlobal.IsSuccess, restoredGlobal.IsFailure ? restoredGlobal.Error.Message : null);
        Assert.Equal("Primary", restoredGlobal.Value.Basic.GlobalTarget?.Value);

        // Even during legacy rehydration, basic.globalTarget cannot coexist with a group or exit named GLOBAL.
        var legacyGlobalGroup = ProxyGroupSpec.Create(EntityId.NewGuidV7(clock), GroupName.Rehydrate("GLOBAL").Value,
            ProxyGroupKind.Select, [exitA.Name], []).Value;
        Assert.IsType<InvalidValueError>(NetworkConfiguration.Rehydrate(
            NetworkConfigurationId.New(clock),
            NetworkLimits.CurrentSchemaVersion,
            TrafficSettings.CreateDefault(),
            CreateBasic(mode: RoutingMode.Global, globalTarget: exitA.Name),
            EngineProfileSettings.CreateDefault(),
            CreateTunnel(),
            CreateDns(),
            SnifferSettings.CreateDefault(),
            [exitA],
            [],
            [],
            [legacyGlobalGroup],
            [],
            allowLegacyGlobal: true).Error);

        var legacyGlobalExit = ExitSpec.Rehydrate(
            EntityId.NewGuidV7(clock),
            ProxyName.Create("GLOBAL").Value,
            ExitProtocol.Socks5,
            HostEndpoint.Create("203.0.113.12").Value,
            ListenPort.Create(1080).Value,
            udp: false,
            excludeFromAutoProbe: true,
            Socks5ExitOptions.Create(tls: true, udp: false).Value).Value;
        Assert.IsType<InvalidValueError>(NetworkConfiguration.Rehydrate(
            NetworkConfigurationId.New(clock),
            NetworkLimits.CurrentSchemaVersion,
            TrafficSettings.CreateDefault(),
            CreateBasic(mode: RoutingMode.Global, globalTarget: group.Name.ToProxyName()),
            EngineProfileSettings.CreateDefault(),
            CreateTunnel(),
            CreateDns(),
            SnifferSettings.CreateDefault(),
            [exitA, exitB, legacyGlobalExit],
            [],
            [],
            [group],
            [],
            allowLegacyGlobal: true).Error);
    }

    private static NetworkCidr ParseCidr(string text) => NetworkCidr.Create(text).Value;

    private static BasicEngineSettings CreateBasic(
        ProxyPort? proxyPort = null,
        ListenPort? httpPort = null,
        ListenPort? socksPort = null,
        NetworkInterfaceName? interfaceName = null,
        RoutingMode mode = RoutingMode.Rule,
        bool ipv6 = false,
        EngineLogLevel logLevel = EngineLogLevel.Info,
        bool geodataMode = false,
        ProxyName? globalTarget = null) =>
        BasicEngineSettings.Create(
            proxyPort ?? ProxyPort.Default,
            httpPort,
            socksPort,
            allowLan: false,
            BindHost.Loopback,
            interfaceName,
            mode,
            ipv6,
            logLevel,
            unifiedDelay: true,
            tcpConcurrent: true,
            keepAliveIntervalSeconds: 30,
            geodataMode,
            globalTarget).Value;

    private static TunnelSettings CreateTunnel(
        bool enable = true,
        bool autoRoute = true,
        bool autoRedirect = false,
        bool autoDetectInterface = true,
        bool strictRoute = false,
        IReadOnlyList<NetworkCidr>? routeAddresses = null,
        IReadOnlyList<NetworkCidr>? routeExcludeAddresses = null) =>
        TunnelSettings.Create(
            enable,
            TunnelStack.Userspace,
            autoRoute,
            autoRedirect,
            autoDetectInterface,
            strictRoute,
            mtu: 1500,
            dnsHijack: null,
            routeAddresses,
            routeExcludeAddresses).Value;

    private static Result<TrafficSettings> TrafficWithBypasses(IReadOnlyList<string> hosts) =>
        TrafficSettings.Create(
            TrafficMode.SystemProxy,
            GuardMode.Off,
            GuardFaultPolicy.HoldUntilUnseal,
            TimeSpan.FromSeconds(30),
            blockIpv6WhenEngineIpv6Disabled: true,
            systemProxyBypassHosts: hosts);

    private static Result<DnsSettings> DnsWithBypasses(IReadOnlyList<string> patterns) =>
        DnsSettings.Create(
            enable: true,
            LoopbackListenEndpoint.Default,
            ipv6: false,
            DnsResolutionMode.SyntheticIp,
            GuardRoutePolicy.DefaultSyntheticIpPool,
            syntheticIpBypassPatterns: patterns);

    private static DnsSettings CreateDns(
        bool enable = true,
        LoopbackListenEndpoint? listen = null,
        DnsResolutionMode resolutionMode = DnsResolutionMode.SyntheticIp,
        IReadOnlyList<string>? nameservers = null,
        DnsFallbackFilterSettings? fallbackFilter = null) =>
        DnsSettings.Create(
            enable,
            listen ?? LoopbackListenEndpoint.Default,
            ipv6: false,
            resolutionMode,
            GuardRoutePolicy.DefaultSyntheticIpPool,
            nameservers: nameservers,
            fallbackFilter: fallbackFilter).Value;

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

    private static Result<NetworkConfiguration> CreateConfig(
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
        IReadOnlyList<RoutingRule>? rules = null,
        int schemaVersion = NetworkLimits.CurrentSchemaVersion) =>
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
            clock,
            schemaVersion);

    private sealed class FixedTimeProvider(DateTimeOffset initialUtc) : TimeProvider
    {
        private DateTimeOffset _utcNow = initialUtc;

        public override DateTimeOffset GetUtcNow() => _utcNow;

        public void Advance(TimeSpan delta) => _utcNow = _utcNow.Add(delta);
    }
}
