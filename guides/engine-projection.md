# Engine Configuration Projection (`mihomo v1.19.36`, macOS)

Read this guide when changing `NetworkConfiguration`, `MihomoProjectionWhitelist`, `MihomoConfigCompiler`, `MihomoConfigVerifier`, `MihomoConfigImporter`, or upgrading the pinned `mihomo` version.

SwitchBoard owns the canonical network configuration and compiles it to a closed, exact-case block-YAML subset for `mihomo v1.19.36` on macOS. Both `MihomoConfigCompiler` and `MihomoConfigVerifier` read the same `MihomoProjectionWhitelist` and enforce the same `NetworkPolicyVerifier` rules. Nothing is allowed merely because it is not listed as forbidden.

A test in `tests/SwitchBoard.Network.Tests/MihomoCompilerAndVerifierTests.cs` fails if:

- any key emitted by `MihomoConfigCompiler` is missing from `MihomoProjectionWhitelist`,
- any key in `MihomoProjectionWhitelist` is never emitted by `MihomoConfigCompiler`,
- any key in `MihomoProjectionWhitelist.ForbiddenKeys` collides with an allowed schema key, or
- any forbidden or whitelisted key is absent from this guide.

## 1. Strictly Forbidden or SwitchBoard-Forced Parameters

All keys below were audited directly against upstream `MetaCubeX/mihomo` tag `v1.19.36` (`config/config.go`, `listener/sing_tun/*.go`, `listener/listener.go`, `adapter/provider/parser.go`, `rules/provider/parse.go`, `adapter/outbound/*.go`). `v1.19.36` added `naive` outbound/inbound, `sudoku` v2 (`tsudoku`), `tailscale` `advertise-tags`, and the `mihomo yq` CLI subcommand; all remain closed off by the 9-protocol allowlist, global `listeners` ban, and fixed `-d` argv invocation with no new `ForbiddenKeys` required.

| Parameter(s) | SwitchBoard Rule / Invariant | Reasoning (`mihomo v1.19.36` source) | Enforcement |
| --- | --- | --- | --- |
| `external-controller`, `external-controller-tls`, `external-controller-unix`, `external-controller-pipe`, `external-controller-cors`, `external-controller-routing-mark`, `external-doh-server`, `external-ui`, `external-ui-name`, `external-ui-url`, `secret` | `INV-ROOT-CLOSED-CONFIG`, `INV-ROOT-CONTROLLER-ISOLATED` | `SwitchBoard.Root` binds the engine controller strictly to `run/engine/mihomo.sock` (`0700 root:wheel`) via CLI flag (`-ext-ctl-unix`). User-controlled controller listeners, CORS rules, DoH servers, UI bundles, or static secrets bypass access control and expose root engine control. | Global `MihomoProjectionWhitelist.ForbiddenKeys` (case-insensitive at every mapping scope); never emitted by `MihomoConfigCompiler`; stripped on import by `MihomoConfigImporter`; verified by `MihomoCompilerAndVerifierTests`. |
| `tproxy-port`, `redir-port`, `ss-config`, `vmess-config`, `listeners`, `tunnels`, `tuic-server` | `INV-ROOT-CLOSED-CONFIG`, `INV-LEAST-PRIV` | Opens extra unmediated inbound TCP/UDP servers or port-forwarding tunnels inside the rootful engine process outside SwitchBoard's modeled proxy listeners. | Global `MihomoProjectionWhitelist.ForbiddenKeys`; absent from `RootSchema`; never emitted by `MihomoConfigCompiler`. |
| `geo-auto-update` (forced `false`), `geox-url`, `geo-update-interval`, `age-secret-key` | `INV-NO-PRIV-DOWNLOADS` | Privileged `mihomo` must never fetch geodata or remote payloads over the network or decrypt remote provider archives as `root`. Unprivileged Daemon fetches, validates, and stages assets; Root promotes verified files offline. | `MihomoConfigCompiler` always emits `geo-auto-update: false`; `MihomoConfigVerifier` mandates unquoted top-level `geo-auto-update: false`; `geox-url`, `geo-update-interval`, and `age-secret-key` are in `ForbiddenKeys`. |
| Provider `type: http`, provider `url` (on `proxy-providers.*` / `rule-providers.*`) | `INV-NO-PRIV-DOWNLOADS`, `INV-ROOT-CLOSED-CONFIG` | Remote subscription URLs contain credentials and trigger outbound downloads from root `mihomo`. Daemon downloads and materializes providers into `engine/providers/{proxy,rule}/`; compiled YAML uses strictly `type: file` with a fixed local `path`. `MihomoProcessLauncher`, `MihomoOfflineValidator`, and `MacSystem.OfflineConfigVerifier` pin `mihomo`'s `SAFE_PATHS` strictly to `engine/providers` (plus `engine/active.yaml` and `engine/revisions` for live hot-reload). Promoted provider files are independently verified before entering `engine/providers/` so untrusted subscription content cannot smuggle forbidden keys or arbitrary host file paths into root `mihomo`. | `MihomoConfigCompiler` emits strictly `type: file` and deterministic materialized paths; `MihomoConfigVerifier` rejects `url` on provider entries, requires `type: file`, and confines `path` strictly beneath the provider root with zero traversal; `StagedAssetPromoter` invokes `MihomoConfigVerifier.VerifyProviderPayload` before mutating `engine/providers/`; `EngineFiles.FormatSafePaths` confines `SAFE_PATHS`. |
| Top-level `tls`; any-scope `certificate`, `client-auth-cert`, `ech-key`, `custom-certifactes`, `custom-certificates`; non-WireGuard `private-key` and `pre-shared-key` | `INV-ROOT-CLOSED-CONFIG`, `INV-SECRETS-ISOLATED` | In `mihomo v1.19.36`, top-level `tls.*` and per-proxy `certificate` / `private-key` on `vmess`, `vless`, `trojan`, `tuic`, `socks5`, and `http` cause `mihomo` to read arbitrary local file paths as `root` (e.g., SwitchBoard's own CA private key). Only `wireguard` uses `private-key` and `pre-shared-key` as inline base64 key scalars. | Top-level `tls` is in `ForbiddenTopLevelKeys`; `certificate`, `client-auth-cert`, `ech-key`, `custom-certifactes`, and `custom-certificates` are in `ForbiddenKeys`; `MihomoProjectionWhitelist.ProxyAllowedKeysByType` restricts `private-key` and `pre-shared-key` exclusively to `type: wireguard`. |
| `ntp` | `INV-ROOT-CLOSED-CONFIG`, `INV-LEAST-PRIV` | `ntp.write-to-system: true` mutates the macOS system clock as `root`. Clock synchronization belongs to macOS, not the tunnel engine. | Global `MihomoProjectionWhitelist.ForbiddenKeys`; never projected. |
| `iptables`, `clash-for-android`, `routing-mark`, `listen-routing-mark`, `file-descriptor`, `auto-redirect`, `auto-redirect-input-mark`, `auto-redirect-output-mark`, `iproute2-table-index`, `iproute2-rule-index`, `gso`, `gso-max-size`, `include-android-user`, `include-package`, `exclude-package`, `route-address-set`, `route-exclude-address-set` | `INV-ROOT-CLOSED-CONFIG` (macOS-only) | Linux/Android-only kernel, netfilter, cgroup, or raw file-descriptor options (`listener/sing_tun/redirect_stub.go` hardcodes `supportRedirect = false` on Darwin). Dead options expand the parser surface without macOS benefit. | Global `MihomoProjectionWhitelist.ForbiddenKeys`; never projected by `MihomoConfigCompiler` (legacy Linux `auto-redirect` imports with a warning and is omitted on compile). |
| `sendmsgx` | `INV-ROOT-CLOSED-CONFIG` (macOS stability) | Upstream `mihomo v1.19.36` (`config/config.go`) explicitly warns that `tun.sendmsgx` can freeze the macOS kernel during multi-threaded downloads. | Global `MihomoProjectionWhitelist.ForbiddenKeys`; never projected. |
| `inet4-route-address`, `inet6-route-address`, `inet4-route-exclude-address`, `inet6-route-exclude-address` | `INV-GUARD-ROUTES-DISJOINT` | Deprecated alias keys for `tun.route-address` / `tun.route-exclude-address` that could bypass route disjointness checks if accepted alongside or instead of canonical route lists. | Global `MihomoProjectionWhitelist.ForbiddenKeys`; rejected at every scope. |
| `tun.dns-mode` (forced `disabled`), `tun.auto-route`, `tun.route-address`, `tun.route-exclude-address` | `INV-GUARD-ROUTES-DISJOINT`, `INV-GUARD-SELFHEAL` | `sing-tun` DNS mutation overwrites macOS persistent DNS preferences instead of SwitchBoard's ephemeral `kSCDynamicStoreUseSessionKeys` override. Under `GuardTunnel`, `SwitchBoard.Root` owns all routes (coarse guard routes plus `/(k+1)` engine split routes), so `auto-route` must be `false` and route lists omitted. Under `GuardMode.Off`, explicit non-zero routes are required when `auto-route: true` so `0.0.0.0/0` or `::/0` is never installed. | Shared `NetworkPolicyVerifier.ValidateCompiledTunnelPolicy` called by `MihomoConfigVerifier`, and `NetworkManagementPlan` shared by `MihomoConfigCompiler` and `SwitchBoard.Root`. |
| `allow-lan` + `bind-address` | `INV-ROOT-CLOSED-CONFIG` | When `allow-lan` is `false` (or omitted), binding a wildcard or non-loopback `bind-address` exposes proxy ports on LAN interfaces despite the disabled LAN flag. | Shared `NetworkPolicyVerifier.ValidateBindAddress` called by `BasicEngineSettings.Create` and `MihomoConfigVerifier`. |
| `dns.listen` | `INV-DNS-LOOPBACK` | The engine DNS listener must bind strictly to a loopback IP literal (`127.0.0.1:<port>` or `[::1]:<port>`), never a LAN or wildcard interface. | Shared `NetworkPolicyVerifier.ValidateDnsListen` (`LoopbackListenEndpoint`) called by `DnsSettings.Create` and `MihomoConfigVerifier`. |

## 2. Whitelisted & Projected Parameters (Active 1:1 Schema)

Every key in `MihomoProjectionWhitelist.StaticSchemas` is exact-case matched (`StringComparer.Ordinal`) and 1:1 parity-tested against `MihomoConfigCompiler`. Duplicate keys differing only in case are rejected.

### Top-Level (`RootSchema`)

| Key | Value Kind | Domain Source | Enforcement / Notes |
| --- | --- | --- | --- |
| `mixed-port` | Scalar | `Basic.ProxyPort` (when enabled) | `ProxyPort` VO (`0` or `1..65535`); port collision checked in `BasicEngineSettings`. |
| `port` | Scalar | `Basic.HttpPort` | Optional `ListenPort` (`1..65535`); disjoint from `mixed-port` and `socks-port`. |
| `socks-port` | Scalar | `Basic.SocksPort` | Optional `ListenPort` (`1..65535`); disjoint from `mixed-port` and `port`. |
| `allow-lan` | Scalar (unquoted bool) | `Basic.AllowLan` | Governs `bind-address` loopback ceiling in `NetworkPolicyVerifier.ValidateBindAddress`. |
| `bind-address` | Scalar | `Basic.BindAddress` | `BindHost` VO; must be loopback when `allow-lan` is `false`. |
| `interface-name` | Scalar | `Basic.InterfaceName` | Optional `NetworkInterfaceName` VO (`[A-Za-z0-9_.-]{1..32}`). |
| `mode` | Scalar | `Basic.Mode` | Closed enum: `rule`, `global`, `direct`. |
| `ipv6` | Scalar | `Basic.Ipv6` | Unquoted boolean. |
| `log-level` | Scalar | `Basic.LogLevel` | Closed enum: `silent`, `error`, `warning`, `info`, `debug`. |
| `unified-delay` | Scalar | `Basic.UnifiedDelay` | Unquoted boolean. |
| `tcp-concurrent` | Scalar | `Basic.TcpConcurrent` | Unquoted boolean. |
| `keep-alive-interval` | Scalar | `Basic.KeepAliveIntervalSeconds` | Bounded `5..600`. |
| `geodata-mode` | Scalar | `Basic.GeodataMode` | Unquoted boolean; selects `.dat` vs `.mmdb` required assets in `MihomoGeodataCatalog`. |
| `geo-auto-update` | Scalar (forced `false`) | Forced constant | Mandatory unquoted `false` (`INV-NO-PRIV-DOWNLOADS`). |
| `profile` | Mapping (`ProfileSchema`) | `Profile` | Keys: `store-selected`, `store-fake-ip`. |
| `tun` | Mapping (`TunSchema`) | `Tunnel` + `NetworkManagementPlan` | Keys: `enable`, `stack`, `auto-route`, `auto-detect-interface`, `strict-route`, `mtu`, `endpoint-independent-nat`, `dns-mode`, `dns-hijack`, `route-address`, `route-exclude-address`. |
| `dns` | Mapping (`DnsSchema`) | `Dns` | Keys: `enable`, `ipv6`, `listen`, `enhanced-mode`, `fake-ip-range`, `fake-ip-filter`, `default-nameserver`, `proxy-server-nameserver`, `nameserver`, `fallback`, `fallback-filter` (`geoip`, `geoip-code`, `geosite`, `ipcidr`, `domain`). |
| `sniffer` | Mapping (`SnifferSchema`) | `Sniffer` | Keys: `enable`, `force-dns-mapping`, `parse-pure-ip`, `override-destination`, `sniff` (`HTTP`, `TLS`, `QUIC` -> `ports`, `override-destination`), `skip-domain`, `force-domain`. |
| `proxies` | Sequence of mappings (`ProxyItemSchema`) | `Exits` + in-memory secrets | Restricted per `type` via `MihomoProjectionWhitelist.ProxyAllowedKeysByType`. |
| `proxy-providers` | Map -> `ProxyProviderEntrySchema` | `ProxyProviders` | Keys: `type` (must be `file`), `path` (confined under provider root), `health-check` (`enable`, `url`, `interval`, `lazy`). |
| `proxy-groups` | Sequence of mappings (`ProxyGroupItemSchema`) | `ProxyGroups` (+ managed `GLOBAL` in Global mode) | Keys: `name`, `type`, `proxies`, `use`, `url`, `interval`, `timeout`, `lazy`, `strategy`. User groups cannot be named `GLOBAL`. When `Basic.Mode == Global`, `MihomoConfigCompiler` synthesizes a `select` group named `GLOBAL` listing `Basic.GlobalTarget` first followed by all configured groups and exits (no `DIRECT`/`REJECT`/`use:`), keeping Global routing strictly inside existing whitelisted keys. |
| `rule-providers` | Map -> `RuleProviderEntrySchema` | `RuleProviders` | Keys: `type` (must be `file`), `behavior`, `format`, `path` (confined under provider root). |
| `rules` | Sequence of scalars | `Rules` | Quoted leaf and compound rules (`AND`/`OR`/`NOT`, depth <= 8). |

### Per-Protocol Exit Whitelist (`ProxyAllowedKeysByType`)

Common keys on all 9 supported protocols: `name`, `type`, `server`, `port`.

| Protocol (`type`) | Additional Whitelisted Keys | Nested Option Schemas |
| --- | --- | --- |
| `ss` | `password`, `cipher`, `udp`, `plugin`, `plugin-opts` | `plugin-opts`: `mode`, `host` |
| `trojan` | `password`, `sni`, `alpn`, `skip-cert-verify`, `udp`, `network`, `ws-opts`, `grpc-opts` | `ws-opts`: `path`, `headers` (`Host`); `grpc-opts`: `grpc-service-name` |
| `vmess` | `uuid`, `cipher`, `alterId`, `tls`, `servername`, `skip-cert-verify`, `udp`, `network`, `ws-opts`, `grpc-opts` | `ws-opts`, `grpc-opts` |
| `vless` | `uuid`, `flow`, `tls`, `servername`, `skip-cert-verify`, `udp`, `client-fingerprint`, `reality-opts`, `network`, `ws-opts`, `grpc-opts` | `reality-opts`: `public-key`, `short-id`; `ws-opts`, `grpc-opts` |
| `hysteria2` | `password`, `sni`, `alpn`, `skip-cert-verify`, `obfs`, `up`, `down` | none |
| `wireguard` | `private-key`, `pre-shared-key`, `ip`, `ipv6`, `public-key`, `mtu`, `reserved`, `persistent-keepalive`, `remote-dns-resolve`, `dns`, `allowed-ips`, `udp` | none (exclusive protocol allowed to carry `private-key` and `pre-shared-key`) |
| `socks5` | `password`, `username`, `tls`, `skip-cert-verify`, `udp` | none |
| `http` | `password`, `username`, `tls`, `skip-cert-verify`, `sni` | none |
| `tuic` | `uuid`, `sni`, `alpn`, `skip-cert-verify`, `congestion-controller`, `udp-relay-mode`, `reduce-rtt` | none |

### Promoted Provider File Payloads (`ProviderFileSchemas` + `VerifyProviderPayload`)

Unprivileged `SwitchBoard.Daemon` fetches remote proxy and rule providers and stages them for `SwitchBoard.Root`. Before touching `engine/providers/{proxy,rule}/` or rotating `.prev` backups, `StagedAssetPromoter` enforces an extension allowlist and calls `MihomoConfigVerifier.VerifyProviderPayload`:

| Provider Kind | Allowed Extensions | Schema / Payload Enforcement |
| --- | --- | --- |
| `proxy` | `.yaml` only | Closed exact-case block-YAML (`MihomoProjectionWhitelist.ProxyProviderFileSchema`, single top-level `proxies` sequence of `ProxyItemSchema` maps checked against `ProxyAllowedKeysByType` and global `ForbiddenKeys`, `private-key` restricted exclusively to `type: wireguard`, zero anchors/aliases/flow maps/tags/escape smuggling, max 16 MiB). Non-`.yaml` proxy providers are rejected. |
| `rule` | `.yaml` | Closed exact-case block-YAML (`MihomoProjectionWhitelist.RuleProviderFileSchema`, single top-level `payload` sequence of safe scalars, zero anchors/aliases/flow maps/tags, max 16 MiB). Classical rule entries are scanned for `GEOIP`/`GEOSITE`/`ASN` geodata dependencies. |
| `rule` | `.txt` | Strict UTF-8 plain text containing zero NUL, control (except `\n`/`\r`), Bidi, format, private-use, or surrogate code points (max 16 MiB). Classical rule entries are scanned for `GEOIP`/`GEOSITE`/`ASN` geodata dependencies. |
| `rule` | `.mrs` | **Rejected (suspended for alpha, `ADR-017`).** Upstream `mrs_reader.go` allocates from embedded decompressed lengths; binary `.mrs` providers remain refused until a bounded Zstd + MRS structural verifier exists (`guides/planned.md`). |

## 3. Audited macOS-Safe Candidates (Not Yet Modeled — Excluded Until Added to Domain)

To preserve strict 1:1 parity between `MihomoConfigCompiler` and `MihomoProjectionWhitelist` (allow-by-list with zero dead verifier surface), the following `mihomo v1.19.36` parameters were verified free of privileged file reads, auto-downloads, and macOS kernel hazards, but remain **rejected** by `MihomoConfigVerifier` until modeled in `NetworkConfiguration` and projected by `MihomoConfigCompiler`:

- **Basic / Network:** `lan-allowed-ips`, `lan-disallowed-ips`, `find-process-mode` (`strict`/`always`/`off`), `keep-alive-idle`, `disable-keep-alive`, `geodata-loader` (`standard`/`memconservative`), `geosite-matcher` (`succinct`/`mph`), `inbound-tfo`, `inbound-mptcp`, `hosts` (validated domain -> IP map).
- **DNS:** `prefer-h3`, `use-hosts`, `use-system-hosts`, `respect-rules`, `direct-nameserver`, `direct-nameserver-follow-policy`, `nameserver-policy`, `proxy-server-nameserver-policy`, `fake-ip-filter-mode`, `fake-ip-ttl`, `ipv6-timeout`, `cache-algorithm`, `cache-max-size`, `fallback-lazy-query`.
- **TUN (Darwin-safe):** `udp-timeout`, `icmp-timeout`, `disable-icmp-forwarding`, `recvmsgx`, `exclude-src-port`, `exclude-dst-port`, `exclude-interface`.
- **Sniffer:** `skip-src-address`, `skip-dst-address`.
- **Exits / Groups / Providers:** exit `tfo`, `mptcp`, `ip-version`, `dialer-proxy`, `fingerprint`, `packet-encoding`, `xudp`, `obfs-password`, `udp-over-tcp`, inline `ech-opts.{enable,config}` (no file paths); group `tolerance`, `max-failed-times`, `disable-udp`, `expected-status`, `filter`, `exclude-filter`, `exclude-type`, `hidden`; provider `filter`, `exclude-filter`, `exclude-type`, `health-check.expected-status`, safe `override` flags (`tfo`, `mptcp`, `udp`, `skip-cert-verify`, `additional-prefix`, `additional-suffix`).
- **Rules:** `DOMAIN-WILDCARD`, `IP-SUFFIX`, `SRC-IP-CIDR`, `SRC-GEOIP`, `SRC-IP-ASN`, `SRC-PORT`, `PROCESS-PATH`, `DSCP`.

## 4. Updating This Policy on Engine Upgrades

1. Audit upstream `mihomo` tag changes across `config/config.go`, `listener/`, `adapter/outbound/`, `adapter/provider/`, and `rules/`.
2. Add any newly introduced unsafe keys to `MihomoProjectionWhitelist.ForbiddenKeys` (or `ForbiddenTopLevelKeys`) and Section 1 of this guide.
3. For any newly supported safe parameter, model it in `SwitchBoard.Network.Domain`, project it in `MihomoConfigCompiler`, whitelist it in `MihomoProjectionWhitelist`, document it in Section 2, and extend the parity and real `mihomo -t` integration tests in `MihomoCompilerAndVerifierTests`.
