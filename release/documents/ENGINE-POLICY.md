# Engine configuration policy (`mihomo v1.19.36`, macOS)

SwitchBoard acts as a strict gatekeeper between your configuration and the privileged `mihomo v1.19.36` network engine on macOS. Every configuration compiled for the engine must pass an explicit allowlist and an offline zero-network sandbox check before it can be activated.

For security reviewers and IT teams, this policy enforces four guarantees:

- **No unapproved remote control or inbound listeners:** Legacy controller ports, web UIs, static controller secrets, and extra server listeners are blocked.
- **No privileged background downloads:** The root engine cannot fetch geodata, remote subscriptions, or encrypted archives from the internet.
- **No arbitrary host file reads or system mutations:** Options that cause the engine to read local host certificates or keys, change the macOS clock, or overwrite persistent system DNS settings are blocked.
- **Allow-by-list enforcement:** Nothing is permitted merely because it is not listed as forbidden.

## 1. Strictly forbidden or SwitchBoard-forced parameters

All rules below were audited against upstream `MetaCubeX/mihomo` tag `v1.19.36` on Darwin.

| Parameter | SwitchBoard rule | Reason (`mihomo v1.19.36`) | Enforcement |
| --- | --- | --- | --- |
| `external-controller`, `external-controller-tls`, `external-controller-unix`, `external-controller-pipe`, `external-controller-cors`, `external-controller-routing-mark`, `external-doh-server`, `external-ui`, `external-ui-name`, `external-ui-url`, `secret` | Controller isolation | `switchboard-root` binds the engine controller exclusively to `run/engine/mihomo.sock` (`0700 root:wheel`) via `-ext-ctl-unix`. User-supplied controller listeners, CORS rules, DoH servers, UI bundles, or static secrets bypass access control and expose root engine control. | Rejected case-insensitively at every scope; stripped on legacy import; never emitted on compile. |
| `tproxy-port`, `redir-port`, `ss-config`, `vmess-config`, `listeners`, `tunnels`, `tuic-server` | Closed inbound surface | Opens unmediated inbound TCP or UDP servers or port-forwarding tunnels inside the root engine process outside SwitchBoard's configured proxy ports. | Rejected globally at every scope; never emitted. |
| `geo-auto-update` (forced `false`), `geox-url`, `geo-update-interval`, `age-secret-key` | Zero privileged downloads | Root `mihomo` must never download geodata or remote payloads or decrypt remote archives. Unprivileged `switchboard-daemon` fetches and SHA-256-verifies assets; `switchboard-root` verifies offline inside Seatbelt and promotes atomically. | Compiler always emits `geo-auto-update: false`; verifier requires unquoted `geo-auto-update: false` and rejects the remaining keys. |
| Provider `type: http`, provider `url` on `proxy-providers` or `rule-providers` | Zero privileged downloads | Remote subscription URLs contain credentials and trigger outbound downloads as `root`. The unprivileged daemon downloads and saves providers into `engine/providers/{proxy,rule}/`; compiled YAML uses strictly `type: file` and a fixed local `path` confined by `SAFE_PATHS`. | Verifier requires `type: file`, rejects `url`, confines `path` under the provider root, and verifies promoted provider payloads before they enter `engine/providers/`. |
| Top-level `tls`; any-scope `certificate`, `client-auth-cert`, `ech-key`, `custom-certifactes`, `custom-certificates`; non-WireGuard `private-key` and `pre-shared-key` | No arbitrary root file reads | In `mihomo v1.19.36`, top-level `tls` and per-proxy `certificate` or `private-key` on `vmess`, `vless`, `trojan`, `tuic`, `socks5`, and `http` read local host files as `root`. Only `wireguard` uses `private-key` and `pre-shared-key` as inline base64 key values. | Top-level `tls` and certificate keys are rejected globally; `private-key` and `pre-shared-key` are permitted only on `type: wireguard`. |
| `ntp` | Least privilege | `ntp.write-to-system: true` mutates the macOS system clock as `root`. macOS owns clock synchronization. | Rejected globally; never emitted. |
| `iptables`, `clash-for-android`, `routing-mark`, `listen-routing-mark`, `file-descriptor`, `auto-redirect`, `auto-redirect-input-mark`, `auto-redirect-output-mark`, `iproute2-table-index`, `iproute2-rule-index`, `gso`, `gso-max-size`, `include-android-user`, `include-package`, `exclude-package`, `route-address-set`, `route-exclude-address-set` | macOS-only surface | Linux and Android kernel, netfilter, cgroup, or raw file-descriptor options have no effect on macOS and enlarge parser surface. | Rejected globally; legacy `auto-redirect` imports with a warning and is omitted on compile. |
| `sendmsgx` | macOS kernel stability | Upstream `mihomo v1.19.36` warns that `tun.sendmsgx` can freeze the macOS kernel during multi-threaded downloads. | Rejected globally; never emitted. |
| `inet4-route-address`, `inet6-route-address`, `inet4-route-exclude-address`, `inet6-route-exclude-address` | Disjoint guard routes | Deprecated alias keys for `tun.route-address` and `tun.route-exclude-address` could bypass route validation. | Rejected globally at every scope. |
| `tun.dns-mode` (forced `disabled`), `tun.auto-route`, `tun.route-address`, `tun.route-exclude-address` | Session DNS and route ownership | `sing-tun` DNS mutation edits persistent macOS preferences instead of SwitchBoard's temporary session-scoped macOS DNS resolver. Under `GuardTunnel`, `switchboard-root` owns all guard and split routes, so `auto-route` is `false`. Under `GuardMode.Off`, explicit non-zero routes are required when `auto-route` is `true` so `0.0.0.0/0` or `::/0` is never installed. | Enforced identically by the compiler, verifier, and `switchboard-root`. |
| `allow-lan` and `bind-address` | Loopback default | When `allow-lan` is `false` or omitted, binding a wildcard or non-loopback `bind-address` exposes proxy ports on LAN interfaces. | Non-loopback `bind-address` is rejected unless `allow-lan` is `true`. |
| `dns.listen` | Loopback DNS listener | The engine DNS listener must bind only to a loopback IP literal (`127.0.0.1:<port>` or `[::1]:<port>`). | Non-loopback or wildcard DNS endpoints are rejected. |

## 2. Allowed parameters

Every allowed key is exact-case matched. Duplicate keys differing only in case are rejected.

### Top-level keys

| Key | Value kind | Notes |
| --- | --- | --- |
| `mixed-port` | Scalar | `0` or `1..65535`; must not collide with `port` or `socks-port`. |
| `port` | Scalar | Optional HTTP proxy port (`1..65535`). |
| `socks-port` | Scalar | Optional SOCKS proxy port (`1..65535`). |
| `allow-lan` | Boolean | Governs whether `bind-address` may leave loopback. |
| `bind-address` | Scalar | Must be loopback when `allow-lan` is `false`. |
| `interface-name` | Scalar | Optional macOS interface name (`[A-Za-z0-9_.-]{1..32}`). |
| `mode` | Enum | `rule`, `global`, or `direct`. |
| `ipv6` | Boolean | Unquoted boolean. |
| `log-level` | Enum | `silent`, `error`, `warning`, `info`, or `debug`. |
| `unified-delay` | Boolean | Unquoted boolean. |
| `tcp-concurrent` | Boolean | Unquoted boolean. |
| `keep-alive-interval` | Integer | Bounded `5..600` seconds. |
| `geodata-mode` | Boolean | Selects `.dat` or `.mmdb` required geodata assets. |
| `geo-auto-update` | Boolean | Forced `false`. |
| `profile` | Mapping | `store-selected`, `store-fake-ip`. |
| `tun` | Mapping | `enable`, `stack`, `auto-route`, `auto-detect-interface`, `strict-route`, `mtu`, `endpoint-independent-nat`, `dns-mode`, `dns-hijack`, `route-address`, `route-exclude-address`. |
| `dns` | Mapping | `enable`, `ipv6`, `listen`, `enhanced-mode`, `fake-ip-range`, `fake-ip-filter`, `default-nameserver`, `proxy-server-nameserver`, `nameserver`, `fallback`, `fallback-filter` (`geoip`, `geoip-code`, `geosite`, `ipcidr`, `domain`). |
| `sniffer` | Mapping | `enable`, `force-dns-mapping`, `parse-pure-ip`, `override-destination`, `sniff` (`HTTP`, `TLS`, `QUIC` with `ports` and `override-destination`), `skip-domain`, `force-domain`. |
| `proxies` | Sequence | Exit mappings restricted per `type` below. |
| `proxy-providers` | Mapping | Per provider: `type: file`, `path`, and optional `health-check` (`enable`, `url`, `interval`, `lazy`). |
| `proxy-groups` | Sequence | `name`, `type`, `proxies`, `use`, `url`, `interval`, `timeout`, `lazy`, `strategy`. User groups cannot be named `GLOBAL`; in Global mode, SwitchBoard manages a `GLOBAL` `select` group starting with the configured Global target (groups and exits only). |
| `rule-providers` | Mapping | Per provider: `type: file`, `behavior`, `format`, `path`. |
| `rules` | Sequence | Quoted leaf and compound rules (`AND`, `OR`, `NOT`, max nesting depth 8). |

### Per-protocol exit allowlist

All nine supported exit protocols allow `name`, `type`, `server`, and `port`.

| Protocol (`type`) | Additional allowed keys | Nested option keys |
| --- | --- | --- |
| `ss` | `password`, `cipher`, `udp`, `plugin`, `plugin-opts` | `plugin-opts`: `mode`, `host` |
| `trojan` | `password`, `sni`, `alpn`, `skip-cert-verify`, `udp`, `network`, `ws-opts`, `grpc-opts` | `ws-opts`: `path`, `headers` (`Host`); `grpc-opts`: `grpc-service-name` |
| `vmess` | `uuid`, `cipher`, `alterId`, `tls`, `servername`, `skip-cert-verify`, `udp`, `network`, `ws-opts`, `grpc-opts` | `ws-opts`, `grpc-opts` |
| `vless` | `uuid`, `flow`, `tls`, `servername`, `skip-cert-verify`, `udp`, `client-fingerprint`, `reality-opts`, `network`, `ws-opts`, `grpc-opts` | `reality-opts`: `public-key`, `short-id`; `ws-opts`, `grpc-opts` |
| `hysteria2` | `password`, `sni`, `alpn`, `skip-cert-verify`, `obfs`, `up`, `down` | None |
| `wireguard` | `private-key`, `pre-shared-key`, `ip`, `ipv6`, `public-key`, `mtu`, `reserved`, `persistent-keepalive`, `remote-dns-resolve`, `dns`, `allowed-ips`, `udp` | None (only protocol allowed to carry `private-key` and `pre-shared-key`) |
| `socks5` | `password`, `username`, `tls`, `skip-cert-verify`, `udp` | None |
| `http` | `password`, `username`, `tls`, `skip-cert-verify`, `sni` | None |
| `tuic` | `uuid`, `sni`, `alpn`, `skip-cert-verify`, `congestion-controller`, `udp-relay-mode`, `reduce-rtt` | None |

### Promoted provider file payloads

Before a staged provider file enters `engine/providers/{proxy,rule}/`, `switchboard-root` enforces both an extension allowlist and structural payload verification:

| Provider kind | Allowed extensions | Verification |
| --- | --- | --- |
| `proxy` | `.yaml` only | Closed exact-case block-YAML with a single top-level `proxies` list checked against the per-protocol allowlist and global forbidden keys; no YAML anchors, aliases, flow collections, or tags; 16 MiB cap. |
| `rule` | `.yaml` | Closed exact-case block-YAML with a single top-level `payload` list of safe scalars; no anchors, aliases, flow collections, or tags; 16 MiB cap. Classical rules are scanned for `GEOIP`, `GEOSITE`, and `ASN` dependencies. |
| `rule` | `.txt` | Strict UTF-8 plain text with no NUL, control (except `\n` and `\r`), Bidi, format, private-use, or surrogate characters; 16 MiB cap. |
| `rule` | `.mrs` | Rejected during alpha. Binary `.mrs` rule sets remain disabled until a bounded structural verifier is implemented. |

## 3. macOS-safe parameters not yet supported

The following `mihomo v1.19.36` options were audited free of privileged file reads, auto-downloads, and macOS kernel hazards, but remain rejected until SwitchBoard adds support for them:

- **Basic and network:** `lan-allowed-ips`, `lan-disallowed-ips`, `find-process-mode`, `keep-alive-idle`, `disable-keep-alive`, `geodata-loader`, `geosite-matcher`, `inbound-tfo`, `inbound-mptcp`, `hosts`.
- **DNS:** `prefer-h3`, `use-hosts`, `use-system-hosts`, `respect-rules`, `direct-nameserver`, `direct-nameserver-follow-policy`, `nameserver-policy`, `proxy-server-nameserver-policy`, `fake-ip-filter-mode`, `fake-ip-ttl`, `ipv6-timeout`, `cache-algorithm`, `cache-max-size`, `fallback-lazy-query`.
- **TUN:** `udp-timeout`, `icmp-timeout`, `disable-icmp-forwarding`, `recvmsgx`, `exclude-src-port`, `exclude-dst-port`, `exclude-interface`.
- **Sniffer:** `skip-src-address`, `skip-dst-address`.
- **Exits, groups, and providers:** exit `tfo`, `mptcp`, `ip-version`, `dialer-proxy`, `fingerprint`, `packet-encoding`, `xudp`, `obfs-password`, `udp-over-tcp`, inline `ech-opts.{enable,config}`; group `tolerance`, `max-failed-times`, `disable-udp`, `expected-status`, `filter`, `exclude-filter`, `exclude-type`, `hidden`; provider `filter`, `exclude-filter`, `exclude-type`, `health-check.expected-status`, safe `override` flags (`tfo`, `mptcp`, `udp`, `skip-cert-verify`, `additional-prefix`, `additional-suffix`).
- **Rules:** `DOMAIN-WILDCARD`, `IP-SUFFIX`, `SRC-IP-CIDR`, `SRC-GEOIP`, `SRC-IP-ASN`, `SRC-PORT`, `PROCESS-PATH`, `DSCP`.
