import type {
  AccessPermission, ConnectionState, GuardState, ProxyGroupKind, ReadingStanding, RecoveryMode, SetState,
} from '../api.ts'
import type { Destination } from './address.ts'

export type TipPos = 'top' | 'bottom' | 'right'
export type TipAlign = 'start' | 'center' | 'end'

export function tip(text: string | undefined, pos: TipPos = 'top', align: TipAlign = 'center'): Record<string, string> {
  if (!text) return {}
  const attrs: Record<string, string> = { 'data-tooltip': text }
  if (pos !== 'top') attrs['data-tip-pos'] = pos
  if (align !== 'center') attrs['data-tip-align'] = align
  return attrs
}

export const tips = {
  connection: {
    live: 'Connected to the SwitchBoard live event stream. Readings update automatically.',
    connecting: 'Opening a live connection to SwitchBoard.',
    reconnecting: 'Connection lost. Trying to reconnect automatically; readings may be out of date.',
    resync_required: 'Live stream missed updates. Reloading current state from SwitchBoard.',
    ended: 'Live updates stopped. Reconnect to resume automatic updates.',
  } satisfies Record<ConnectionState, string>,

  permission: {
    Observe: 'Read-only session. You can inspect status and logs, but cannot change runtime state or configuration.',
    Operate: 'Runtime control session. You can control the Engine, switch live proxies, and run scans, but cannot edit saved configuration.',
    Administer: 'Full administrative session. You can control the Engine, edit and apply configuration, and manage tokens and recovery settings.',
  } satisfies Record<AccessPermission, string>,

  header: {
    updateAvailable: 'A newer signed SwitchBoard release is available. Open Settings to view release notes and the upgrade command.',
    shortcuts: 'Show keyboard shortcuts for navigation, filtering, and dialogs.',
    signOut: 'Ends this browser session immediately and clears any unsaved draft edits in this tab.',
  },

  nav: {
    overview: 'At-a-glance status for Managed Network, Mac Security, and Monitor.',
    engine: 'Live Engine status, runtime controls, quick proxy switching, and read-only active rules.',
    routing: 'Edit and apply Managed Network policy, proxy groups, proxies, rules, revisions, and assets.',
    recovery: 'Connectivity monitor, automatic recovery mode, Guard tunnel status, leak audit, and Mac routes.',
    security: 'macOS security posture readings and system tampering baseline.',
    audit: 'Chained audit trail, audit verification, and state transitions.',
    settings: 'Display preferences such as timezone, active session and access tokens, and signed release updates.',
  } satisfies Record<Destination, string>,

  scope: {
    live: 'Takes effect on the running system right away after confirmation, without editing your saved configuration.',
    liveSwitch: 'Changes the active proxy for new connections immediately without modifying your saved configuration. Pauses automatic recovery for 120 seconds.',
    draft: 'Changes stay in a local browser draft until you click Apply below.',
    staged: 'This section has unsaved draft edits. Review and click Apply at the bottom of the page to activate them.',
  },

  engine: {
    start: 'Verifies the pinned Engine binary and starts it immediately using the active configuration revision.',
    reload: 'Hot-reloads the active configuration inside the running Engine process without dropping the tunnel. Falls back to a restart if reload fails.',
    restart: 'Stops the Engine, re-verifies the pinned binary, and starts a fresh process. Active connections may briefly reconnect.',
    stop: 'Stops the Engine process immediately. With Leak Guard protected, eligible traffic is held until the Engine starts or the guard is unsealed.',
    refresh: 'Re-reads live Engine status, proxy groups, configuration summary, and active rules.',
    circuitTripped: 'Automatic recovery hit its safety limit after repeated actions. Inspect the fault on Recovery & Guard before resetting.',
    supervisorUnreachable: 'SwitchBoard cannot reach its privileged root supervisor. Engine controls and guard readings are unavailable.',
    globalRouting: 'Active target for Global routing mode. All traffic uses this proxy group or proxy while ordered rules are paused.',
    globalSwitch: 'Switches Global routing to this proxy group or proxy immediately (asks for confirmation first).',
    openRecovery: 'Open Recovery & Guard to inspect probes, recovery mode, and Guard tunnel details.',
    openConfig: 'Open Routing to edit policy, proxy groups, proxies, rules, or advanced settings.',
  },

  engineState: {
    process: 'Current Engine process phase, OS process ID (PID), restart generation counter, version, and root supervisor reachability.',
    revision: 'Active configuration revision, previous known-good revision for rollback, and counts of configured proxies, groups, and rules.',
    traffic: 'How traffic on this Mac enters the Engine (Tunnel or System proxy), active routing mode, tunnel stack, DNS mode, and local proxy port.',
    guard: 'Whether Leak Guard blocks traffic leaks if the Engine stops, its current state, fault policy, dropped packets, and IPv6 blocking.',
    health: 'Latest connectivity health diagnosis, active Engine fault (if any), and whether the automatic recovery circuit breaker is tripped.',
    recovery: 'Current automatic recovery mode (Off, Watch, or Auto), monitor phase, and fault release timeout.',
  },

  groupKind: {
    Select: 'Manual pick — choose which proxy this group uses live.',
    Fallback: 'Automatic failover — uses the first healthy proxy in order and switches if it fails.',
    UrlTest: 'Automatic fastest — probes members periodically and picks the lowest-latency proxy.',
    LoadBalance: 'Automatic load balance — distributes connections across healthy members.',
  } satisfies Record<ProxyGroupKind, string>,

  groups: {
    pingAll: 'Measures round-trip latency from the Engine to every proxy listed in your live groups.',
    pingGroup: 'Measures round-trip latency to every proxy in this group.',
    toggleExpand: 'Toggle between compact summary cards and a searchable full list of every group and member.',
    editInConfig: 'Open Routing to add, remove, or reorder proxy groups and their members.',
    editGroups: 'Open the group editor to add, remove, rename, or reorder proxy groups and their members.',
    latencyPill: 'Latest measured round-trip delay through this proxy (green < 60 ms, amber < 120 ms, red ≥ 120 ms or failed).',
    switchMember: 'Switches this group to this proxy immediately (asks for confirmation first).',
    activeMember: 'Currently active proxy for this group.',
  },

  routing: {
    mapView: 'Show the visual traffic-flow diagram from rules through proxy groups to destinations.',
    listView: 'Show the searchable ordered rules table.',
    editInConfig: 'Open Routing to add, remove, or reorder routing rules.',
    freshness: 'Live means rules reflect the running Engine; Stale means the Engine is stopped or behind the saved revision. Mode shows how rules are evaluated.',
    testRoute: 'Simulates which active rule, proxy group, and proxy a destination host, IP, port, or app would match without sending live traffic.',
    loadMore: 'Fetches the next page of ordered rules from the active routing snapshot.',
    colPriority: 'Evaluation order. Rules run top to bottom and the first match wins.',
    colMatcher: 'Rule type, pattern, and DNS resolution behavior.',
    colGroups: 'Proxy group chain traversed for this rule.',
    colDestination: 'Resolved outbound proxy, DIRECT, or REJECT.',
    colConnection: 'Outbound protocol, server host, and port when resolved to a proxy.',
  },

  config: {
    routingRule: 'Evaluates your ordered rules top to bottom; first match decides where traffic goes.',
    routingGlobal: 'Routes all traffic through the selected Global target (a proxy group or proxy), ignoring ordered rules.',
    globalTarget: 'Default proxy group or proxy used when Routing Mode is Global. Direct and Reject are excluded; use Direct mode for direct traffic.',
    routingDirect: 'Bypasses proxies and sends all traffic directly from this Mac.',
    hotReloadHint: 'Changing this setting applies via hot-reload without restarting the Engine.',
    captureTunnel: 'Captures all traffic leaving this Mac through the Engine virtual network interface.',
    captureSystemProxy: 'Routes only apps that respect macOS system proxy settings.',
    restartHint: 'Changing this setting requires a brief Engine restart when applied.',
    guardProtected: 'Blocks eligible traffic from leaking directly if the Engine stops unexpectedly. Requires Tunnel capture.',
    guardOff: 'Allows traffic to fall back to direct connections if the Engine stops.',
    backToSetup: 'Discard this browser draft and return to the guided setup screen.',
    importYaml: 'Parse an existing Engine YAML file into your draft. Unchanged proxies keep their saved credentials automatically.',
    exportJson: 'Download the active configuration as a public JSON snapshot with all secrets omitted.',
    policyYaml: 'Preview the readable YAML SwitchBoard compiles for the Engine, including enforced guardrails (secrets stay redacted).',
    yamlEffective: 'Shows the final YAML compiled for the Engine, highlighting guardrails SwitchBoard enforces automatically.',
    yamlUser: 'Shows a readable YAML summary of your current draft configuration.',
    copyYaml: 'Copy this redacted YAML preview to the clipboard.',
    advanced: 'Edit Traffic & Tunnel, DNS & Synthetic IP, Listeners & General, Providers, and Sniffer settings.',
    advTraffic: 'Guard fault behavior, IPv6 blocking, system proxy bypass hosts, and virtual tunnel options.',
    advDns: 'Engine DNS resolver, nameservers, Synthetic IP range, and fallback filters.',
    advListeners: 'Local proxy ports, bind address, interface pinning, log level, and profile persistence.',
    advProviders: 'External proxy and rule set sources (local files or remote HTTPS URLs).',
    advSniffer: 'Optional protocol inspection to recover domain names from IP connections.',
    editProxy: 'Open the proxy editor to add, remove, or configure outbound proxy servers and write-only credentials.',
    dockHotReload: 'These changes can be activated without restarting the Engine process.',
    dockRestart: 'Includes tunnel, guard, or listener changes that require a brief Engine restart.',
    dockInitial: 'Creates Revision 1 and starts the Engine on this Mac.',
    diff: 'Review every staged change grouped by section before applying.',
    discard: 'Remove all unsaved edits and staged credentials in this browser tab.',
    apply: 'Validates your draft with SwitchBoard, then asks for confirmation before activating it.',
    inspectRevision: 'Inspect this revision’s metadata and read-only YAML or JSON snapshot.',
    rollback: 'Activates this earlier revision immediately after confirmation. Active connections may briefly reconnect.',
  },

  draftStatus: {
    draft: 'Added in this browser draft; not active until you click Apply below.',
    modified: 'Modified in this browser draft compared to the active revision.',
    removed: 'Marked for removal when you click Apply below.',
  },

  credentialStatus: {
    saved: 'Credential is stored encrypted on this Mac and kept automatically unless replaced.',
    staged: 'A new write-only credential is staged in memory and will be saved on Apply.',
    required: 'This protocol requires a credential before the configuration can be applied.',
    optional: 'Credentials are optional for this protocol.',
    removing: 'Stored credential will be removed when you click Apply.',
  },

  revisionStatus: {
    active: 'Revision currently running in the Engine.',
    previousGood: 'Last verified working revision before the current one; ready for rollback.',
    available: 'Materialized on this Mac and eligible for rollback.',
    unavailable: 'Not stored on disk as a runnable revision; cannot be rolled back directly.',
  },

  assets: {
    fetchGeodata: 'Downloads a geodata database over HTTPS and verifies its exact SHA-256 digest before installing.',
    importLocalGeodata: 'Installs a geodata file already on this Mac after verifying its exact SHA-256 digest.',
    syncProvider: 'Downloads and verifies a remote proxy or rule provider file by exact SHA-256 digest.',
  },

  rules: {
    filterTarget: 'Filter the rule list to show only rules routed to this destination.',
    ruleSets: 'Open Advanced → Providers to manage external rule sets referenced by your rules.',
    testSite: 'Simulate how your current draft rules route a domain, IP, or app before applying.',
    viewList: 'Edit, reorder, add, or remove rules one by one.',
    viewFlow: 'Visualize how draft rules flow through proxy groups to proxies and destinations.',
    viewBulk: 'Edit ordered rules together as plain CSV lines.',
    fallback: 'Default destination for traffic that does not match any rule above. Always stays last.',
    dragHandle: 'Drag to reorder priority.',
    noResolve: 'Matches IP rules without resolving domain names through DNS first.',
    moveUp: 'Move rule up (higher priority).',
    moveDown: 'Move rule down (lower priority).',
    editRule: 'Edit rule matcher and options.',
    removeRule: 'Remove rule from draft.',
  },

  overview: {
    enableWatch: 'Turns on read-only connectivity probes immediately without enabling automatic Engine restarts.',
    trafficCapture: 'How traffic on this Mac enters the Engine (Tunnel or System proxy).',
    activeRevision: 'Configuration revision currently active in Managed Network.',
    proxyPort: 'Local port on this Mac for apps configured to use the Engine as a proxy.',
  },

  recoveryMode: {
    Off: 'Disables connectivity probes and automatic recovery immediately.',
    Watch: 'Runs read-only probes and records proposed actions without restarting the Engine.',
    Auto: 'Runs probes and may reload or restart the Engine automatically when faults persist. Paused for 120 seconds after a manual proxy switch.',
  } satisfies Record<RecoveryMode, string>,

  recovery: {
    probes: 'Live connectivity checks used to diagnose stalls before taking or proposing any recovery action.',
    actionsWindow: 'Number of recovery actions taken in the rolling 15-minute window (max 3) and current escalation step.',
    circuitBreaker: 'Stops automatic recovery after repeated failures to prevent restart loops.',
    resetCircuit: 'Clears the tripped recovery circuit breaker and action history so automatic recovery can run again.',
    faultPolicy: 'Controls whether the guard holds traffic until manually unsealed (HoldUntilUnseal) or releases after a timeout (ReleaseAfterTimeout).',
    ipv6Block: 'Blocks IPv6 traffic on this Mac while Engine IPv6 is disabled so IPv6 cannot bypass the tunnel.',
    droppedPackets: 'Count of packets blocked by the guard while protecting against leaks.',
    unsealGuard: 'Releases the guard immediately and restores normal Mac network routing. Traffic may leave directly even if the Engine is stopped.',
    runLeakAudit: 'Runs a read-only check of current routes, DNS, and guard state for traffic that could bypass Managed Network.',
    auditPassed: 'No leak findings detected across the available evidence.',
    auditIncomplete: 'Some evidence sources were unavailable, so coverage could not be fully confirmed.',
    auditInconclusive: 'No concrete findings, but the audit could not prove clean isolation.',
    defaultOnly: 'Show only default gateway routes (default, 0.0.0.0/0, ::/0).',
    routeTruncated: 'The routing table exceeded the display cap; some routes are omitted.',
    routeFlags: 'macOS kernel routing flags (for example U = up, G = gateway, S = static, c = cloning).',
  },

  guardState: {
    Open: 'The guard is open. Traffic can leave directly.',
    Activating: 'The guard is starting. Coverage is not yet confirmed.',
    GuardTunnelActive: 'The guard tunnel is active for eligible traffic.',
    HoldingOnFault: 'The Engine faulted. The guard is holding eligible traffic.',
    Unsealing: 'Release is in progress. Restoration has not been confirmed.',
    FaultedOpen: 'The guard faulted open. Check the routes before relying on coverage.',
    Unavailable: 'Current guard coverage is unknown.',
  } satisfies Record<GuardState, string>,

  standing: {
    Exposed: 'Protection is off or weakened compared to its secure state.',
    Protected: 'Protection is enabled and matches its expected secure state.',
    NotRead: 'SwitchBoard could not read this protection (for example, missing permission or unsupported system state).',
    Unverified: 'Read succeeded, but this check has not been verified on your current macOS version.',
    NotJudged: 'Informational reading (such as a version or member list) without a Protected/Exposed verdict.',
  } satisfies Record<ReadingStanding, string>,

  tamperingState: {
    AsApproved: 'Observed items match your root-pinned baseline.',
    Changed: 'Items in this watched set differ from your approved baseline.',
    NotApproved: 'No baseline has been approved yet for this watched set.',
    NotRead: 'This watched set could not be read during the scan.',
    Unverified: 'Observed on a macOS version not yet verified for this watched set.',
  } satisfies Record<SetState, string>,

  security: {
    scanPosture: 'Re-reads all supported macOS security protections on this Mac now.',
    macOsVerification: 'Indicates whether this check’s parser and rule are verified for your installed macOS version.',
    scanTampering: 'Re-scans all watched macOS persistence and network sets and compares them against your approved baseline.',
    rootAnchor: 'Cryptographic digest pinned by root to detect unauthorized baseline changes.',
    seenDigest: 'SHA-256 digest of the system items observed in the latest scan.',
    baselineDigest: 'SHA-256 digest recorded when the baseline was last approved.',
    rootDigest: 'Independent digest stored by root to verify the approved baseline.',
    observedMembersPartial: 'Showing loaded members only. Load more to inspect the rest of this watched set.',
    loadMoreMembers: 'Fetches the next page of observed members in this watched set.',
  },

  settings: {
    timezone: 'Controls how timestamps are displayed across the dashboard. Storage, API payloads, CLI output, and audit digests stay in UTC.',
    saveTimezone: 'Saves the selected display timezone immediately and updates every open dashboard tab.',
    capabilities: 'Exact permissions granted to your current browser session.',
    revokeToken: 'Invalidates this access token immediately. Any CLI or script using it loses access right away and cannot be restored.',
    checkUpdates: 'Queries the configured update feed for newer signed releases. Does not download or install anything.',
    signatureVerified: 'The update manifest passed cryptographic signature verification.',
    signatureUnverified: 'The update manifest signature could not be verified.',
    updateEligible: 'A newer verified release is available for this Mac and channel.',
    updateNotEligible: 'No eligible newer release is available for this Mac and channel.',
  },

  audit: {
    verifyAuditChain: 'Recomputes the entire SHA-256 audit log chain and verifies it against the root-pinned tip anchor.',
    tipSequence: 'Sequence number of the most recent recorded audit entry.',
    droppedFloor: 'Entries removed by the size cap while still inside the minimum 7-day retention floor (0 expected under normal operation).',
    rootAnchor: 'Root-owned monotonic digest anchor that prevents silent audit history tampering.',
    firstRetained: 'Jump back to the oldest audit entries still retained.',
    loadNewer: 'Load the next page of newer audit entries.',
    transitionsMachine: 'Filter transitions by state machine.',
    transitionAccepted: 'The transition satisfied the state machine rules and took effect.',
    transitionRefused: 'The event was refused because it was not valid in the current state.',
    outcomeFilter: 'Filter the currently loaded audit entries by outcome.',
    sortOrder: 'Toggle display order of the currently loaded audit entries.',
    loadOlder: 'Load the previous page of older retained audit entries.',
    latestEntries: 'Jump back to the most recent retained audit entries.',
    entriesPerPage: 'Choose how many entries to fetch per page.',
    transitionsView: 'Show only state changes and refused transitions, or include repeated steady-state events.',
    loadMoreTransitions: 'Increase the page size to fetch more recent state transitions.',
  },
} as const
