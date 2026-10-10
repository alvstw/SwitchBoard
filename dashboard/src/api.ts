// The dashboard's only way to the system: SwitchBoard's own API. It never talks to the engine, and it knows
// nothing of the engine's protocol. Types mirror the daemon's contracts in SwitchBoard.Application.Contracts.

export type RoutingMode = 'Unknown' | 'Rule' | 'Global' | 'Direct'
export type ProxyGroupKind = 'Unknown' | 'Selector' | 'Fallback' | 'UrlTest' | 'LoadBalance' | 'Relay'
export type ControllerTransport = 'Unknown' | 'UnixSocket' | 'LoopbackTcp'
export type ControllerExposure = 'Unknown' | 'Closed' | 'SecretProtected' | 'Open'
export type EngineUiState = 'Closed' | 'Open'
export type ActorKind = 'AccessToken' | 'LocalOperator'
export type ControlActionKind = 'SelectProxy' | 'IssueAccessToken' | 'RevokeAccessToken' | 'OpenEngineUi' | 'CloseEngineUi'
export type ControlOutcome = 'Succeeded' | 'Rejected' | 'Failed'
export type Permission = 'Observe' | 'Control' | 'Administer'

export interface EngineStatus {
  version: string
  mode: RoutingMode
  tunnel: { enabled: boolean; device: string | null; stack: string | null }
  inbound: { mixedPort: number; allowLan: boolean }
  controller: { transport: ControllerTransport; exposure: ControllerExposure; isExclusive: boolean }
  outboundInterface: string | null
  ipv6Enabled: boolean
}

export interface ProxyGroup {
  name: string
  kind: ProxyGroupKind
  acceptsManualSelection: boolean
  selected: string | null
  members: string[]
}

export interface ControlAuditEntry {
  id: string
  occurredAt: string
  actor: { kind: ActorKind; tokenId: string | null; name: string }
  action: ControlActionKind
  target: string
  previousValue: string | null
  requestedValue: string | null
  outcome: ControlOutcome
  reason: string | null
}

export interface EngineUi {
  state: EngineUiState
  address: string | null
  url: string | null
  expiresAt: string | null
}

export interface EngineUiGrant {
  engineUi: EngineUi
  secret: string
}

/** A refusal the daemon explained, as a problem document. */
export class ApiError extends Error {
  readonly status: number
  readonly detail: string | null

  constructor(status: number, title: string, detail: string | null) {
    super(title)
    this.name = 'ApiError'
    this.status = status
    this.detail = detail
  }
}

/** The daemon could not be reached at all. */
export class UnreachableError extends Error {
  constructor() {
    super('The daemon did not answer.')
    this.name = 'UnreachableError'
  }
}

type Fetcher = (input: string, init: RequestInit) => Promise<Response>

export class SwitchBoardApi {
  readonly #token: string
  readonly #fetcher: Fetcher

  constructor(token: string, fetcher: Fetcher = (input, init) => fetch(input, init)) {
    this.#token = token
    this.#fetcher = fetcher
  }

  getEngine(signal?: AbortSignal): Promise<EngineStatus> {
    return this.#request('GET', '/v1/engine', undefined, signal)
  }

  async listProxyGroups(signal?: AbortSignal): Promise<ProxyGroup[]> {
    return (await this.#request<{ groups: ProxyGroup[] }>('GET', '/v1/routing/proxy-groups', undefined, signal)).groups
  }

  /** Changes where traffic leaves. Needs the Control permission. */
  selectProxy(group: string, proxy: string): Promise<ProxyGroup> {
    return this.#request('PUT', `/v1/routing/proxy-groups/${encodeURIComponent(group)}/selection`, { proxy })
  }

  async listControlAudit(limit: number, signal?: AbortSignal): Promise<ControlAuditEntry[]> {
    const path = `/v1/admin/control-audit?limit=${String(limit)}`
    return (await this.#request<{ entries: ControlAuditEntry[] }>('GET', path, undefined, signal)).entries
  }

  getEngineUi(signal?: AbortSignal): Promise<EngineUi> {
    return this.#request('GET', '/v1/engine/ui', undefined, signal)
  }

  /** Opens the engine's own web UI for a limited time. Needs the Administer permission. */
  openEngineUi(lifetimeMinutes: number | null): Promise<EngineUiGrant> {
    return this.#request('POST', '/v1/engine/ui/open', lifetimeMinutes === null ? {} : { lifetimeMinutes })
  }

  closeEngineUi(): Promise<EngineUi> {
    return this.#request('POST', '/v1/engine/ui/close', {})
  }

  async #request<T>(method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
    // SECURITY INVARIANT: the token travels in the Authorization header and nowhere else: never in a URL, a
    // cookie, or a request body. Requests go to this origin only, are never cached, and follow no redirect.
    const headers: Record<string, string> = { Accept: 'application/json', Authorization: `Bearer ${this.#token}` }
    const init: RequestInit = { method, headers, credentials: 'omit', cache: 'no-store', redirect: 'error', referrerPolicy: 'no-referrer' }
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json'
      init.body = JSON.stringify(body)
    }

    if (signal !== undefined) {
      init.signal = signal
    }

    let response: Response
    try {
      response = await this.#fetcher(path, init)
    } catch (error) {
      if (error instanceof DOMException && error.name === 'AbortError') {
        throw error
      }

      throw new UnreachableError()
    }

    if (!response.ok) {
      throw await toApiError(response)
    }

    return (await response.json()) as T
  }
}

async function toApiError(response: Response): Promise<ApiError> {
  let title = response.statusText
  let detail: string | null = null
  try {
    const problem = (await response.json()) as { title?: unknown; detail?: unknown }
    if (typeof problem.title === 'string') {
      title = problem.title
    }

    if (typeof problem.detail === 'string') {
      detail = problem.detail
    }
  } catch {
    // A refusal without a problem document, such as 401 and 403, is described by its status alone.
  }

  return new ApiError(response.status, title, detail)
}

/** Says what went wrong in words for the person at the dashboard. */
export function describeFailure(error: unknown, needs: Permission): string {
  if (error instanceof UnreachableError) {
    return 'The daemon did not answer. Is it running?'
  }

  if (error instanceof ApiError) {
    switch (error.status) {
      case 401:
        return 'The access token was not accepted.'
      case 403:
        return `This access token lacks the ${needs} permission.`
      default:
        return error.detail ?? error.message
    }
  }

  return 'Something unexpected went wrong.'
}

export function isUnauthenticated(error: unknown): boolean {
  return error instanceof ApiError && error.status === 401
}
