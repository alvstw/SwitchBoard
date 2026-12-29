import { useEffect, useState } from 'react'
import type {
  Api, ApiFailure, ApiResult, ApplyConfigRequest, ConfigApplyResultDto, ConfigOperationStatusDto,
  RollbackRequest,
} from '../api.ts'
import { useSession } from '../frame/SessionContext.tsx'
import { hasCapability } from '../lib/permissions.ts'
import { Badge } from '../ui/Badge.tsx'
import { Button } from '../ui/Button.tsx'
import { RefusalBanner } from '../ui/RefusalBanner.tsx'

interface Submission {
  key: string
  response: Promise<ApiResult<ConfigApplyResultDto>>
}

// Remember only the caller's receipt while navigating within this session. Never replay a write.
const outstanding = new WeakMap<Api, Submission>()

export function OperationStepper({ status, accepted, error, requestKey, onRetry, onDismiss }: {
  status?: ConfigOperationStatusDto
  accepted?: ConfigApplyResultDto
  error?: ApiFailure
  requestKey?: string
  onRetry: () => void
  onDismiss?: () => void
}) {
  const outcome = status?.outcome
  const phase = status?.phase ?? ''
  const failed = outcome === 'Rejected' || outcome === 'RolledBack' || outcome === 'RollbackFailed' || (!!error && !status)
  const done = outcome === 'Committed'
  const verifying = outcome === 'Pending' && (phase === 'Verifying' || phase === 'Applying')

  if (done && !error && !accepted?.warnings.length && !status?.detail) {
    return <div className="between rounded-xl border border-edge bg-raised px-4 py-2.5" role="status">
      <div className="actions">
        <Badge tone="ok">Committed</Badge>
        <strong className="text-sm">Revision {String(status?.committedRevision ?? status?.candidateRevision ?? '')} is active</strong>
        <small className="text-xs">Validated · Applied · Health verified</small>
      </div>
      {onDismiss && <Button variant="ghost" aria-label="Dismiss status" onClick={onDismiss}>×</Button>}
    </div>
  }

  const stepClass = (state: 'idle' | 'active' | 'done' | 'alert') =>
    'apply-step' + (state === 'idle' ? '' : ' apply-step-' + state)

  const s1: 'idle' | 'active' | 'done' | 'alert' = failed && (phase === 'Validating' || !status) ? 'alert'
    : (status || accepted) ? 'done' : 'active'
  const s2: 'idle' | 'active' | 'done' | 'alert' = failed && phase === 'Applying' ? 'alert'
    : done || verifying ? 'done' : (status || accepted) ? 'active' : 'idle'
  const s3: 'idle' | 'active' | 'done' | 'alert' = outcome === 'RolledBack' || outcome === 'RollbackFailed' ? 'alert'
    : done ? 'done' : verifying ? 'active' : 'idle'
  const s4: 'idle' | 'active' | 'done' | 'alert' = done ? 'done'
    : failed ? 'alert' : 'idle'

  return <div className="space-y-3 rounded-xl border border-edge bg-raised p-4" role="status">
    <div className="between">
      <strong>
        {done ? `Revision ${String(status?.committedRevision ?? status?.candidateRevision ?? '')} is active`
          : outcome === 'RolledBack' ? 'Automatically rolled back to previous good revision'
            : outcome === 'RollbackFailed' ? 'Rollback failed — manual check required'
              : outcome === 'Rejected' ? 'Configuration rejected'
                : 'Applying configuration…'}
      </strong>
      <div className="actions">
        <Badge tone={done ? 'ok' : failed ? 'alert' : 'warn'}>
          {outcome ?? (accepted ? 'Applying' : error ? 'Refused' : 'Submitting')}
        </Badge>
        {onDismiss && <Button variant="ghost" aria-label="Dismiss status" onClick={onDismiss}>×</Button>}
      </div>
    </div>

    <div className="apply-stepper">
      <div className={stepClass(s1)}><span>1. Validate</span><span>{s1 === 'done' ? '✓' : s1 === 'alert' ? '✕' : '…'}</span></div>
      <div className={stepClass(s2)}><span>2. Apply</span><span>{s2 === 'done' ? '✓' : s2 === 'alert' ? '✕' : s2 === 'active' ? '…' : '—'}</span></div>
      <div className={stepClass(s3)}>
        <span>3. Verify health</span>
        <span>{s3 === 'done' ? '✓' : s3 === 'active' ? `${String(status?.verificationDurationSeconds ?? 15)} s` : s3 === 'alert' ? '✕' : '—'}</span>
      </div>
      <div className={stepClass(s4)}>
        <span>4. Active</span>
        <span>{done ? `Rev ${String(status?.committedRevision ?? '')}` : failed ? (outcome ?? 'Error') : '—'}</span>
      </div>
    </div>

    {error && <RefusalBanner action={requestKey ? 'Check apply outcome' : 'Change configuration'} error={error} />}
    {error && requestKey && <div className="between">
      <small>Outcome unknown · key <code>{requestKey}</code></small>
      <Button onClick={onRetry}>Check outcome</Button>
    </div>}
    {accepted?.warnings.map((w, i) => <p key={i} className="text-warn">{w}</p>)}
    {status?.detail && <p className="text-xs text-secondary">{status.detail}</p>}
    {status?.outcome === 'RollbackFailed' && <p className="notice tone-alert">Reconcile the effective revision on this Mac before making further changes.</p>}
  </div>
}

export function useConfigOperation() {
  const { api, configTick, session } = useSession()
  const [request, setRequest] = useState(() => outstanding.get(api))
  const [observation, setObservation] = useState<{ status: ConfigOperationStatusDto; tick: number }>()
  const status = observation?.status
  const [error, setError] = useState<ApiFailure>()
  const [accepted, setAccepted] = useState<ConfigApplyResultDto>()
  const [refresh, setRefresh] = useState(0)
  const [retry, setRetry] = useState(0)
  const [committed, setCommitted] = useState('')
  const pending = !!request && (!status || status.outcome === 'Pending')
  const locked = pending || status?.outcome === 'RollbackFailed'

  function submit(input: ApplyConfigRequest | RollbackRequest) {
    const apply = 'canonicalSnapshotJson' in input
    if (locked || outstanding.has(api) || !hasCapability(session, apply ? 'network.config.write' : 'network.config.rollback')) return
    const job = { key: input.clientRequestKey, response: apply ? api.applyNetworkConfig(input) : api.rollbackNetworkConfig(input) }
    outstanding.set(api, job)
    setRequest(job)
    setAccepted(undefined)
    setObservation(undefined)
    setError(undefined)
  }

  useEffect(() => {
    if (!request || !pending) return
    let current = true
    const cancelled = () => !current
    let timer: number | undefined
    const job = request
    async function follow() {
      const response = await job.response
      if (cancelled()) return
      if (response.ok) setAccepted(response.data)
      else if (['validation', 'forbidden', 'unauthorized', 'conflict'].includes(response.error.kind)) {
        setError(response.error)
        outstanding.delete(api)
        setRequest(undefined)
        setRefresh(n => n + 1)
        return
      }
      const id = response.ok ? response.data.operationId : undefined
      const read = id ? await api.getConfigOperation(id) : await api.getConfigOperationByKey(job.key)
      if (cancelled()) return
      if (!read.ok) {
        setError(read.error)
        if (read.error.kind === 'network' || read.error.kind === 'unavailable')
          timer = window.setTimeout(() => { void follow() }, 5000)
        return
      }
      const next = read.data
      if (!next.operationId || !Number.isSafeInteger(next.operationVersion)
        || !['Pending', 'Rejected', 'RolledBack', 'RollbackFailed', 'Committed'].includes(next.outcome)
        || (id && next.operationId !== id) || (status && status.operationId !== next.operationId)) {
        setError({ kind: 'protocol', code: 'ProtocolViolation', message: 'Operation readback did not match the request. Check the revision before continuing.', status: read.status })
        return
      }
      setError(undefined)
      if (status && next.operationVersion < status.operationVersion) {
        timer = window.setTimeout(() => { void follow() }, 1500)
        return
      }
      if (next.outcome !== 'Pending') {
        if (next.outcome !== 'RollbackFailed') outstanding.delete(api)
        if (next.outcome === 'Committed') setCommitted(next.operationId)
        setRefresh(n => n + 1)
      }
      setObservation({ status: next, tick: configTick })
    }
    timer = window.setTimeout(() => { void follow() }, observation?.tick === configTick ? 1500 : 0)
    return () => { current = false; window.clearTimeout(timer) }
  }, [api, request, status, observation, pending, configTick, retry])

  const dismissible = !locked
  function dismiss() {
    if (!dismissible) return
    setRequest(undefined)
    setAccepted(undefined)
    setObservation(undefined)
    setError(undefined)
  }

  const panel = (request || error || status) ? <OperationStepper
    {...(status === undefined ? {} : { status })}
    {...(accepted === undefined ? {} : { accepted })}
    {...(error === undefined ? {} : { error })}
    {...(request === undefined ? {} : { requestKey: request.key })}
    onRetry={() => { setRetry(n => n + 1) }}
    {...(dismissible ? { onDismiss: dismiss } : {})}
  /> : null

  return { submit, panel, locked, refresh, committed }
}
