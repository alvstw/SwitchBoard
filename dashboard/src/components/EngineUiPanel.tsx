import { useState } from 'react'
import type { EngineUi, EngineUiGrant, SwitchBoardApi } from '../api.ts'
import { describeFailure } from '../api.ts'
import type { Resource } from '../useResource.ts'

const DefaultMinutes = 30

/** A link is offered only to this machine. Anything else the daemon might report is shown as plain text. */
function isLocal(url: string): boolean {
  try {
    const parsed = new URL(url)
    return parsed.protocol === 'http:' && ['127.0.0.1', 'localhost', '[::1]'].includes(parsed.hostname)
  } catch {
    return false
  }
}

/**
 * The switch for the engine's own web UI. That UI is the engine's, not SwitchBoard's: it is closed unless
 * someone with the highest permission opens it here, for a limited time.
 */
export function EngineUiPanel({ api, engineUi, onChanged }: { api: SwitchBoardApi; engineUi: Resource<EngineUi>; onChanged: () => void }) {
  const [minutes, setMinutes] = useState(String(DefaultMinutes))
  const [grant, setGrant] = useState<EngineUiGrant | null>(null)
  const [busy, setBusy] = useState(false)
  const [failure, setFailure] = useState<string | null>(null)

  const current = engineUi.data
  const open = current?.state === 'Open'

  // The secret is shown once, held in memory only, and dropped as soon as the engine UI is seen closed.
  const secret = open ? (grant?.secret ?? null) : null

  const act = (action: Promise<unknown>) => {
    setBusy(true)
    setFailure(null)
    action
      .catch((error: unknown) => {
        setFailure(describeFailure(error, 'Administer'))
      })
      .finally(() => {
        setBusy(false)
        onChanged()
      })
  }

  const lifetime = Number.parseInt(minutes, 10)

  return (
    <section>
      <h2>Engine&apos;s own web UI</h2>
      {engineUi.error !== null && <p className="failure">{describeFailure(engineUi.error, 'Observe')}</p>}
      {failure !== null && <p className="failure">{failure}</p>}
      {current !== null && !open && (
        <p>
          Closed: nothing listens.{' '}
          <label>
            Open for{' '}
            <input
              type="number"
              min={1}
              max={480}
              value={minutes}
              onChange={(event) => {
                setMinutes(event.target.value)
              }}
            />{' '}
            minutes
          </label>{' '}
          <button
            type="button"
            disabled={busy || !Number.isInteger(lifetime) || lifetime < 1}
            onClick={() => {
              act(api.openEngineUi(lifetime).then(setGrant))
            }}
          >
            Open
          </button>
        </p>
      )}
      {current !== null && open && (
        <>
          <dl>
            <dt>Open at</dt>
            <dd>
              {current.url !== null && isLocal(current.url) ? (
                <a href={current.url} target="_blank" rel="noreferrer noopener">
                  {current.url}
                </a>
              ) : (
                (current.url ?? 'not reported')
              )}
            </dd>
            <dt>Backend to enter</dt>
            <dd>{current.address ?? 'not reported'}</dd>
            <dt>Closes by itself</dt>
            <dd>{current.expiresAt === null ? 'not reported' : new Date(current.expiresAt).toLocaleTimeString()}</dd>
            {secret !== null && (
              <>
                <dt>Secret to enter</dt>
                <dd>
                  <code className="secret">{secret}</code>
                </dd>
              </>
            )}
          </dl>
          {secret !== null && (
            <p className="warning">Shown once. Whoever holds this secret can steer the engine through its own web UI until it closes.</p>
          )}
          <button
            type="button"
            disabled={busy}
            onClick={() => {
              act(
                api.closeEngineUi().then(() => {
                  setGrant(null)
                }),
              )
            }}
          >
            Close now
          </button>
        </>
      )}
    </section>
  )
}
