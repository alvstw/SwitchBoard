import { useState } from 'react'
import type { SubmitEvent } from 'react'
import { ApiError, Routes, SwitchBoardApi, isSilence, isUnauthenticated } from '../api.ts'
import { looksLikeToken } from '../lib/permissions.ts'
import { Button } from '../ui/button.tsx'
import { Lamp } from '../ui/lamp.tsx'
import { Refusal } from '../ui/refusal.tsx'

/**
 * Asks the daemon whether it accepts a token. The session's own route says so for a token with any permission;
 * a daemon that does not have that route yet answers 404, and the engine's facts are asked for in its place.
 * Whatever the daemon itself answers, short of "not authenticated", is the answer of a daemon that knows the
 * token: one that may not observe may hold other permissions, and an engine in trouble is not the token's
 * fault. When nothing answers, nothing is known, and the token is not taken on trust.
 */
async function isAccepted(token: string): Promise<void> {
  const api = new SwitchBoardApi(token)
  const questions = [() => api.getSession(), () => api.getEngine()]
  for (const ask of questions) {
    try {
      if ((await ask()) !== null) {
        return
      }
    } catch (error) {
      if (!(error instanceof ApiError) || isUnauthenticated(error) || isSilence(error)) {
        throw error
      }

      return
    }
  }
}

interface TokenGateProps {
  onAccepted: (token: string) => void
  /** True when a session has just ended because the daemon stopped accepting its token. */
  ended?: boolean
}

export function TokenGate({ onAccepted, ended = false }: TokenGateProps) {
  const [entered, setEntered] = useState('')
  const [shape, setShape] = useState(false)
  const [failure, setFailure] = useState<unknown>(null)
  const [busy, setBusy] = useState(false)

  const submit = (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault()
    const token = entered.trim()
    setFailure(null)

    // The shape is checked here only to catch a bad paste early; whether the token is accepted is the
    // daemon's decision alone.
    if (!looksLikeToken(token)) {
      setShape(true)
      return
    }

    setShape(false)
    setBusy(true)
    isAccepted(token)
      .then(
        () => {
          onAccepted(token)
        },
        (error: unknown) => {
          setFailure(error)
        },
      )
      .finally(() => {
        setBusy(false)
      })
  }

  return (
    <main className="mx-auto flex min-h-full max-w-[30rem] flex-col justify-center px-5 py-10">
      <h1 className="text-md font-semibold">SwitchBoard</h1>
      <p className="mt-1 text-ink-2">This Mac&apos;s system manager. The dashboard does what an access token allows, and nothing without one.</p>
      {ended && (
        <p role="status" className="mt-4 rounded-sm border border-warn bg-warn-wash px-3 py-2 text-[12.5px]">
          <Lamp status="attention">
            <span className="font-sans whitespace-normal">The session ended: the daemon stopped accepting its token. It expired, or it was revoked.</span>
          </Lamp>
        </p>
      )}
      <form onSubmit={submit} className="mt-6 rounded-md border border-line bg-surface p-4">
        <label htmlFor="token" className="block text-[12.5px] text-ink-2">
          Access token
        </label>
        <div className="mt-1.5 flex gap-2">
          <input
            id="token"
            type="password"
            autoComplete="off"
            spellCheck={false}
            autoFocus
            aria-describedby="token-about"
            aria-invalid={shape}
            placeholder="sb_…"
            value={entered}
            onChange={(event) => {
              setEntered(event.target.value)
            }}
            className="min-w-0 flex-1 rounded-sm border border-line-2 bg-page px-2.5 py-1.5 font-mono text-sm text-ink placeholder:text-muted focus:border-accent"
          />
          <Button type="submit" variant="primary" hint={'⏎'} disabled={busy || entered.trim() === ''}>
            Connect
          </Button>
        </div>
        {shape && (
          <p role="alert" className="mt-2 text-[12.5px] text-crit-ink">
            That is not a SwitchBoard access token. It has the shape <span className="font-mono text-sm">sb_&lt;32 hex id&gt;_&lt;secret&gt;</span>.
          </p>
        )}
        {failure !== null && <Refusal error={failure} needs="Observe" call={`GET ${Routes.session}, then GET ${Routes.engine}`} className="mt-3" />}
      </form>
      <dl id="token-about" className="mt-4 grid grid-cols-[max-content_minmax(0,1fr)] gap-x-4 gap-y-1.5 text-[12.5px] text-ink-2">
        <dt className="text-muted">Issued by</dt>
        <dd>
          an administrator, with <span className="font-mono text-sm wrap-anywhere">switchboard platform access token issue</span>
        </dd>
        <dt className="text-muted">Sent</dt>
        <dd>
          only in the <span className="font-mono text-sm">Authorization</span> header, to this origin
        </dd>
        <dt className="text-muted">Kept</dt>
        <dd>for this tab only, and gone when the tab closes</dd>
      </dl>
    </main>
  )
}
