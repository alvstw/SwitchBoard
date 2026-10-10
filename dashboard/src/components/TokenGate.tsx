import { useState } from 'react'
import type { SubmitEvent } from 'react'
import { ApiError, SwitchBoardApi, describeFailure } from '../api.ts'

// The shape of a SwitchBoard access token. Checking it here only catches a bad paste early; whether the token
// is accepted is the daemon's decision alone.
const TokenShape = /^sb_[0-9a-f]{32}_[A-Za-z0-9_-]{43}$/

export function TokenGate({ onAccepted }: { onAccepted: (token: string) => void }) {
  const [entered, setEntered] = useState('')
  const [failure, setFailure] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const submit = (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault()
    const token = entered.trim()
    if (!TokenShape.test(token)) {
      setFailure('That is not a SwitchBoard access token. It starts with "sb_".')
      return
    }

    setBusy(true)
    setFailure(null)
    new SwitchBoardApi(token)
      .getEngine()
      .then(
        () => {
          onAccepted(token)
        },
        (error: unknown) => {
          // A token that may not observe is still a token the daemon knows: it may hold other permissions.
          if (error instanceof ApiError && error.status === 403) {
            onAccepted(token)
          } else if (error instanceof ApiError && error.status !== 401) {
            // The daemon knows the token; it is the engine that is in trouble, and the dashboard says so.
            onAccepted(token)
          } else {
            setFailure(describeFailure(error, 'Observe'))
          }
        },
      )
      .finally(() => {
        setBusy(false)
      })
  }

  return (
    <main className="gate">
      <h1>SwitchBoard</h1>
      <form onSubmit={submit}>
        <label htmlFor="token">Access token</label>
        <input
          id="token"
          type="password"
          autoComplete="off"
          spellCheck={false}
          value={entered}
          onChange={(event) => {
            setEntered(event.target.value)
          }}
        />
        <button type="submit" disabled={busy || entered.trim() === ''}>
          Connect
        </button>
        {failure !== null && <p className="failure">{failure}</p>}
      </form>
      <p className="hint">
        An administrator issues tokens with <code>switchboard token issue</code>. The token is kept for this tab only.
      </p>
    </main>
  )
}
