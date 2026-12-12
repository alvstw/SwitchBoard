import type { ApiFailure } from '../api.ts'
import { Button } from '../ui/Button.tsx'
import { CliHint, commands } from '../ui/CliHint.tsx'
import { RefusalBanner } from '../ui/RefusalBanner.tsx'
import { Brand } from './Brand.tsx'

export function SignInGate({ busy, error, onRetry }: {
  busy: boolean; error: ApiFailure | null; onRetry: () => void
}) {
  return <main className="gate">
    <section aria-labelledby="gate-title">
      <Brand />
      <h1 id="gate-title">{busy ? 'Opening session…' : 'Open the Dashboard'}</h1>
      <p>Run this command in Terminal on this Mac. The link opens automatically and expires after 30 seconds.</p>
      <CliHint command={commands.ui} />
      {error && <RefusalBanner action="Dashboard session" error={error} />}
      <Button variant="primary" busy={busy} onClick={onRetry}>Retry session</Button>
      <details><summary>Emergency guard access</summary>
        <p>Unsealing the guard may allow direct traffic. Only run this command if you intend to release it.</p>
        <CliHint command={commands.unseal} />
      </details>
    </section>
  </main>
}
