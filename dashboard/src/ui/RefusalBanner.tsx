import type { ApiFailure } from '../api.ts'
import { errorLabels } from '../lib/address.ts'
import { Button } from './Button.tsx'

export function RefusalBanner({ error, action, onRetry }: { error: ApiFailure; action: string; onRetry?: () => void }) {
  return <div role="alert" className="notice tone-alert">
    <div><strong>{errorLabels[error.code]} · {action}</strong> <code>{error.code}{error.status ? ' · ' + String(error.status) : ''}</code>
      <p>{error.message}</p>
    </div>
    {onRetry && <Button onClick={onRetry}>Retry</Button>}
  </div>
}
