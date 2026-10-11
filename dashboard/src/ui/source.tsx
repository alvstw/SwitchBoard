import { useState } from 'react'
import type { CallRecord } from '../api.ts'
import { useCalls } from '../frame/context.ts'
import { writeBody } from '../lib/calls.ts'
import { duration, utcClock } from '../lib/time.ts'
import { Button } from './button.tsx'

function Call({ name, record }: { name: string; record: CallRecord | undefined }) {
  const [copied, setCopied] = useState(false)
  if (record === undefined) {
    return (
      <div className="px-3.5 py-2">
        <div className="font-mono text-sm">{name}</div>
        <div className="text-xs text-muted">Not asked yet in this session.</div>
      </div>
    )
  }

  const body = writeBody(record)
  const copy = () => {
    void navigator.clipboard.writeText(body).then(
      () => {
        setCopied(true)
      },
      () => {
        setCopied(false)
      },
    )
  }

  return (
    <div className="px-3.5 py-2">
      <div className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5 font-mono text-sm">
        <span className="font-semibold wrap-anywhere">
          {record.method} {record.path}
        </span>
        <span className={record.status !== null && record.status < 400 ? 'text-ink-2' : 'text-crit-ink'}>
          {record.status === null ? 'no answer' : String(record.status)}
          {record.kind !== null && ` ${record.kind}`}
        </span>
        <span className="text-ink-2">{duration(record.durationMs)}</span>
      </div>
      <div className="mt-0.5 flex flex-wrap items-baseline gap-x-3 font-mono text-xs text-muted">
        <span>asked {utcClock(record.askedAt, true)}</span>
        <span>asOf {record.asOf ?? 'not given'}</span>
        <span>Trace-Id {record.traceId ?? 'not given'}</span>
        {!record.withheld && record.body !== null && (
          <Button variant="quiet" className="ml-auto px-0 py-0 font-sans" onClick={copy}>
            {copied ? 'Copied' : 'Copy the answer'}
          </Button>
        )}
      </div>
      {record.withheld || record.body === null || record.body === undefined ? (
        <p className="mt-1.5 rounded-sm border border-line bg-page px-2.5 py-2 text-xs text-ink-2">{body}</p>
      ) : (
        // The answer is text and is shown as text: nothing the daemon reports is ever read as markup.
        <pre tabIndex={0} aria-label={`The answer to ${name}`} className="mt-1.5 max-h-52 overflow-auto rounded-sm border border-line bg-page px-2.5 py-2 font-mono text-xs leading-[1.5] text-ink-2">
          {body}
        </pre>
      )}
    </div>
  )
}

/**
 * The raw thing, one step from a panel: the calls that filled it, each with its status, how long it took, and
 * the answer exactly as the daemon gave it. An answer that carries a secret was never kept, and says so.
 */
export function SourceView({ names, id }: { names: readonly string[]; id: string }) {
  const calls = useCalls()

  return (
    <div id={id} className="divide-y divide-line border-b border-line bg-raised/40">
      {names.map((name) => (
        <Call key={name} name={name} record={calls.get(name)} />
      ))}
    </div>
  )
}
