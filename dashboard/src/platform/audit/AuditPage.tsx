import { useRef, useState } from 'react'
import type { ControlAuditEntry, ControlOutcome } from '../../api.ts'
import { Routes } from '../../api.ts'
import { usePageKeys } from '../../frame/context.ts'
import { useSession } from '../../frame/session.ts'
import { nameOfCall } from '../../lib/calls.ts'
import { chosenAmong } from '../../lib/chosen.ts'
import { countOf } from '../../lib/filter.ts'
import { sameToken } from '../../lib/permissions.ts'
import { choose } from '../../lib/stores.ts'
import { parseInstant, utcInstant } from '../../lib/time.ts'
import { Chip, Filter, TopRow } from '../../ui/filter.tsx'
import { Instant } from '../../ui/instant.tsx'
import { Kv, KvRow } from '../../ui/kv.tsx'
import { Lamp } from '../../ui/lamp.tsx'
import { moveChosen, useFollowChosen } from '../../ui/list.ts'
import { Panel } from '../../ui/panel.tsx'
import { Refusal } from '../../ui/refusal.tsx'
import { Segmented } from '../../ui/segmented.tsx'
import { EmptyRow, Row, RowName, Table, Td, Th } from '../../ui/table.tsx'
import { staleSince } from '../../useResource.ts'
import type { AuditLimit } from './audit.ts'
import { AuditLimits, Outcomes, countOutcomes, describeChange, matchesAudit, meaningOfBreak, meaningOfOutcome, statusOfOutcome } from './audit.ts'

const AuditCall = nameOfCall('GET', Routes.audit)

const ActorMeanings: Record<string, string> = {
  AccessToken: 'Authenticated over HTTP with an access token.',
  LocalOperator: 'Ran the switchboard command as the account that owns the data directory.',
}

function Given({ value }: { value: string | null }) {
  return value === null ? <span className="text-muted">null</span> : <span className="wrap-anywhere">{value}</span>
}

function EntryDetail({ entry, mine, stale }: { entry: ControlAuditEntry; mine: boolean; stale: number | null }) {
  return (
    <Panel title={<span className="font-mono text-[12.5px] font-bold">{entry.action}</span>} sub={`Control action · ${entry.outcome}`} sources={[AuditCall]} staleSince={stale}>
      <Kv>
        <KvRow name="occurredAt" exact>
          <Instant at={entry.occurredAt} form="whole" milliseconds />
        </KvRow>
        <KvRow name="outcome" exact meaning={meaningOfOutcome(entry.outcome)}>
          <Lamp status={statusOfOutcome(entry.outcome)}>{entry.outcome}</Lamp>
        </KvRow>
        <KvRow name="reason" exact>
          {entry.reason === null ? <Given value={null} /> : <span className="font-sans text-[12.5px]">{entry.reason}</span>}
        </KvRow>
        <KvRow name="action" exact>
          {entry.action}
        </KvRow>
        <KvRow name="target" exact>
          <span className="wrap-anywhere">{entry.target}</span>
        </KvRow>
        <KvRow name="previousValue" exact>
          <Given value={entry.previousValue} />
        </KvRow>
        <KvRow name="requestedValue" exact>
          <Given value={entry.requestedValue} />
        </KvRow>
        <KvRow name="actor.kind" exact meaning={ActorMeanings[entry.actor.kind]}>
          {entry.actor.kind}
        </KvRow>
        <KvRow name="actor.name" exact>
          <span className="wrap-anywhere">{entry.actor.name}</span>
        </KvRow>
        <KvRow name="actor.tokenId" exact meaning={mine ? 'This session’s own token.' : undefined}>
          <Given value={entry.actor.tokenId} />
        </KvRow>
        {entry.requestId !== null && (
          <KvRow name="requestId" exact>
            <Given value={entry.requestId} />
          </KvRow>
        )}
        {entry.operationId !== null && (
          <KvRow name="operationId" exact>
            <Given value={entry.operationId} />
          </KvRow>
        )}
        <KvRow name="encodingVersion" exact>
          {String(entry.encodingVersion)}
        </KvRow>
        <KvRow name="id" exact>
          <span className="wrap-anywhere text-ink-2">{entry.id}</span>
        </KvRow>
      </Kv>
    </Panel>
  )
}

/**
 * The audit trail: every control action, who asked for it, what it was before, what was asked, and what came
 * of it, newest first. It is recorded whether the action succeeded or not. Reading it takes Administer.
 */
export function AuditPage({ rest }: { rest: readonly string[] }) {
  const { readings, view, auditLimit, setAuditLimit } = useSession()
  const { audit } = readings
  const field = useRef<HTMLInputElement>(null)
  const [filter, setFilter] = useState('')
  const [only, setOnly] = useState<ControlOutcome | null>(null)

  const all = audit.data?.entries ?? []
  const dropped = audit.data?.dropped ?? 0
  const integrity = audit.data?.integrity ?? null
  const walkedAt = parseInstant(integrity?.asOf)
  const begins = parseInstant(audit.data?.oldestKeptAt)
  const counts = countOutcomes(all)
  const listed = all.filter((entry) => matchesAudit(entry, filter, only))
  const ids = listed.map((entry) => entry.id)
  const chosen = chosenAmong(ids, rest.length === 1 ? (rest[0] ?? null) : null, null)
  const entry = listed.find((candidate) => candidate.id === chosen) ?? null
  const list = useFollowChosen(chosen)
  const stale = staleSince(audit)

  const pick = (id: string) => {
    choose('platform/audit', [id])
  }

  usePageKeys((action) => {
    if (action.do === 'filter') {
      field.current?.focus()
      return true
    }

    return moveChosen(action, ids, chosen, pick)
  })

  return (
    <div className="grid gap-3.5">
      <TopRow>
        <Filter field={field} value={filter} onChange={setFilter} label="Filter the audit trail" hint="filter: an actor, an action, outcome:Accepted, requestId:… …" />
        <Chip
          count={countOf(only === null ? listed.length : all.length, all.length)}
          on={only === null}
          onPress={() => {
            setOnly(null)
          }}
        >
          entries
        </Chip>
        {Outcomes.filter(({ outcome }) => outcome !== 'Succeeded').map(({ outcome }) => (
          <Chip
            key={outcome}
            count={counts[outcome]}
            on={only === outcome}
            onPress={() => {
              setOnly(only === outcome ? null : outcome)
            }}
          >
            {outcome}
          </Chip>
        ))}
      </TopRow>

      <div className="grid items-start gap-3.5 lg:grid-cols-[minmax(0,1.35fr)_minmax(0,1fr)]">
        <div ref={list} className="min-w-0">
          <Panel
            title="Audit trail"
            sub="Control actions, newest first"
            sources={[AuditCall]}
            staleSince={stale}
            right={
              <span className="flex items-center gap-2">
                <span>limit</span>
                <Segmented
                  label="How many entries are asked for"
                  value={String(auditLimit)}
                  options={AuditLimits.map(String)}
                  onChange={(next) => {
                    const limit = AuditLimits.find((candidate) => String(candidate) === next)
                    if (limit !== undefined) {
                      setAuditLimit(limit satisfies AuditLimit)
                    }
                  }}
                />
              </span>
            }
          >
            <p className="border-b border-line px-3.5 py-2 text-xs text-muted">
              Entries are control attempts and observations, not a count of physical restarts. Repeated observations can share requestId and operationId.
              ReserveEngineRestart makes a reservation only; Accepted is pending and Uncertain is unconfirmed.
            </p>
            {audit.data === null && audit.error !== null ? (
              <Refusal error={audit.error} needs="Administer" call={AuditCall} className="m-3" />
            ) : (
              <Table label="The audit trail, newest first">
                <thead>
                  <tr>
                    <Th>At</Th>
                    <Th>Action</Th>
                    <Th className="hidden sm:table-cell">Target</Th>
                    <Th className="hidden md:table-cell">Actor</Th>
                    <Th>Outcome</Th>
                  </tr>
                </thead>
                <tbody>
                  {audit.data === null && <EmptyRow colSpan={5}>Asking the daemon.</EmptyRow>}
                  {audit.data !== null && all.length === 0 && <EmptyRow colSpan={5}>No control attempts have been recorded through SwitchBoard yet.</EmptyRow>}
                  {all.length > 0 && listed.length === 0 && <EmptyRow colSpan={5}>No entry passes the filter. Escape empties it.</EmptyRow>}
                  {listed.map((item) => (
                    <Row key={item.id} chosen={item.id === chosen} onChoose={() => { pick(item.id) }}>
                      <Td className="whitespace-nowrap text-ink-2">
                        <Instant at={item.occurredAt} milliseconds />
                      </Td>
                      <Td>
                        <RowName chosen={item.id === chosen} onChoose={() => { pick(item.id) }}>
                          {item.action}
                        </RowName>
                      </Td>
                      <Td clip className="hidden sm:table-cell" title={item.target}>
                        {item.target}
                        {describeChange(item) !== '' && <span className="text-ink-2"> {'·'} {describeChange(item)}</span>}
                      </Td>
                      <Td className="hidden max-w-40 truncate text-ink-2 md:table-cell" title={`${item.actor.kind} ${item.actor.name}`}>
                        {item.actor.name}
                      </Td>
                      <Td className="whitespace-nowrap">
                        <Lamp status={statusOfOutcome(item.outcome)}>{item.outcome}</Lamp>
                      </Td>
                    </Row>
                  ))}
                </tbody>
              </Table>
            )}
            {integrity !== null && !integrity.intact && (
              <div role="alert" className="m-3 rounded-sm border border-crit bg-crit-wash px-3 py-2 text-[12.5px]">
                <p className="font-semibold text-crit-ink">The trail does not verify.</p>
                <p className="mt-0.5">
                  {integrity.firstBreak === null
                    ? 'The daemon did not say where.'
                    : `Entry number ${String(integrity.firstBreak.sequence)} is ${meaningOfBreak(integrity.firstBreak.kind)}`}
                  {walkedAt !== null && <> Checked at {utcInstant(walkedAt)}.</>}
                </p>
                <p className="mt-1 text-ink-2">
                  Each entry is linked to the one before it, and this one does not follow. It is evidence that the store was written around SwitchBoard, and it stops nothing.{' '}
                  <span className="font-mono text-xs">switchboard platform audit verify</span> walks the trail again now.
                </p>
              </div>
            )}
            {integrity !== null && integrity.intact && (
              <p className="border-t border-line px-3.5 py-2 text-xs text-muted">
                Every entry follows from the one before it: {String(integrity.entriesChecked)} checked
                {walkedAt !== null && <> at {utcInstant(walkedAt)}</>}. That shows an entry changed, removed, or moved by something that did not make the links again;
                whoever can write the store can.
              </p>
            )}
            {dropped > 0 && (
              <p className="border-t border-line px-3.5 py-2 text-xs text-muted">
                The daemon keeps the trail within a window of time and a cap on its length. It has dropped {String(dropped)} older {dropped === 1 ? 'entry' : 'entries'}
                {begins !== null && <>, and the trail now begins at {utcInstant(begins)}</>}.
              </p>
            )}
            {audit.data !== null && all.length >= auditLimit && (
              <p className="border-t border-line px-3.5 py-2 text-xs text-muted">
                These are the newest {String(auditLimit)}. The daemon gives at most 500 and has no way yet to ask for the ones before them.
              </p>
            )}
          </Panel>
        </div>

        <div className="min-w-0 lg:sticky lg:top-0">
          {entry === null ? (
            <Panel title="No entry is chosen" sub="The chosen entry's detail shows here">
              <p className="px-3.5 py-3 text-[12.5px] text-ink-2">{audit.data === null ? 'Nothing has been read of the audit trail.' : 'There is no entry to show.'}</p>
            </Panel>
          ) : (
            <EntryDetail entry={entry} mine={sameToken(entry.actor.tokenId, view.tokenId)} stale={stale} />
          )}
        </div>
      </div>
    </div>
  )
}
