import { useCallback } from 'react'
import { Routes, kindOfFailure } from '../../api.ts'
import { useNow, usePageKeys } from '../../frame/context.ts'
import { useSession } from '../../frame/session.ts'
import { nameOfCall } from '../../lib/calls.ts'
import { chosenAmong } from '../../lib/chosen.ts'
import { cx } from '../../lib/cx.ts'
import { isStruck } from '../../lib/permissions.ts'
import { choose } from '../../lib/stores.ts'
import { fromNow, utcInstant } from '../../lib/time.ts'
import { Button } from '../../ui/button.tsx'
import { StateLine, TopRow } from '../../ui/filter.tsx'
import { Kv, KvRow, Section } from '../../ui/kv.tsx'
import { Lamp } from '../../ui/lamp.tsx'
import { moveChosen, useFollowChosen } from '../../ui/list.ts'
import { Panel } from '../../ui/panel.tsx'
import { Refusal } from '../../ui/refusal.tsx'
import { EmptyRow, Row, RowName, Table, Td, Th } from '../../ui/table.tsx'
import { useOnDemand } from '../../useOnDemand.ts'
import { staleSince } from '../../useResource.ts'
import type { LeakPartView, LeakRow } from './leaks.ts'
import { meaningOfReason, meaningOfSeverity, mostTellingRow, partsOf, summaryOf, viewOf, whatItLooksAt } from './leaks.ts'

const LeaksCall = nameOfCall('GET', Routes.leaks)

/**
 * The engine's own words, set apart from SwitchBoard's: in a frame of their own, named as the engine's. They
 * are text from the engine and are drawn as text and nothing else.
 */
function EngineSays({ says, className }: { says: string; className?: string | undefined }) {
  return (
    <figure className={cx('rounded-sm border border-line-2 bg-page px-2.5 py-1.5', className)}>
      <figcaption className="font-sans text-xs text-muted">The engine says</figcaption>
      {says === '' ? (
        <p className="font-sans text-[12.5px] text-muted">nothing about this</p>
      ) : (
        <blockquote className="font-mono text-sm wrap-anywhere whitespace-pre-wrap text-ink">{says}</blockquote>
      )}
    </figure>
  )
}

function PartPanel({ part, chosen, stale, onPick }: { part: LeakPartView; chosen: string | null; stale: number | null; onPick: (id: string) => void }) {
  const [check, word, said] = part.columns

  return (
    <Panel title={part.title} sub={part.about} sources={[LeaksCall]} staleSince={stale} right={<span className="font-mono text-xs">{`${String(part.count)} of ${String(part.of)} checks`}</span>}>
      <Table label={`The leak audit: ${part.title}`}>
        <thead>
          <tr>
            <Th>{check}</Th>
            <Th>{word}</Th>
            <Th>{said}</Th>
          </tr>
        </thead>
        <tbody>
          {part.empty !== null && <EmptyRow colSpan={3}>{part.empty}</EmptyRow>}
          {part.rows.map((row) => (
            <Row key={row.id} chosen={row.id === chosen} onChoose={() => { onPick(row.id) }}>
              <Td className="whitespace-nowrap">
                <Lamp status={row.status}>
                  <RowName chosen={row.id === chosen} onChoose={() => { onPick(row.id) }}>
                    {row.check}
                  </RowName>
                </Lamp>
              </Td>
              <Td className="whitespace-nowrap">{row.word}</Td>
              {row.means === null ? (
                <Td clip className="font-sans text-[12.5px] text-ink-2" title={row.said}>
                  {row.said}
                </Td>
              ) : (
                <Td className="min-w-56 font-sans text-[12.5px]">
                  <p>{row.said}</p>
                  <EngineSays says={row.engineSays} className="mt-1.5" />
                  <p className="mt-1.5 text-ink-2">{row.means}</p>
                </Td>
              )}
            </Row>
          ))}
        </tbody>
      </Table>
    </Panel>
  )
}

function CheckDetail({ row, part, stale }: { row: LeakRow; part: string; stale: number | null }) {
  return (
    <Panel title={<span className="font-mono text-[12.5px] font-bold">{row.check}</span>} sub={`Leak audit · ${part}`} sources={[LeaksCall]} staleSince={stale}>
      <Kv>
        <KvRow name="check" exact meaning={whatItLooksAt(row.check)}>
          {row.check}
        </KvRow>
        {row.severity !== null && (
          <KvRow name="severity" exact meaning={meaningOfSeverity(row.severity)}>
            <Lamp status={row.status}>{row.severity}</Lamp>
          </KvRow>
        )}
        {row.kind !== null && (
          <KvRow name="kind" exact>
            {row.kind}
          </KvRow>
        )}
        {row.part === 'inOrder' && (
          <KvRow name="Outcome" meaning="The check looked, and found what it looks at in order.">
            <Lamp status={row.status}>{row.word}</Lamp>
          </KvRow>
        )}
        {row.reason !== null && (
          <KvRow name="reason" exact meaning={`${meaningOfReason(row.reason)} That it cannot be told is never the same as in order.`}>
            <Lamp status={row.status}>{row.reason}</Lamp>
          </KvRow>
        )}
        <KvRow name={row.part === 'cannotBeTold' ? 'because' : 'seen'} exact>
          <span className="font-sans text-[12.5px]">{row.said}</span>
        </KvRow>
      </Kv>
      <Section title={<span className="font-mono">engineSays</span>} aside="the engine’s own words: shown, never acted on">
        <div className="px-3.5 pt-1 pb-3">
          <EngineSays says={row.engineSays} />
        </div>
      </Section>
      {row.means !== null && (
        <Section title={<span className="font-mono">means</span>}>
          <p className="px-3.5 pt-0.5 pb-3 text-[12.5px]">{row.means}</p>
        </Section>
      )}
    </Panel>
  )
}

/**
 * Leaks: the leak audit. Where the engine, as it is running now, lets traffic leave another way than the rules
 * say, or lets something reach this Mac, in three parts that are always shown: what was found, what was found
 * in order, and what cannot be told.
 *
 * It is asked for when this page is opened and when a person asks again, and at no other time: each ask makes
 * the daemon read the engine four times, and nothing asks for it on a timer. That is why it is read here, by
 * hand, and is not among the session's readings, which are asked again every few seconds.
 */
export function LeaksPage({ rest }: { rest: readonly string[] }) {
  const { api, view } = useSession()
  const now = useNow()
  const asked = useOnDemand(useCallback((signal: AbortSignal) => api.getLeakAudit(signal), [api]))

  const shown = viewOf(asked)
  const audit = shown.shows === 'audit' ? shown.audit : null
  const summary = audit === null ? null : summaryOf(audit)
  const parts = audit === null ? [] : partsOf(audit)
  const rows = parts.flatMap((part) => part.rows)
  const ids = rows.map((row) => row.id)
  const chosen = chosenAmong(ids, rest.length === 2 ? rest.join('/') : null, mostTellingRow(rows))
  const row = rows.find((candidate) => candidate.id === chosen) ?? null
  const list = useFollowChosen(chosen)
  const lacks = isStruck(view, 'Observe') ? 'Observe' : null
  const stale = staleSince(asked)

  const pick = (id: string) => {
    const cut = id.indexOf('/')
    choose('network/leaks', [id.slice(0, cut), id.slice(cut + 1)])
  }

  const askAgain = () => {
    if (lacks === null) {
      asked.ask()
    }
  }

  usePageKeys((action) => {
    if (action.do === 'ask-again') {
      askAgain()
      return true
    }

    return moveChosen(action, ids, chosen, pick)
  })

  return (
    <div className="grid gap-3.5">
      <TopRow>
        <StateLine label="The leak audit, as it was last asked for">
          {audit === null || summary === null ? (
            <span className="text-muted">{shown.shows === 'asking' ? 'asking' : 'not read'}</span>
          ) : (
            <>
              <Lamp status={summary.status}>
                <span className="font-semibold">{summary.state}</span>
              </Lamp>
              {summary.facts.map((fact) => (
                <span key={fact} className="text-ink-2">
                  {fact}
                </span>
              ))}
              <span className="text-ink-2">
                engine <span className="text-ink">{audit.engineVersion}</span>
              </span>
              {asked.at !== null && (
                <span className="text-ink-2" title="When the answer was read, by this browser’s clock. The answer carries no instant of its own.">
                  answered <time dateTime={utcInstant(asked.at)} className="text-ink">{utcInstant(asked.at)}</time> <span className="text-muted">{'·'} {fromNow(asked.at, now)}</span>
                </span>
              )}
            </>
          )}
          {shown.shows === 'audit' && shown.failed !== null && <span className="text-warn-ink">asking again failed: {kindOfFailure(shown.failed)}</span>}
          {asked.asking && audit !== null && <span className="text-muted">asking again</span>}
        </StateLine>
        <Button hint="r" lacks={lacks} disabled={asked.asking} onClick={askAgain}>
          Ask again
        </Button>
      </TopRow>

      <p className="px-0.5 text-[12.5px] text-ink-2">
        The leak audit is made when it is asked for: when this page is opened, and by <span className="font-mono text-sm text-ink">Ask again</span>. Nothing asks for it on a timer, because each ask makes the daemon read the engine four times. It
        advises and changes nothing, and it is no statement that nothing leaks: a check that cannot be told is not in order.
      </p>

      <div className="grid items-start gap-3.5 lg:grid-cols-[minmax(0,1.35fr)_minmax(0,1fr)]">
        <div ref={list} className="grid min-w-0 gap-3.5">
          {shown.shows !== 'audit' && (
            <Panel title="Leak audit" sub="Where the engine, as it is running now, lets traffic leave another way than the rules say" sources={[LeaksCall]}>
              {shown.shows === 'asking' ? <p className="px-3.5 py-3 text-base text-ink-2">Asking the daemon.</p> : <Refusal error={shown.error} needs="Observe" call={LeaksCall} byHand className="m-3" />}
            </Panel>
          )}
          {shown.shows === 'audit' && shown.failed !== null && <Refusal error={shown.failed} needs="Observe" call={LeaksCall} byHand />}
          {parts.map((part) => (
            <PartPanel key={part.part} part={part} chosen={chosen} stale={stale} onPick={pick} />
          ))}
        </div>

        <div className="min-w-0 lg:sticky lg:top-0">
          {row === null ? (
            <Panel title="No check is chosen" sub="The chosen check's detail shows here">
              <p className="px-3.5 py-3 text-[12.5px] text-ink-2">{audit === null ? 'Nothing has been read of the leak audit.' : 'The leak audit holds no check.'}</p>
            </Panel>
          ) : (
            <CheckDetail row={row} part={parts.find((part) => part.part === row.part)?.title ?? row.part} stale={stale} />
          )}
        </div>
      </div>
    </div>
  )
}
