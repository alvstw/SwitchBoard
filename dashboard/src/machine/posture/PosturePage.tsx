import { Routes } from '../../api.ts'
import { usePageKeys } from '../../frame/context.ts'
import { useSession } from '../../frame/session.ts'
import { nameOfCall } from '../../lib/calls.ts'
import { chosenAmong } from '../../lib/chosen.ts'
import { choose } from '../../lib/stores.ts'
import { StateLine, TopRow } from '../../ui/filter.tsx'
import { Instant } from '../../ui/instant.tsx'
import { Kv, KvRow } from '../../ui/kv.tsx'
import { Lamp } from '../../ui/lamp.tsx'
import { moveChosen, useFollowChosen } from '../../ui/list.ts'
import { Panel } from '../../ui/panel.tsx'
import { Refusal } from '../../ui/refusal.tsx'
import { EmptyRow, Row, RowName, Table, Td, Th } from '../../ui/table.tsx'
import { staleSince } from '../../useResource.ts'
import type { PostureRow } from './posture.ts'
import { meaningOfSense, meaningOfStanding, meaningOfState, meaningOfVerified, membersOf, mostTellingRow, rowsOf, summaryOf } from './posture.ts'

const PostureCall = nameOfCall('GET', Routes.posture)

function NotGiven() {
  return <span className="text-muted">not given</span>
}

/**
 * How a reading stands: the one place its colour comes from. A reading that is not judged has no lamp; in a
 * list its word stands where the others' words do, a lamp's width in.
 */
function Standing({ row, inList = false }: { row: PostureRow; inList?: boolean }) {
  return row.status === null ? <span className={inList ? 'pl-[calc(1.1em+0.375rem)] text-ink-2' : 'text-ink-2'}>{row.reading.standing}</span> : <Lamp status={row.status}>{row.reading.standing}</Lamp>
}

function ReadingDetail({ row, stale }: { row: PostureRow; stale: number | null }) {
  const { reading } = row
  const members = membersOf(reading)

  return (
    <Panel title={reading.name} sub="Protection · its latest reading" sources={[PostureCall]} staleSince={stale}>
      <Kv>
        <KvRow name="standing" exact meaning={meaningOfStanding(reading.standing)}>
          <Standing row={row} />
        </KvRow>
        <KvRow name="state" exact meaning={meaningOfState(reading.state)}>
          {reading.state}
        </KvRow>
        {reading.state === 'Version' && (
          <KvRow name="version" exact>
            {reading.version ?? <NotGiven />}
          </KvRow>
        )}
        {members !== null && (
          <>
            <KvRow name="members" exact meaning="How many belong to it, as the daemon counted them.">
              {members.count ?? <NotGiven />}
            </KvRow>
            <KvRow
              name="memberNames"
              exact
              meaning={
                members.namesNeed === null
                  ? 'Who they are, as the daemon names them.'
                  : `The daemon names them only to a session that also holds ${members.namesNeed}. This answer says how many there are, and not who.`
              }
            >
              {members.names === null ? (
                <>
                  <NotGiven /> <span className="rounded-xs border border-dashed border-line-2 px-1 py-0.5 text-2xs leading-none text-ink-2">needs {members.namesNeed}</span>
                </>
              ) : members.names.length === 0 ? (
                <span className="text-muted">none</span>
              ) : (
                <ul>
                  {members.names.map((name, index) => (
                    <li key={`${String(index)}-${name}`} className="wrap-anywhere">
                      {name}
                    </li>
                  ))}
                </ul>
              )}
            </KvRow>
          </>
        )}
        {row.why !== null && (
          <KvRow name="notReadBecause" exact meaning={row.why}>
            {reading.notReadBecause ?? <NotGiven />}
          </KvRow>
        )}
        <KvRow name="detail" exact>
          <span className="font-sans text-[12.5px]">{reading.detail}</span>
        </KvRow>
        <KvRow name="verified" exact meaning={meaningOfVerified(reading.verified)}>
          {String(reading.verified)}
        </KvRow>
        <KvRow name="verifiedOn" exact meaning="The versions of macOS its source was verified on.">
          {reading.verifiedOn ?? <NotGiven />}
        </KvRow>
        <KvRow name="source" exact meaning="Where it was read from: a call’s name, or a file’s path.">
          <span className="wrap-anywhere">{reading.source}</span>
        </KvRow>
        <KvRow name="readAt" exact meaning="When it was read, or when reading it was last tried.">
          <Instant at={reading.readAt} form="whole" />
        </KvRow>
        <KvRow name="sense" exact meaning={meaningOfSense(reading.sense)}>
          {reading.sense}
        </KvRow>
        <KvRow name="protection" exact>
          <span className="wrap-anywhere">{reading.protection}</span>
        </KvRow>
      </Kv>
    </Panel>
  )
}

/**
 * This Mac's posture: every protection of macOS's with its latest reading, what stands exposed first. Good or
 * bad goes by how a reading stands, never by on or off: a sharing service that is on stands exposed. The
 * daemon reads the Mac on its own clock and answers from what it last read, so the page is asked like any other.
 */
export function PosturePage({ rest }: { rest: readonly string[] }) {
  const { readings } = useSession()
  const { posture } = readings

  const known = posture.data
  const rows = known === null ? [] : rowsOf(known)
  const summary = known === null ? null : summaryOf(known)
  const ids = rows.map((row) => row.id)
  const chosen = chosenAmong(ids, rest.length === 1 ? (rest[0] ?? null) : null, mostTellingRow(rows))
  const row = rows.find((candidate) => candidate.id === chosen) ?? null
  const list = useFollowChosen(chosen)
  const stale = staleSince(posture)

  const pick = (id: string) => {
    choose('machine/posture', [id])
  }

  usePageKeys((action) => moveChosen(action, ids, chosen, pick))

  return (
    <div className="grid gap-3.5">
      <TopRow>
        <StateLine label="This Mac’s posture, as the daemon last read it">
          {known === null || summary === null ? (
            <span className="text-muted">{posture.error === null ? 'asking' : 'not read'}</span>
          ) : (
            <>
              <Lamp status={summary.status}>
                <span className="font-semibold">{summary.state}</span>
              </Lamp>
              {summary.facts
                .filter((fact) => fact !== summary.state)
                .map((fact) => (
                  <span key={fact} className="text-ink-2">
                    {fact}
                  </span>
                ))}
              <span className="text-ink-2">
                read <Instant at={known.asOf} form="whole" className="text-ink" />
              </span>
            </>
          )}
        </StateLine>
      </TopRow>

      <div className="grid items-start gap-3.5 lg:grid-cols-[minmax(0,1.35fr)_minmax(0,1fr)]">
        <div ref={list} className="min-w-0">
          <Panel
            title="Posture"
            sub="Every protection’s latest reading, what stands exposed first"
            sources={[PostureCall]}
            staleSince={stale}
            right={known === null ? undefined : <span className="font-mono text-xs">{String(rows.length)} protections</span>}
          >
            {known === null && posture.error !== null ? (
              <Refusal error={posture.error} needs="Observe" call={PostureCall} className="m-3" />
            ) : (
              <Table label="This Mac’s protections, by how each stands">
                <thead>
                  <tr>
                    <Th>Protection</Th>
                    <Th>State</Th>
                    <Th>Standing</Th>
                    <Th className="hidden sm:table-cell">Detail, when it was read, and where from</Th>
                  </tr>
                </thead>
                <tbody>
                  {known === null && <EmptyRow colSpan={4}>Asking the daemon.</EmptyRow>}
                  {known !== null && rows.length === 0 && <EmptyRow colSpan={4}>The daemon reports no protection.</EmptyRow>}
                  {rows.map((entry) => (
                    <Row key={entry.id} chosen={entry.id === chosen} onChoose={() => { pick(entry.id) }}>
                      <Td className="max-w-64 font-sans text-[12.5px]">
                        <RowName chosen={entry.id === chosen} onChoose={() => { pick(entry.id) }}>
                          {entry.reading.name}
                        </RowName>
                      </Td>
                      <Td className="whitespace-nowrap">{entry.state}</Td>
                      <Td className="whitespace-nowrap">
                        <Standing row={entry} inList />
                      </Td>
                      <Td clip className="hidden font-sans text-[12.5px] sm:table-cell">
                        <span className="block truncate text-ink-2" title={entry.why === null ? entry.reading.detail : `${entry.why} ${entry.reading.detail}`}>
                          {entry.why !== null && <span className="text-ink">{entry.why} </span>}
                          {entry.reading.detail}
                        </span>
                        <span className="block truncate font-mono text-xs text-muted" title={entry.reading.source}>
                          <Instant at={entry.reading.readAt} /> {'·'} {entry.reading.notReadBecause !== null && <>{entry.reading.notReadBecause} {'·'} </>}
                          {entry.reading.source}
                        </span>
                      </Td>
                    </Row>
                  ))}
                </tbody>
              </Table>
            )}
            {known !== null && (
              <p className="border-t border-line px-3.5 py-2 text-xs text-muted">
                Good or bad goes by how a reading stands, never by on or off: a sharing service that is on stands <span className="font-mono">Exposed</span>, and what was not read is neither protected nor exposed. What reads as protected on a version of macOS its source was not verified on stands{' '}
                <span className="font-mono">Unverified</span>, and is never counted as protected. The daemon reads this Mac on
                its own clock and answers from what it last read, so asking again here reads nothing anew. <span className="font-mono">switchboard machine posture show</span> reads the same there and then, as the account that runs the
                command.
              </p>
            )}
          </Panel>
        </div>

        <div className="min-w-0 lg:sticky lg:top-0">
          {row === null ? (
            <Panel title="No protection is chosen" sub="The chosen protection's detail shows here">
              <p className="px-3.5 py-3 text-[12.5px] text-ink-2">{known === null ? 'Nothing has been read of this Mac’s posture.' : 'There is no protection to show.'}</p>
            </Panel>
          ) : (
            <ReadingDetail row={row} stale={stale} />
          )}
        </div>
      </div>
    </div>
  )
}
