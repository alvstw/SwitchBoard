import type { Gateway, GatewayChange, MachineRoute, MachineRoutes } from '../../api.ts'
import { Routes, kindOfFailure } from '../../api.ts'
import { useNow, usePageKeys } from '../../frame/context.ts'
import { useSession } from '../../frame/session.ts'
import { nameOfCall } from '../../lib/calls.ts'
import { chosenAmong } from '../../lib/chosen.ts'
import { choose } from '../../lib/stores.ts'
import { clockAt, fromNow, offsetOfThisMac, parseInstant, utcInList, utcInstant } from '../../lib/time.ts'
import { StateLine, TopRow } from '../../ui/filter.tsx'
import { Instant } from '../../ui/instant.tsx'
import { Kv, KvRow, Section } from '../../ui/kv.tsx'
import { Lamp } from '../../ui/lamp.tsx'
import { moveChosen, useFollowChosen } from '../../ui/list.ts'
import { Panel } from '../../ui/panel.tsx'
import { Refusal } from '../../ui/refusal.tsx'
import { EmptyRow, GroupRow, Row, RowName, Table, Td, Th } from '../../ui/table.tsx'
import { staleSince } from '../../useResource.ts'
import type { RouteChangeRow, RouteNotice, RouteRow, WeakerEvidence } from './routes.ts'
import {
  ReadEverySeconds,
  changeRowsOf,
  meaningOfChangeKind,
  meaningOfReason,
  meaningOfSeverity,
  meaningOfSource,
  mostTellingRow,
  noticesOf,
  partsOf,
  rangeOf,
  subjectOf,
  summaryOf,
  titleOfPart,
  viewOf,
  waysToLook,
  weakerEvidenceOf,
  whatItLooksAt,
} from './routes.ts'

const RoutesCall = nameOfCall('GET', Routes.routes)

/** What the answer leaves empty, said as what that means. The answer itself is one step away, behind `{ }`. */
function Absent({ children }: { children: string }) {
  return <span className="font-sans text-[12.5px] text-muted">{children}</span>
}

/**
 * When the reading was taken, as the first line says it: the time of day in UTC, with its date when that is not
 * today, and how long ago, which is what tells a reading of now from one of before. The whole instant, and the
 * time on this Mac, are one step away. What the API gave that is not an instant is shown as it came.
 */
function ReadAt({ at, now }: { at: string; now: number }) {
  const instant = parseInstant(at)
  if (instant === null) {
    return <span className="text-ink">{at}</span>
  }

  const whole = utcInstant(instant)
  return (
    <>
      <time dateTime={whole} title={`${whole} · ${clockAt(instant, offsetOfThisMac(instant))} on this Mac`} className="whitespace-nowrap text-ink">
        {utcInList(instant, now)}
      </time>{' '}
      <span className="whitespace-nowrap text-muted">
        {'·'} {fromNow(instant, now)}
      </span>
    </>
  )
}

/** What has to be read before the list: that the reading is unverified, or that it is overdue. */
function Notice({ notice }: { notice: RouteNotice }) {
  return (
    <p role="status" className="flex flex-wrap items-baseline gap-x-2.5 gap-y-0.5 rounded-sm border border-line-2 bg-raised px-3 py-2 text-[12.5px]">
      <Lamp status="unknown">
        <span className="font-mono text-sm font-semibold">{notice.value}</span>
      </Lamp>
      <span className="min-w-0 flex-1 basis-96">{notice.says}</span>
    </p>
  )
}

/** What the Gateway check's verdict stands on, in its row, when that is weaker than the kernel's own entry. It is never cut short. */
function Evidence({ evidence }: { evidence: WeakerEvidence }) {
  return (
    <span className="mt-0.5 block text-xs text-ink">
      <span className="font-mono">{evidence.source}</span>: {evidence.note}
    </span>
  )
}

/** The routes a finding is about, each as the answer gives it. */
function RouteTable({ routes, label }: { routes: readonly MachineRoute[]; label: string }) {
  return (
    <Table label={label}>
      <thead>
        <tr>
          <Th>
            <span className="font-mono">destination/prefixLength</span>
          </Th>
          <Th>
            <span className="font-mono">interface</span>
          </Th>
          <Th>
            <span className="font-mono">gateway</span>
          </Th>
        </tr>
      </thead>
      <tbody>
        {routes.map((route, index) => (
          <Row key={`${String(index)}-${rangeOf(route)}`}>
            <Td className="font-semibold whitespace-nowrap">{rangeOf(route)}</Td>
            <Td className="whitespace-nowrap">{route.interface ?? <Absent>none named</Absent>}</Td>
            <Td className="wrap-anywhere">{route.gateway ?? <Absent>directly on the link</Absent>}</Td>
          </Row>
        ))}
      </tbody>
    </Table>
  )
}

/** A gateway whose hardware address is another than it was: before, and now, one under the other. */
function GatewayChangeRows({ change }: { change: GatewayChange }) {
  return (
    <>
      <KvRow name="address" exact>
        <span className="wrap-anywhere">{change.address}</span>
      </KvRow>
      <KvRow name="hardwareAddressBefore" exact>
        {change.hardwareAddressBefore}
      </KvRow>
      <KvRow name="hardwareAddress" exact meaning="Its hardware address now.">
        {change.hardwareAddress}
      </KvRow>
    </>
  )
}

/** The gateway of the primary link as it is seen now, with what its hardware address is worth as evidence. */
function GatewayNow({ gateway }: { gateway: Gateway | null }) {
  if (gateway === null) {
    return <p className="px-3.5 pt-1 pb-3 text-[12.5px] text-ink-2">The answer names no gateway: no route for everything names one on the primary link.</p>
  }

  return (
    <Kv>
      <KvRow name="address" exact>
        <span className="wrap-anywhere">{gateway.address}</span>
      </KvRow>
      <KvRow name="hardwareAddress" exact meaning="Where everything this Mac sends off its link goes first.">
        {gateway.hardwareAddress ?? <Absent>not told</Absent>}
      </KvRow>
      <KvRow name="hardwareAddressSource" exact meaning={meaningOfSource(gateway.hardwareAddressSource)}>
        {gateway.hardwareAddressSource ?? <Absent>none</Absent>}
      </KvRow>
      <KvRow name="hardwareAddressFirstSeen" exact meaning="What this network’s gateway had when the network was first seen.">
        {gateway.hardwareAddressFirstSeen ?? <Absent>not seen before</Absent>}
      </KvRow>
      <KvRow name="firstSeenAt" exact meaning="Since the daemon started: it remembers no network across a restart.">
        {gateway.firstSeenAt === null ? <Absent>not seen before</Absent> : <Instant at={gateway.firstSeenAt} form="whole" />}
      </KvRow>
      <KvRow name="interface" exact meaning="The primary link: the one this Mac’s traffic leaves by when no tunnel takes it.">
        {gateway.interface}
      </KvRow>
      <KvRow name="range" exact meaning="The range the link is directly on. A network is known here by its gateway’s address and this range.">
        {gateway.range ?? <Absent>no route says</Absent>}
      </KvRow>
    </Kv>
  )
}

function CheckDetail({ row, routes, stale }: { row: RouteRow; routes: MachineRoutes; stale: number | null }) {
  const look = waysToLook(row.check)
  const listed = row.routes.length

  return (
    <Panel title={<span className="font-mono text-[12.5px] font-bold">{row.check}</span>} sub={`Routes · ${titleOfPart(row.part)}`} sources={[RoutesCall]} staleSince={stale}>
      <Kv>
        <KvRow name="check" exact meaning={whatItLooksAt(row.check)}>
          {row.check}
        </KvRow>
        {row.severity !== null && (
          <KvRow name="severity" exact meaning={meaningOfSeverity(row.severity)}>
            <Lamp status={row.status}>{row.severity}</Lamp>
          </KvRow>
        )}
        {row.part === 'inOrder' && (
          <KvRow
            name="Outcome"
            meaning={
              row.status === 'up'
                ? 'The check looked, and found what it looks at in order.'
                : 'The daemon lists it as in order. It is not drawn as that here, for the reason said above the list.'
            }
          >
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
        {row.means !== null && (
          <KvRow name="means" exact>
            <span className="font-sans text-[12.5px]">{row.means}</span>
          </KvRow>
        )}
        {look.length > 0 && (
          <KvRow name="Look yourself" meaning="With macOS’s own command for the same thing. SwitchBoard has none for it.">
            {look.map((command) => (
              <span key={command} className="block">
                {command}
              </span>
            ))}
          </KvRow>
        )}
      </Kv>
      {row.part === 'findings' && (listed > 0 || row.routesNotListed > 0) && (
        <Section
          title={<span className="font-mono">routes</span>}
          aside={
            <span className="font-mono">
              {String(listed)} listed {'·'} routesNotListed {String(row.routesNotListed)}
            </span>
          }
        >
          {listed > 0 && <RouteTable routes={row.routes} label={`The routes the finding of ${row.check} is about`} />}
          {row.routesNotListed > 0 && <p className="px-3.5 pt-1 pb-2.5 text-xs text-ink-2">The finding is about {String(row.routesNotListed)} more than are listed. Those that make it matter now come first.</p>}
        </Section>
      )}
      {row.gateway !== null && (
        <Section title={<span className="font-mono">gateway</span>} aside="the gateway this finding is about">
          <Kv>
            <GatewayChangeRows change={row.gateway} />
          </Kv>
        </Section>
      )}
      {row.check === 'Gateway' && (
        <Section title="The gateway now" aside={<span className="font-mono">gateway</span>}>
          <GatewayNow gateway={routes.gateway} />
        </Section>
      )}
    </Panel>
  )
}

function ChangeDetail({ row, stale }: { row: RouteChangeRow; stale: number | null }) {
  const { change } = row

  return (
    <Panel title={<span className="font-mono text-[12.5px] font-bold">{change.kind}</span>} sub={`Change between readings · ${change.check}`} sources={[RoutesCall]} staleSince={stale}>
      <Kv>
        <KvRow name="at" exact meaning="When the reading that showed it was taken.">
          <Instant at={change.at} form="whole" />
        </KvRow>
        <KvRow name="kind" exact meaning={meaningOfChangeKind(change.kind)}>
          {change.kind}
        </KvRow>
        <KvRow name="check" exact meaning={whatItLooksAt(change.check)}>
          {change.check}
        </KvRow>
      </Kv>
      {change.route !== null && (
        <Section title={<span className="font-mono">route</span>} aside="the route it is about">
          <RouteTable routes={[change.route]} label="The route this change is about" />
        </Section>
      )}
      {change.gateway !== null && (
        <Section title={<span className="font-mono">gateway</span>} aside="the gateway it is about">
          <Kv>
            <GatewayChangeRows change={change.gateway} />
          </Kv>
        </Section>
      )}
      {change.route === null && change.gateway === null && (
        <Section title="What it is about">
          <p className="px-3.5 pt-1 pb-3 text-[12.5px] text-ink-2">The answer names no route and no gateway for it.</p>
        </Section>
      )}
    </Panel>
  )
}

/**
 * Routes: this Mac's own. What a person opens it to learn is whether traffic can leave this Mac around the
 * tunnel right now, and whether the gateway it sends everything to is still the machine it was. So the first
 * line is the answer, with how old it is; the list is the five checks behind it, what was found first; and
 * beside it is the chosen check, with what it means and the routes it is about.
 *
 * The daemon reads this Mac on its own clock and answers from what it last read, so the page is asked like any
 * other. It advises and changes nothing.
 */
export function RoutesPage({ rest }: { rest: readonly string[] }) {
  const { readings } = useSession()
  const { routes } = readings
  const clock = useNow()

  // A reading is as old as it was when it was read, and older for every second since.
  const now = Math.max(clock, routes.at ?? 0)
  const shown = viewOf(routes)
  const known = shown.shows === 'routes' ? shown.routes : null
  const summary = known === null ? null : summaryOf(known, now)
  const notices = known === null ? [] : noticesOf(known, now)
  const parts = known === null ? [] : partsOf(known, now)
  const rows = parts.flatMap((part) => part.rows)
  const changes = known === null ? [] : changeRowsOf(known)
  const ids = [...rows.map((row) => row.id), ...changes.map((change) => change.id)]
  const chosen = chosenAmong(ids, rest.length === 2 ? rest.join('/') : null, mostTellingRow(rows))
  const row = rows.find((candidate) => candidate.id === chosen) ?? null
  const change = changes.find((candidate) => candidate.id === chosen) ?? null
  const list = useFollowChosen(chosen)
  const stale = staleSince(routes)

  const pick = (id: string) => {
    const cut = id.indexOf('/')
    choose('network/routes', [id.slice(0, cut), id.slice(cut + 1)])
  }

  usePageKeys((action) => moveChosen(action, ids, chosen, pick))

  return (
    <div className="grid gap-3.5">
      <TopRow>
        <StateLine label="This Mac’s routes, as the daemon last read them">
          {known === null || summary === null ? (
            <span className="text-muted">{shown.shows === 'asking' ? 'asking' : 'not read'}</span>
          ) : (
            <>
              <Lamp status={summary.status}>
                <span className="font-semibold">{summary.state}</span>
              </Lamp>
              {[summary.severities, ...summary.facts].map(
                (fact) =>
                  fact !== null && (
                    <span key={fact} className="text-ink-2">
                      {fact}
                    </span>
                  ),
              )}
              {known.gateway !== null && (
                <span className="text-ink-2">
                  gateway <span className="text-ink">{known.gateway.address}</span> on <span className="text-ink">{known.gateway.interface}</span>
                </span>
              )}
              {known.asOf !== null && (
                <span className="text-ink-2">
                  read <ReadAt at={known.asOf} now={now} />
                </span>
              )}
            </>
          )}
          {shown.shows === 'routes' && shown.failed !== null && <span className="text-warn-ink">the latest ask failed: {kindOfFailure(shown.failed)}</span>}
        </StateLine>
      </TopRow>

      {notices.map((notice) => (
        <Notice key={notice.kind} notice={notice} />
      ))}

      <div className="grid items-start gap-3.5 lg:grid-cols-[minmax(0,1.35fr)_minmax(0,1fr)]">
        <div ref={list} className="grid min-w-0 gap-3.5">
          <Panel
            title="Checks"
            sub="Each in exactly one of three parts, what was found first"
            sources={[RoutesCall]}
            staleSince={stale}
            right={known === null ? undefined : <span className="font-mono text-xs">{String(rows.length)} checks</span>}
          >
            {shown.shows === 'refusal' ? (
              <Refusal error={shown.error} needs="Observe" call={RoutesCall} className="m-3" />
            ) : (
              <Table label="The checks of this Mac’s routes, in three parts">
                <thead>
                  <tr>
                    <Th>Check</Th>
                    <Th>Outcome</Th>
                    <Th className="hidden sm:table-cell">What was seen, or why it cannot be told</Th>
                  </tr>
                </thead>
                {known === null && (
                  <tbody>
                    <EmptyRow colSpan={3}>Asking the daemon.</EmptyRow>
                  </tbody>
                )}
                {parts.map((part) => (
                  <tbody key={part.part}>
                    <GroupRow colSpan={3}>
                      <span className="flex items-baseline gap-2">
                        <span className="font-semibold whitespace-nowrap text-ink">{part.title}</span>
                        <span className="min-w-0">{part.about}</span>
                        <span className="ml-auto font-mono text-xs whitespace-nowrap text-muted">
                          {String(part.count)} of {String(part.of)}
                        </span>
                      </span>
                    </GroupRow>
                    {part.empty !== null && (
                      <tr className="border-b border-line">
                        <td colSpan={3} className="px-3.5 py-[7px] font-sans text-[12.5px] text-muted">
                          {part.empty}
                        </td>
                      </tr>
                    )}
                    {part.rows.map((entry) => {
                      const evidence = weakerEvidenceOf(entry.check, known?.gateway ?? null)
                      return (
                        <Row key={entry.id} chosen={entry.id === chosen} onChoose={() => { pick(entry.id) }}>
                          <Td className="whitespace-nowrap">
                            <Lamp status={entry.status}>
                              <RowName chosen={entry.id === chosen} onChoose={() => { pick(entry.id) }}>
                                {entry.check}
                              </RowName>
                            </Lamp>
                            <span className="block pl-[calc(1.1em+0.375rem)] font-sans text-xs text-muted">{subjectOf(entry.check)}</span>
                          </Td>
                          <Td className="whitespace-nowrap">{entry.word}</Td>
                          {entry.part === 'findings' ? (
                            <Td className="hidden min-w-56 font-sans text-[12.5px] sm:table-cell">
                              {entry.said}
                              {evidence !== null && <Evidence evidence={evidence} />}
                            </Td>
                          ) : (
                            <Td className="hidden w-full max-w-0 font-sans text-[12.5px] text-ink-2 sm:table-cell">
                              <span className={evidence === null ? 'line-clamp-2' : 'block truncate'} title={entry.said}>
                                {entry.said}
                              </span>
                              {evidence !== null && <Evidence evidence={evidence} />}
                            </Td>
                          )}
                        </Row>
                      )
                    })}
                  </tbody>
                ))}
              </Table>
            )}
            {known !== null && (
              <p className="border-t border-line px-3.5 py-2 text-xs text-muted">
                The daemon reads this Mac’s route table, the lease of its primary link, and its gateway’s hardware address every {String(ReadEverySeconds)} s on its own clock, and answers from what it last read: asking again here reads
                nothing anew. It is evidence, and nothing is changed because of it: no route is removed, and no network is left. The reader was verified on <span className="font-mono">{known.verifiedOn}</span>, and this answer says{' '}
                <span className="font-mono">verified {String(known.verified)}</span>.
              </p>
            )}
          </Panel>

          {known !== null && (
            <Panel title="Changes" sub="Between readings, newest first, since the daemon started" sources={[RoutesCall]} staleSince={stale} right={<span className="font-mono text-xs">{String(changes.length)} remembered</span>}>
              <Table label="Changes between readings of this Mac’s routes, newest first">
                <thead>
                  <tr>
                    <Th>At</Th>
                    <Th>Change</Th>
                    <Th>Check</Th>
                    <Th className="hidden sm:table-cell">The route, or the gateway before and now</Th>
                  </tr>
                </thead>
                <tbody>
                  {changes.length === 0 && (
                    <EmptyRow colSpan={4}>
                      {known.asOf === null ? 'Nothing has been read yet, so nothing has changed.' : 'No finding has appeared or gone, and no gateway has changed.'}
                    </EmptyRow>
                  )}
                  {changes.map((entry) => (
                    <Row key={entry.id} chosen={entry.id === chosen} onChoose={() => { pick(entry.id) }}>
                      <Td className="whitespace-nowrap text-ink-2">
                        <Instant at={entry.change.at} />
                      </Td>
                      <Td className="whitespace-nowrap">
                        <RowName chosen={entry.id === chosen} onChoose={() => { pick(entry.id) }}>
                          {entry.change.kind}
                        </RowName>
                      </Td>
                      <Td className="whitespace-nowrap">{entry.change.check}</Td>
                      <Td clip className="hidden text-ink-2 sm:table-cell" title={entry.about}>
                        {entry.about}
                      </Td>
                    </Row>
                  ))}
                </tbody>
              </Table>
            </Panel>
          )}
        </div>

        <div className="min-w-0 lg:sticky lg:top-0">
          {known !== null && row !== null && <CheckDetail row={row} routes={known} stale={stale} />}
          {change !== null && <ChangeDetail row={change} stale={stale} />}
          {row === null && change === null && (
            <Panel title="No check is chosen" sub="The chosen check's detail shows here">
              <p className="px-3.5 py-3 text-[12.5px] text-ink-2">{known === null ? 'Nothing has been read of this Mac’s routes.' : 'The answer holds no check.'}</p>
            </Panel>
          )}
        </div>
      </div>
    </div>
  )
}
