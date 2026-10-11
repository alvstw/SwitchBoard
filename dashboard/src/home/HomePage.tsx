import { useRef, useState } from 'react'
import type { ReactNode } from 'react'
import type { Permission } from '../api.ts'
import { Routes } from '../api.ts'
import { usePageKeys } from '../frame/context.ts'
import { PermissionTag } from '../frame/Rail.tsx'
import type { Session } from '../frame/session.ts'
import { useSession } from '../frame/session.ts'
import { formatAddress, pageOf } from '../lib/address.ts'
import { nameOfCall } from '../lib/calls.ts'
import { chosenAmong } from '../lib/chosen.ts'
import { countOf, passes } from '../lib/filter.ts'
import { Permissions } from '../lib/permissions.ts'
import { goTo } from '../lib/stores.ts'
import { rowsOf as postureRowsOf } from '../machine/posture/posture.ts'
import { factsOf } from '../network/engine/engine.ts'
import { meaningOfVerified, rowsOf as routeRowsOf } from '../network/routes/routes.ts'
import { describeSelection, meaningOfRoutingMode } from '../network/routing/routing.ts'
import { groupSignals } from '../network/signals.ts'
import { meaningOfDiagnosis, meaningOfFollowUp, meaningOfMode, statusOfDiagnosis } from '../network/watch.ts'
import { describeChange, statusOfOutcome } from '../platform/audit/audit.ts'
import { Chip, Filter, TopRow } from '../ui/filter.tsx'
import { Instant } from '../ui/instant.tsx'
import { Kbd } from '../ui/kbd.tsx'
import { Kv, KvRow, Section } from '../ui/kv.tsx'
import { Lamp } from '../ui/lamp.tsx'
import { moveChosen, useFollowChosen } from '../ui/list.ts'
import { Panel } from '../ui/panel.tsx'
import { Refusal } from '../ui/refusal.tsx'
import { EmptyRow, Row, RowName, Table, Td, Th } from '../ui/table.tsx'
import type { Resource } from '../useResource.ts'
import { staleSince } from '../useResource.ts'
import type { LinePage } from './features.ts'
import { WhyLeaksHasNoLine, countAttention, mostTellingLine } from './features.ts'

const Calls: Record<LinePage, readonly string[]> = {
  network: [nameOfCall('GET', Routes.network), nameOfCall('GET', Routes.recoveryMode)],
  'network/routing': [nameOfCall('GET', Routes.proxyGroups), nameOfCall('GET', Routes.engine)],
  'network/engine': [nameOfCall('GET', Routes.engine), nameOfCall('GET', Routes.engineUi)],
  'network/routes': [nameOfCall('GET', Routes.routes)],
  'machine/posture': [nameOfCall('GET', Routes.posture)],
  'platform/access': [nameOfCall('GET', Routes.session)],
  'platform/audit': [nameOfCall('GET', Routes.audit)],
}

/** What stands in a feature's detail while there is nothing read of it: the refusal, or that it is being asked. */
function Unread({ resource, needs, call }: { resource: Resource<unknown>; needs: Permission; call: string }) {
  return resource.error === null ? <p className="px-3.5 py-3 text-[12.5px] text-ink-2">Asking the daemon.</p> : <Refusal error={resource.error} needs={needs} call={call} className="m-3" />
}

function NetworkDetail({ readings }: Pick<Session, 'readings'>) {
  const known = readings.watch.data
  if (known === null) {
    return <Unread resource={readings.watch} needs="Observe" call={nameOfCall('GET', Routes.network)} />
  }

  const groups = groupSignals(known.signals)
  return (
    <>
      <Kv>
        <KvRow name="recoveryMode" exact meaning={`${known.recoveryMode}: ${meaningOfMode(known.recoveryMode)}`}>
          {known.recoveryMode}
        </KvRow>
        {known.recoveryMode !== 'Off' && (
          <>
            <KvRow name="diagnosis" exact meaning={known.diagnosis === null ? 'The monitor has not come to one yet.' : meaningOfDiagnosis(known.diagnosis)}>
              <Lamp status={statusOfDiagnosis(known.diagnosis)}>{known.diagnosis ?? 'none yet'}</Lamp>
            </KvRow>
            <KvRow name="since" exact>
              {known.since === null ? <span className="text-muted">null</span> : <Instant at={known.since} form="whole" />}
            </KvRow>
            <KvRow name="wouldFollow" exact meaning={known.wouldFollow === null ? undefined : `${meaningOfFollowUp(known.wouldFollow)} Recorded, and not done.`}>
              {known.wouldFollow ?? <span className="text-muted">null</span>}
            </KvRow>
          </>
        )}
      </Kv>
      {groups.length > 0 && (
        <Section title="Signals, by stretch of the path">
          <Table label="Signals, by stretch of the path">
            <tbody>
              {groups.map((group) => (
                <Row key={group.stretch.id}>
                  <Td className="w-32 font-sans text-[12.5px]">{group.stretch.name}</Td>
                  <Td>
                    <Lamp status={group.status}>{group.summary}</Lamp>
                  </Td>
                </Row>
              ))}
            </tbody>
          </Table>
        </Section>
      )}
    </>
  )
}

function RoutingDetail({ readings }: Pick<Session, 'readings'>) {
  const groups = readings.groups.data
  if (groups === null) {
    return <Unread resource={readings.groups} needs="Observe" call={nameOfCall('GET', Routes.proxyGroups)} />
  }

  const mode = readings.engine.data?.mode ?? null
  return (
    <>
      <Kv>
        <KvRow name="mode" exact meaning={mode === null ? 'Read from the engine’s facts, which have not been read.' : meaningOfRoutingMode(mode)}>
          {mode ?? <span className="text-muted">not read</span>}
        </KvRow>
      </Kv>
      <Section title="Proxy groups and their selection" aside={`${String(groups.length)} groups`}>
        <Table label="Proxy groups and their selection">
          <tbody>
            {groups.length === 0 && <EmptyRow colSpan={2}>The engine&apos;s configuration declares no proxy group.</EmptyRow>}
            {groups.slice(0, 10).map((group) => (
              <Row key={group.name}>
                <Td className="max-w-40 truncate font-semibold">{group.name}</Td>
                <Td clip title={describeSelection(group, groups)}>
                  {group.selected === null ? <Lamp status="unknown">none</Lamp> : describeSelection(group, groups)}
                </Td>
              </Row>
            ))}
          </tbody>
        </Table>
        {groups.length > 10 && <p className="px-3.5 pb-2 text-xs text-muted">The first 10 of {String(groups.length)}. The rest are on the routing page.</p>}
      </Section>
    </>
  )
}

function EngineDetail({ readings }: Pick<Session, 'readings'>) {
  const engine = readings.engine.data
  if (engine === null) {
    return <Unread resource={readings.engine} needs="Observe" call={nameOfCall('GET', Routes.engine)} />
  }

  return (
    <Table label="The engine's facts">
      <tbody>
        {factsOf(engine, readings.engineUi.data).map((fact) => (
          <Row key={fact.id}>
            <Td className="w-40 font-sans text-[12.5px] text-ink-2">{fact.name}</Td>
            <Td className="whitespace-nowrap">{fact.status === null ? <span className="pl-[calc(1.1em+0.375rem)]">{fact.value}</span> : <Lamp status={fact.status}>{fact.value}</Lamp>}</Td>
            <Td clip className="text-ink-2" title={fact.facts}>
              {fact.facts}
            </Td>
          </Row>
        ))}
      </tbody>
    </Table>
  )
}

function RoutesDetail({ readings }: Pick<Session, 'readings'>) {
  const routes = readings.routes.data
  if (routes === null) {
    return <Unread resource={readings.routes} needs="Observe" call={nameOfCall('GET', Routes.routes)} />
  }

  // A reading is overdue against the instant this answer was read, as the line for it is.
  const rows = routeRowsOf(routes, readings.routes.at ?? 0)
  return (
    <>
      <Kv>
        <KvRow name="asOf" exact meaning="When the daemon last read this Mac’s routes. It answers from what it keeps: asking again reads nothing anew.">
          {routes.asOf === null ? <span className="text-muted">null</span> : <Instant at={routes.asOf} form="whole" />}
        </KvRow>
        <KvRow name="verified" exact meaning={meaningOfVerified(routes.verified)}>
          {String(routes.verified)}
        </KvRow>
      </Kv>
      <Section title="Checks, what was found first" aside={`${String(rows.length)} checks`}>
        <Table label="The checks of this Mac’s routes, what was found first">
          <tbody>
            {rows.length === 0 && <EmptyRow colSpan={2}>The answer holds no check.</EmptyRow>}
            {rows.map((row) => (
              <Row key={row.id}>
                <Td className="whitespace-nowrap">{row.check}</Td>
                <Td className="whitespace-nowrap">
                  <Lamp status={row.status}>{row.word}</Lamp>
                </Td>
              </Row>
            ))}
          </tbody>
        </Table>
      </Section>
    </>
  )
}

function PostureDetail({ readings }: Pick<Session, 'readings'>) {
  const posture = readings.posture.data
  if (posture === null) {
    return <Unread resource={readings.posture} needs="Observe" call={nameOfCall('GET', Routes.posture)} />
  }

  const rows = postureRowsOf(posture)
  return (
    <>
      <Kv>
        <KvRow name="asOf" exact meaning="When the daemon last read this Mac. It answers from what it keeps: asking again reads nothing anew.">
          <Instant at={posture.asOf} form="whole" />
        </KvRow>
      </Kv>
      <Section title="Protections, by how each stands" aside={`${String(rows.length)} protections`}>
        <Table label="Protections, by how each stands">
          <tbody>
            {rows.length === 0 && <EmptyRow colSpan={3}>The daemon reports no protection.</EmptyRow>}
            {rows.map((row) => (
              <Row key={row.id}>
                <Td className="font-sans text-[12.5px] text-ink-2">{row.reading.name}</Td>
                <Td className="whitespace-nowrap">{row.state}</Td>
                <Td className="whitespace-nowrap">
                  {row.status === null ? <span className="pl-[calc(1.1em+0.375rem)] text-ink-2">{row.reading.standing}</span> : <Lamp status={row.status}>{row.reading.standing}</Lamp>}
                </Td>
              </Row>
            ))}
          </tbody>
        </Table>
      </Section>
    </>
  )
}

function AccessDetail({ view }: Pick<Session, 'view'>) {
  return (
    <Kv>
      <KvRow name="Token id" meaning="From the token's own shape. Its secret part is never shown.">
        <span className="wrap-anywhere">{view.tokenId ?? 'not read'}</span>
      </KvRow>
      {view.name !== null && <KvRow name="Name">{view.name}</KvRow>}
      <KvRow name="Permissions" meaning={view.knownFrom === 'session' ? 'As the daemon describes the session.' : 'Known from how the daemon answered the calls made so far.'}>
        <span className="flex flex-wrap gap-1">
          {Permissions.map((permission) => (
            <PermissionTag key={permission} permission={permission} grant={view.holds[permission].grant} />
          ))}
        </span>
      </KvRow>
    </Kv>
  )
}

function AuditDetail({ readings }: Pick<Session, 'readings'>) {
  const entries = readings.audit.data?.entries ?? null
  if (entries === null) {
    return <Unread resource={readings.audit} needs="Administer" call={nameOfCall('GET', Routes.audit)} />
  }

  return (
    <Section title="The newest control actions" aside={`${String(Math.min(entries.length, 6))} of ${String(entries.length)} read`}>
      <Table label="The newest control actions">
        <tbody>
          {entries.length === 0 && <EmptyRow colSpan={3}>Nothing has been changed through SwitchBoard yet.</EmptyRow>}
          {entries.slice(0, 6).map((entry) => (
            <Row key={entry.id}>
              <Td className="whitespace-nowrap text-ink-2">
                <Instant at={entry.occurredAt} />
              </Td>
              <Td clip title={`${entry.action} ${entry.target} ${describeChange(entry)}`}>
                {entry.action} <span className="text-ink-2">{entry.target}</span>
              </Td>
              <Td className="whitespace-nowrap">
                <Lamp status={statusOfOutcome(entry.outcome)}>{entry.outcome}</Lamp>
              </Td>
            </Row>
          ))}
        </tbody>
      </Table>
    </Section>
  )
}

function detailOf(page: LinePage, session: Session): ReactNode {
  switch (page) {
    case 'network':
      return <NetworkDetail readings={session.readings} />
    case 'network/routing':
      return <RoutingDetail readings={session.readings} />
    case 'network/engine':
      return <EngineDetail readings={session.readings} />
    case 'network/routes':
      return <RoutesDetail readings={session.readings} />
    case 'machine/posture':
      return <PostureDetail readings={session.readings} />
    case 'platform/access':
      return <AccessDetail view={session.view} />
    case 'platform/audit':
      return <AuditDetail readings={session.readings} />
  }
}

function staleOf(page: LinePage, session: Session): number | null {
  const { readings } = session
  switch (page) {
    case 'network':
      return staleSince(readings.watch)
    case 'network/routing':
      return staleSince(readings.groups)
    case 'network/engine':
      return staleSince(readings.engine)
    case 'network/routes':
      return staleSince(readings.routes)
    case 'machine/posture':
      return staleSince(readings.posture)
    case 'platform/audit':
      return staleSince(readings.audit)
    default:
      return null
  }
}

/**
 * Home: every feature that exists in one line, with its state and its facts, and the chosen line's detail
 * beside it. The next module adds lines and changes nothing else. The page is assembled from each feature's own
 * calls; there is no call that knows every feature.
 */
export function HomePage() {
  const session = useSession()
  const { lines } = session
  const field = useRef<HTMLInputElement>(null)
  const [filter, setFilter] = useState('')
  const [attention, setAttention] = useState(false)
  const [picked, setPicked] = useState<string | null>(null)

  const listed = lines.filter(
    (line) =>
      (!attention || line.status === 'down' || line.status === 'attention') &&
      passes(filter, { feature: pageOf(line.page).title, address: line.page, state: line.state, facts: line.facts.join(' ') }),
  )
  const ids = listed.map((line) => line.page as string)
  const chosen = chosenAmong(ids, picked, mostTellingLine(listed))
  const line = listed.find((candidate) => candidate.page === chosen) ?? null
  const list = useFollowChosen(chosen)

  usePageKeys((action) => {
    if (action.do === 'filter') {
      field.current?.focus()
      return true
    }

    if (action.do === 'into' && line !== null) {
      goTo(line.page)
      return true
    }

    return moveChosen(action, ids, chosen, setPicked)
  })

  const needing = countAttention(lines)
  return (
    <div className="grid gap-3.5">
      <TopRow>
        <Filter field={field} value={filter} onChange={setFilter} label="Filter the features" hint="filter: a feature, a state, a fact …" />
        <Chip
          count={countOf(attention ? lines.length : listed.length, lines.length)}
          on={!attention}
          onPress={() => {
            setAttention(false)
          }}
        >
          features
        </Chip>
        <Chip
          count={needing}
          on={attention}
          onPress={() => {
            setAttention(true)
          }}
        >
          attention
        </Chip>
      </TopRow>

      <div className="grid items-start gap-3.5 lg:grid-cols-[minmax(0,1.35fr)_minmax(0,1fr)]">
        <div ref={list} className="min-w-0">
          <Panel title="Features" sub="Every feature that exists, in the order of the rail" right={<span>{needing === 0 ? `${String(lines.length)} · none needs attention` : `${String(lines.length)} · ${String(needing)} need attention`}</span>}>
            <Table label="Features">
              <thead>
                <tr>
                  <Th>Feature</Th>
                  <Th>State</Th>
                  <Th className="hidden sm:table-cell">Facts</Th>
                  <Th align="right">Key</Th>
                </tr>
              </thead>
              <tbody>
                {listed.length === 0 && <EmptyRow colSpan={4}>{attention && filter === '' ? 'No feature needs attention.' : 'No feature passes the filter. Escape empties it.'}</EmptyRow>}
                {listed.map((entry) => (
                  <Row
                    key={entry.page}
                    chosen={entry.page === chosen}
                    onChoose={() => {
                      setPicked(entry.page)
                    }}
                    className={entry.stale ? 'opacity-55' : undefined}
                  >
                    <Td className="font-sans text-base whitespace-nowrap">
                      <RowName
                        chosen={entry.page === chosen}
                        onChoose={() => {
                          setPicked(entry.page)
                        }}
                      >
                        {pageOf(entry.page).title}
                      </RowName>
                      <span className="ml-2 hidden font-mono text-xs text-muted xl:inline">{entry.page}</span>
                    </Td>
                    <Td className="whitespace-nowrap">
                      <Lamp status={entry.status}>{entry.state}</Lamp>
                    </Td>
                    <Td clip className="hidden text-ink-2 sm:table-cell" title={entry.facts.join(' · ')}>
                      {entry.facts.join(' · ')}
                    </Td>
                    <Td align="right">
                      <Kbd>{pageOf(entry.page).key}</Kbd>
                    </Td>
                  </Row>
                ))}
              </tbody>
            </Table>
            <p className="border-t border-line px-3.5 py-2 text-xs text-muted">
              <a href={formatAddress('network/leaks')} className="text-accent hover:underline">
                {pageOf('network/leaks').title}
              </a>{' '}
              has no line here, and no lamp in the bar. {WhyLeaksHasNoLine}
            </p>
          </Panel>
        </div>

        <div className="min-w-0 lg:sticky lg:top-0">
          {line === null ? (
            <Panel title="No feature is chosen" sub="The chosen feature's detail shows here">
              <p className="px-3.5 py-3 text-[12.5px] text-ink-2">There is no feature to show.</p>
            </Panel>
          ) : (
            <Panel
              title={pageOf(line.page).title}
              sub={<span className="font-mono text-xs">{formatAddress(line.page)}</span>}
              sources={Calls[line.page]}
              staleSince={staleOf(line.page, session)}
              right={
                <a href={formatAddress(line.page)} className="inline-flex items-center gap-2 rounded-sm border border-line-2 bg-surface px-2.5 py-[5px] text-[12.5px] leading-none font-medium text-ink hover:border-muted">
                  Open <Kbd>{'⏎'}</Kbd>
                </a>
              }
            >
              {detailOf(line.page, session)}
            </Panel>
          )}
        </div>
      </div>
    </div>
  )
}
