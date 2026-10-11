import { useState } from 'react'
import type { DiagnosisChange, NetworkSignal, NetworkWatch, RecoveryMode, StoredRecoveryMode } from '../api.ts'
import { Routes, describeFailure } from '../api.ts'
import { usePageKeys } from '../frame/context.ts'
import { useSession } from '../frame/session.ts'
import { nameOfCall } from '../lib/calls.ts'
import { chosenAmong } from '../lib/chosen.ts'
import { keyOf } from '../lib/keys.ts'
import { isStruck } from '../lib/permissions.ts'
import { choose } from '../lib/stores.ts'
import { Ask } from '../ui/ask.tsx'
import { Button } from '../ui/button.tsx'
import { StateLine, TopRow } from '../ui/filter.tsx'
import { Instant } from '../ui/instant.tsx'
import { Kv, KvRow, Section } from '../ui/kv.tsx'
import { Lamp } from '../ui/lamp.tsx'
import { moveChosen, useFollowChosen } from '../ui/list.ts'
import { Panel } from '../ui/panel.tsx'
import { ReadBack } from '../ui/readback.tsx'
import { Refusal } from '../ui/refusal.tsx'
import { EmptyRow, GroupRow, Row, RowName, Table, Td, Th } from '../ui/table.tsx'
import type { Resource } from '../useResource.ts'
import { staleSince } from '../useResource.ts'
import { StretchBar, StretchScale } from './StretchBar.tsx'
import { groupSignals, idOfChange, mostTelling, questionOf, sightingsOf, statusOfSignal, stretchOf, summarise } from './signals.ts'
import {
  describeEvidence,
  describeFailing,
  describeTakingUp,
  meaningOfDiagnosis,
  meaningOfFollowUp,
  meaningOfMode,
  meaningOfNetworkState,
  meaningOfReading,
  meaningOfSwitchingTo,
  otherMode,
  paceOf,
  statusOfDiagnosis,
  statusOfReading,
} from './watch.ts'

const WatchCall = nameOfCall('GET', Routes.network)
const ModeCall = nameOfCall('GET', Routes.recoveryMode)
const SetModeCall = nameOfCall('PUT', Routes.recoveryMode)

type Outcome = { stored: StoredRecoveryMode } | { refused: unknown } | null

/**
 * The switch for the recovery mode. Under any mode but Off the daemon sends requests of its own, so a change
 * is asked for, explained, and then confirmed, and it takes the highest permission. The mode shown is the
 * stored one; where the monitor goes by another, that is said.
 */
function useRecoveryModeSwitch(stored: Resource<StoredRecoveryMode>, goesBy: RecoveryMode | null) {
  const { api, readings } = useSession()
  const [asked, setAsked] = useState<RecoveryMode | null>(null)
  const [busy, setBusy] = useState(false)
  const [outcome, setOutcome] = useState<Outcome>(null)

  // What was read before is not what is stored now. When the stored mode cannot be read, that is said, and
  // the mode shown is the one the monitor goes by, as that and not as the stored one.
  const read = stored.error === null ? stored.data : null
  const mode = read?.mode ?? goesBy
  const other = mode === null ? null : otherMode(mode)

  const ask = () => {
    if (other !== null && !busy) {
      setOutcome(null)
      setAsked(other)
    }
  }

  const set = (to: RecoveryMode) => {
    setBusy(true)
    api
      .setRecoveryMode(to)
      .then(
        (answer) => {
          // The answer is the mode as it is stored afterwards. It is shown as read back, and read again.
          setOutcome({ stored: answer })
        },
        (error: unknown) => {
          setOutcome({ refused: error })
        },
      )
      .finally(() => {
        setBusy(false)
        setAsked(null)
        readings.mode.refresh()
        readings.watch.refresh()
        readings.audit.refresh()
      })
  }

  return { read, mode, other, asked, busy, outcome, ask, set, cancel: () => { setAsked(null) } }
}

function SignalDetail({ signal, watch, stale }: { signal: NetworkSignal; watch: NetworkWatch; stale: number | null }) {
  const status = statusOfSignal(signal)
  const stretch = stretchOf(signal.probe)
  const failing = describeFailing(signal)
  const sightings = sightingsOf(signal.probe, watch.recent)

  return (
    <Panel title={<span className="font-mono text-[12.5px] font-bold">{signal.probe}</span>} sub={`Signal · ${stretch.name}`} sources={[WatchCall]} staleSince={stale}>
      <StretchScale probe={signal.probe} status={status} />
      <Kv>
        <KvRow name="Asks">
          <span className="font-sans text-[12.5px]">{questionOf(signal.probe)}</span>
        </KvRow>
        <KvRow name="reading" exact meaning={meaningOfReading(signal.reading)}>
          <Lamp status={statusOfReading(signal.reading)}>{signal.reading}</Lamp>
        </KvRow>
        <KvRow name="since" exact>
          {signal.since === null ? <span className="text-muted">not seen to change</span> : <Instant at={signal.since} form="whole" />}
        </KvRow>
        <KvRow name="failing" exact meaning={signal.failing && signal.reading === 'Up' ? 'Called up while its latest answer failed: it is on its way down, and proves nothing.' : undefined}>
          {String(signal.failing)}
          {failing !== '' && <span className="text-ink-2"> {'·'} {failing}</span>}
        </KvRow>
        <KvRow name="Stretch" meaning="From the probe's definition. The daemon does not report which stretch a probe covers.">
          <span className="font-sans text-[12.5px]">
            {stretch.name}: {stretch.about}
          </span>
        </KvRow>
      </Kv>
      <Section title="At each change of diagnosis" aside={`${String(sightings.length)} remembered`}>
        {sightings.length === 0 ? (
          <p className="px-3.5 pt-1 pb-3 text-[12.5px] text-ink-2">The monitor remembers no change of diagnosis yet. No history of a signal&apos;s answers is kept.</p>
        ) : (
          <Table label={`What ${signal.probe} read at each change of diagnosis`}>
            <thead>
              <tr>
                <Th>At</Th>
                <Th>Reading</Th>
                <Th>Diagnosis made</Th>
              </tr>
            </thead>
            <tbody>
              {sightings.slice(0, 12).map((sighting, index) => (
                <Row key={`${sighting.at}-${String(index)}`}>
                  <Td className="text-ink-2">
                    <Instant at={sighting.at} milliseconds />
                  </Td>
                  <Td>
                    <Lamp status={sighting.reading === 'Up' && sighting.failing ? 'attention' : statusOfReading(sighting.reading)}>{sighting.reading}</Lamp>
                  </Td>
                  <Td clip>{sighting.diagnosis}</Td>
                </Row>
              ))}
            </tbody>
          </Table>
        )}
      </Section>
    </Panel>
  )
}

function ChangeDetail({ change, stale }: { change: DiagnosisChange; stale: number | null }) {
  const groups = groupSignals(change.signals)

  return (
    <Panel
      title={<span className="font-mono text-[12.5px] font-bold">{change.diagnosis}</span>}
      sub={change.previous === null ? 'Change of diagnosis · the first' : `Change of diagnosis · from ${change.previous}`}
      sources={[WatchCall]}
      staleSince={stale}
    >
      <Kv>
        <KvRow name="at" exact>
          <Instant at={change.at} form="whole" milliseconds />
        </KvRow>
        <KvRow name="previous" exact>
          {change.previous ?? <span className="text-muted">none: the monitor had come to no diagnosis</span>}
        </KvRow>
        <KvRow name="diagnosis" exact meaning={meaningOfDiagnosis(change.diagnosis)}>
          <Lamp status={statusOfDiagnosis(change.diagnosis)}>{change.diagnosis}</Lamp>
        </KvRow>
        <KvRow name="wouldFollow" exact meaning={`${meaningOfFollowUp(change.wouldFollow)} Recorded, and not done.`}>
          {change.wouldFollow}
        </KvRow>
        <KvRow name="settling" exact>
          {String(change.settling)}
        </KvRow>
        <KvRow name="network" exact meaning={meaningOfNetworkState(change.network)}>
          {change.network}
        </KvRow>
      </Kv>
      <Section title="Evidence: the signals it was made from" aside={`${String(change.signals.length)} signals`}>
        <p className="px-3.5 pt-0.5 pb-1.5 font-mono text-xs text-ink-2">{describeEvidence(change.signals)}</p>
        <Table label="The signals this diagnosis was made from">
          <thead>
            <tr>
              <Th>Signal</Th>
              <Th>Reading</Th>
              <Th className="hidden sm:table-cell">Stretch</Th>
              <Th>Failing</Th>
            </tr>
          </thead>
          <tbody>
            {groups
              .flatMap((group) => group.signals)
              .map((signal) => (
                <Row key={signal.probe}>
                  <Td>
                    <Lamp status={statusOfSignal(signal)}>{signal.probe}</Lamp>
                  </Td>
                  <Td>{signal.reading}</Td>
                  <Td className="hidden sm:table-cell">
                    <StretchBar probe={signal.probe} status={statusOfSignal(signal)} />
                  </Td>
                  <Td clip className="text-ink-2">
                    {describeFailing(signal)}
                  </Td>
                </Row>
              ))}
          </tbody>
        </Table>
      </Section>
    </Panel>
  )
}

/**
 * The managed network: the recovery mode with its switch, the diagnosis and what it would call for, the
 * signals by the stretch of the path each is about, and the changes of diagnosis the monitor remembers, each
 * with the evidence it was made from. The monitor watches and does nothing else, so what a diagnosis would call
 * for is shown as that: recorded, not done.
 */
export function ManagedNetworkPage({ rest }: { rest: readonly string[] }) {
  const { readings, view } = useSession()
  const { watch, mode } = readings
  const known = watch.data
  const goesBy = known?.recoveryMode ?? null
  const switcher = useRecoveryModeSwitch(mode, goesBy)

  const groups = groupSignals(known?.signals ?? [])
  const changes = known?.recent ?? []
  const signalIds = groups.flatMap((group) => group.signals.map((signal) => `signals/${signal.probe}`))
  const changeIds = changes.map((change) => `changes/${idOfChange(change)}`)
  const ids = [...signalIds, ...changeIds]
  const telling = mostTelling(known?.signals ?? [])
  const chosen = chosenAmong(ids, rest.length === 2 ? rest.join('/') : null, telling === null ? null : `signals/${telling}`)
  const list = useFollowChosen(chosen)

  const pick = (id: string) => {
    const cut = id.indexOf('/')
    choose('network', [id.slice(0, cut), id.slice(cut + 1)])
  }

  usePageKeys((action) => {
    if (action.do === 'act' && action.action === 'recovery-mode') {
      if (!isStruck(view, 'Administer')) {
        switcher.ask()
      }

      return true
    }

    return moveChosen(action, ids, chosen, pick)
  })

  const stale = staleSince(watch)
  const takingUp = describeTakingUp(switcher.read?.mode ?? null, goesBy)
  const chosenSignal = known?.signals.find((signal) => `signals/${signal.probe}` === chosen) ?? null
  const chosenChange = changes.find((change) => `changes/${idOfChange(change)}` === chosen) ?? null
  const watching = known !== null && known.recoveryMode !== 'Off'
  const pace = known === null ? null : paceOf(known)

  return (
    <div className="grid gap-3.5">
      <TopRow>
        <StateLine label="The managed network now">
          {known === null ? (
            <span className="text-muted">{watch.error === null ? 'asking' : 'not read'}</span>
          ) : !watching ? (
            <>
              <Lamp status="idle">
                <span className="font-semibold">Off</span>
              </Lamp>
              <span className="text-ink-2">no probe is asked</span>
            </>
          ) : (
            <>
              <Lamp status={statusOfDiagnosis(known.diagnosis)}>
                <span className="font-semibold">{known.diagnosis ?? 'no diagnosis yet'}</span>
              </Lamp>
              {known.since !== null && (
                <span className="text-ink-2">
                  since <Instant at={known.since} />
                </span>
              )}
              {known.wouldFollow !== null && (
                <span className="text-ink-2">
                  would follow <span className="text-ink">{known.wouldFollow}</span>
                </span>
              )}
              {pace !== null && <span className="text-ink-2">{pace.name}</span>}
            </>
          )}
          {switcher.mode !== null && watching && (
            <span className="text-ink-2">
              recovery mode <span className="text-ink">{switcher.mode}</span>
            </span>
          )}
        </StateLine>
        {switcher.other !== null && (
          <Button hint={keyOf('recovery-mode')} lacks={isStruck(view, 'Administer') ? 'Administer' : null} disabled={switcher.busy || switcher.asked !== null} onClick={switcher.ask}>
            Switch to {switcher.other}
            {'…'}
          </Button>
        )}
      </TopRow>

      {switcher.asked !== null && switcher.mode !== null && (
        <Ask
          what="Recovery mode"
          now={switcher.mode}
          next={switcher.asked}
          explain={meaningOfSwitchingTo(switcher.asked)}
          command={`switchboard network recovery mode set ${switcher.asked}`}
          call={`${SetModeCall} ${JSON.stringify({ mode: switcher.asked })}`}
          confirm={`Confirm: switch to ${switcher.asked}`}
          busy={switcher.busy}
          tone="warn"
          onConfirm={() => {
            if (switcher.asked !== null) {
              switcher.set(switcher.asked)
            }
          }}
          onCancel={switcher.cancel}
        />
      )}
      {switcher.outcome !== null && 'refused' in switcher.outcome && <Refusal error={switcher.outcome.refused} needs="Administer" call={SetModeCall} />}
      {switcher.outcome !== null && 'stored' in switcher.outcome && (
        <ReadBack call={SetModeCall}>
          the stored recovery mode is <span className="font-semibold">{switcher.outcome.stored.mode}</span>
          {switcher.outcome.stored.changedAt !== null && (
            <span className="text-ink-2">
              {' · '}changed <Instant at={switcher.outcome.stored.changedAt} form="whole" />
            </span>
          )}
        </ReadBack>
      )}

      <dl className="grid grid-cols-[max-content_minmax(0,1fr)] gap-x-5 gap-y-1 px-0.5 text-[12.5px] text-ink-2">
        {known !== null && watching && known.diagnosis !== null && (
          <>
            <dt className="text-muted">Diagnosis</dt>
            <dd>
              <span className="font-mono text-sm text-ink">{known.diagnosis}</span>: {meaningOfDiagnosis(known.diagnosis)}
              {known.since !== null && (
                <>
                  {' '}
                  Since <Instant at={known.since} form="whole" className="font-mono text-sm" />.
                </>
              )}
            </dd>
          </>
        )}
        {known !== null && watching && known.wouldFollow !== null && (
          <>
            <dt className="text-muted">Would follow</dt>
            <dd>
              <span className="font-mono text-sm text-ink">{known.wouldFollow}</span>: {meaningOfFollowUp(known.wouldFollow)} Recorded, and not done: the monitor watches and does nothing else.
            </dd>
          </>
        )}
        {known !== null && watching && pace !== null && (
          <>
            <dt className="text-muted">Pace</dt>
            <dd>
              <span className="font-mono text-sm text-ink">{pace.name}</span>: {pace.meaning}
            </dd>
          </>
        )}
        {known !== null && watching && (
          <>
            <dt className="text-muted">State</dt>
            <dd>
              <span className="font-mono text-sm text-ink">{known.network}</span>: {meaningOfNetworkState(known.network)}
            </dd>
          </>
        )}
        {switcher.mode !== null && (
          <>
            <dt className="text-muted">{switcher.read === null ? 'Monitor goes by' : 'Recovery mode'}</dt>
            <dd>
              <span className="font-mono text-sm font-semibold text-ink">{switcher.mode}</span>: {meaningOfMode(switcher.mode)}
              {switcher.read !== null && switcher.read.changedAt !== null && (
                <>
                  {' '}
                  Set <Instant at={switcher.read.changedAt} form="whole" className="font-mono text-sm" />.
                </>
              )}
              {switcher.read !== null && switcher.read.changedAt === null && ' Nobody has ever set it.'} Switching it takes <span className="font-mono text-sm text-ink">Administer</span>.
            </dd>
          </>
        )}
        {takingUp !== '' && (
          <>
            <dt>
              <Lamp status="attention">differs</Lamp>
            </dt>
            <dd className="text-ink">{takingUp}</dd>
          </>
        )}
        {mode.error !== null && (
          <>
            <dt>
              <Lamp status="unknown">not read</Lamp>
            </dt>
            <dd className="text-ink">
              The stored recovery mode could not be read. {describeFailure(mode.error, 'Observe')} <span className="font-mono text-xs text-ink-2">{ModeCall}</span>
            </dd>
          </>
        )}
      </dl>

      <div className="grid items-start gap-3.5 lg:grid-cols-[minmax(0,1.2fr)_minmax(0,1fr)]">
        <div ref={list} className="grid min-w-0 gap-3.5">
          <Panel
            title="Signals"
            sub="By the stretch of the path each is about"
            sources={[WatchCall, ModeCall]}
            staleSince={stale}
            right={known !== null && known.signals.length > 0 ? <span className="font-mono text-xs">{summarise(known.signals)}</span> : undefined}
          >
            {known === null && watch.error !== null ? (
              <Refusal error={watch.error} needs="Observe" call={WatchCall} className="m-3" />
            ) : (
              <Table label="Signals, by the stretch of the path each is about">
                <thead>
                  <tr>
                    <Th>Signal</Th>
                    <Th>Reading</Th>
                    <Th className="hidden sm:table-cell">
                      Stretch <span className="text-muted">{'·'} programs {'→'} Internet</span>
                    </Th>
                    <Th className="hidden md:table-cell">Failing</Th>
                    <Th align="right">Since</Th>
                  </tr>
                </thead>
                {known === null && (
                  <tbody>
                    <EmptyRow colSpan={5}>Asking the daemon.</EmptyRow>
                  </tbody>
                )}
                {known !== null && groups.length === 0 && (
                  <tbody>
                    <EmptyRow colSpan={5}>{watching ? 'The monitor reports no signal yet.' : 'No probe is asked while the recovery mode is Off, so there is no signal to show.'}</EmptyRow>
                  </tbody>
                )}
                {groups.map((group) => (
                  <tbody key={group.stretch.id}>
                    <GroupRow colSpan={5}>
                      <span className="font-semibold text-ink">{group.stretch.name}</span>
                      <span className="ml-2">{group.stretch.about}</span>
                      <span className="ml-2 font-mono text-xs text-muted">{group.summary}</span>
                    </GroupRow>
                    {group.signals.map((signal) => {
                      const id = `signals/${signal.probe}`
                      const status = statusOfSignal(signal)
                      return (
                        <Row key={signal.probe} chosen={chosen === id} onChoose={() => { pick(id) }}>
                          <Td>
                            <Lamp status={status}>
                              <RowName chosen={chosen === id} onChoose={() => { pick(id) }}>
                                {signal.probe}
                              </RowName>
                            </Lamp>
                          </Td>
                          <Td>{signal.reading}</Td>
                          <Td className="hidden sm:table-cell">
                            <StretchBar probe={signal.probe} status={status} />
                          </Td>
                          <Td clip className="hidden text-ink-2 md:table-cell" title={describeFailing(signal)}>
                            {describeFailing(signal)}
                          </Td>
                          <Td align="right" className="text-ink-2">
                            <Instant at={signal.since} />
                          </Td>
                        </Row>
                      )
                    })}
                  </tbody>
                ))}
              </Table>
            )}
          </Panel>

          <Panel title="Changes of diagnosis" sub="Newest first, each with the evidence it was made from" sources={[WatchCall]} staleSince={stale} right={<span className="font-mono text-xs">{String(changes.length)} remembered</span>}>
            <Table label="Changes of diagnosis, newest first">
              <thead>
                <tr>
                  <Th>At</Th>
                  <Th>Diagnosis</Th>
                  <Th className="hidden sm:table-cell">Before</Th>
                  <Th className="hidden sm:table-cell">Would follow</Th>
                  <Th className="hidden md:table-cell">Evidence</Th>
                </tr>
              </thead>
              <tbody>
                {changes.length === 0 && (
                  <EmptyRow colSpan={5}>{watching ? 'The monitor remembers no change of diagnosis yet.' : 'Nothing is remembered while the recovery mode is Off: switching off drops what the monitor knew.'}</EmptyRow>
                )}
                {changes.map((change, index) => {
                  const id = `changes/${idOfChange(change)}`
                  return (
                    <Row key={`${change.at}-${String(index)}`} chosen={chosen === id} onChoose={() => { pick(id) }}>
                      <Td className="whitespace-nowrap text-ink-2">
                        <Instant at={change.at} milliseconds />
                      </Td>
                      <Td>
                        <Lamp status={statusOfDiagnosis(change.diagnosis)}>
                          <RowName chosen={chosen === id} onChoose={() => { pick(id) }}>
                            {change.diagnosis}
                          </RowName>
                        </Lamp>
                      </Td>
                      <Td className="hidden text-ink-2 sm:table-cell">{change.previous ?? ''}</Td>
                      <Td className="hidden sm:table-cell">{change.wouldFollow}</Td>
                      <Td clip className="hidden text-ink-2 md:table-cell" title={describeEvidence(change.signals)}>
                        {describeEvidence(change.signals)}
                      </Td>
                    </Row>
                  )
                })}
              </tbody>
            </Table>
          </Panel>
        </div>

        <div className="min-w-0 lg:sticky lg:top-0">
          {known !== null && chosenSignal !== null && <SignalDetail signal={chosenSignal} watch={known} stale={stale} />}
          {chosenChange !== null && <ChangeDetail change={chosenChange} stale={stale} />}
          {chosenSignal === null && chosenChange === null && (
            <Panel title="Nothing is chosen" sub="The chosen row's detail shows here">
              <p className="px-3.5 py-3 text-[12.5px] text-ink-2">
                {known === null
                  ? 'Nothing has been read yet.'
                  : watching
                    ? 'The monitor reports no signal and remembers no change yet.'
                    : 'The recovery mode is Off. Switching it to Watch makes the daemon ask its probes; the signals and the diagnosis then show here.'}
              </p>
            </Panel>
          )}
        </div>
      </div>
    </div>
  )
}
