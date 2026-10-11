import { useState } from 'react'
import type { ReactNode } from 'react'
import type { EngineStatus, EngineUi } from '../../api.ts'
import { Routes } from '../../api.ts'
import { usePageKeys } from '../../frame/context.ts'
import { useSession } from '../../frame/session.ts'
import { nameOfCall } from '../../lib/calls.ts'
import { chosenAmong } from '../../lib/chosen.ts'
import { keyOf } from '../../lib/keys.ts'
import { isStruck } from '../../lib/permissions.ts'
import { choose } from '../../lib/stores.ts'
import { Ask } from '../../ui/ask.tsx'
import { Button } from '../../ui/button.tsx'
import { StateLine, TopRow } from '../../ui/filter.tsx'
import { Instant } from '../../ui/instant.tsx'
import { Kv, KvRow, Section } from '../../ui/kv.tsx'
import { Lamp } from '../../ui/lamp.tsx'
import { moveChosen, useFollowChosen } from '../../ui/list.ts'
import { Panel } from '../../ui/panel.tsx'
import { ReadBack } from '../../ui/readback.tsx'
import { Refusal } from '../../ui/refusal.tsx'
import { EmptyRow, Row, RowName, Table, Td, Th } from '../../ui/table.tsx'
import { staleSince } from '../../useResource.ts'
import { meaningOfRoutingMode } from '../routing/routing.ts'
import type { Fact, FactId } from './engine.ts'
import { DefaultLifetimeMinutes, MaxLifetimeMinutes, factsOf, isLocalUrl, lifetimeOf, meaningOfExposure, meaningOfTransport, mostTellingFact, statusOfController, warnOfController } from './engine.ts'

const EngineCall = nameOfCall('GET', Routes.engine)
const UiCall = nameOfCall('GET', Routes.engineUi)
const OpenCall = nameOfCall('POST', Routes.engineUiOpen)
const CloseCall = nameOfCall('POST', Routes.engineUiClose)

type Asked = 'open' | 'close' | null
type Outcome = { refused: unknown; call: string } | { closed: EngineUi } | { opened: EngineUi } | null

function Reported({ value }: { value: string | null }) {
  return value === null ? <span className="text-muted">not reported</span> : <>{value}</>
}

function FactDetail({ fact, engine }: { fact: Fact; engine: EngineStatus }): ReactNode {
  switch (fact.id) {
    case 'controller':
      return (
        <Kv>
          <KvRow
            name="controller.isExclusive"
            exact
            meaning={engine.controller.isExclusive ? "True only when SwitchBoard's own access control is the only way to steer the engine." : `${warnOfController(engine.controller)} SwitchBoard's tokens guard the engine only while nothing else can reach its controller.`}
          >
            <Lamp status={statusOfController(engine.controller)}>{String(engine.controller.isExclusive)}</Lamp>
          </KvRow>
          <KvRow name="controller.exposure" exact meaning={meaningOfExposure(engine.controller.exposure)}>
            {engine.controller.exposure}
          </KvRow>
          <KvRow name="controller.transport" exact meaning={meaningOfTransport(engine.controller.transport)}>
            {engine.controller.transport}
          </KvRow>
        </Kv>
      )
    case 'version':
      return (
        <Kv>
          <KvRow name="version" exact meaning="As the engine reports it.">
            {engine.version}
          </KvRow>
        </Kv>
      )
    case 'mode':
      return (
        <Kv>
          <KvRow name="mode" exact meaning={meaningOfRoutingMode(engine.mode)}>
            {engine.mode}
          </KvRow>
        </Kv>
      )
    case 'tunnel':
      return (
        <Kv>
          <KvRow name="tunnel.enabled" exact meaning="The tunnel is the engine's virtual network device. Enabled is what the engine's own settings say, not that it holds the traffic: the signal EngineTunnel says that.">
            {String(engine.tunnel.enabled)}
          </KvRow>
          <KvRow name="tunnel.device" exact>
            <Reported value={engine.tunnel.device} />
          </KvRow>
          <KvRow name="tunnel.stack" exact>
            <Reported value={engine.tunnel.stack} />
          </KvRow>
        </Kv>
      )
    case 'inbound':
      return (
        <Kv>
          <KvRow name="inbound.proxyPort" exact meaning="The port on this Mac that a program hands traffic to when it is told to use the engine as its proxy.">
            {engine.inbound.proxyPort}
          </KvRow>
          <KvRow name="inbound.allowLan" exact meaning={engine.inbound.allowLan ? 'Other machines on the network can hand traffic to the proxy port.' : 'Only this Mac can hand traffic to the proxy port.'}>
            {engine.inbound.allowLan ? <Lamp status="attention">true</Lamp> : 'false'}
          </KvRow>
        </Kv>
      )
    case 'outboundInterface':
      return (
        <Kv>
          <KvRow name="outboundInterface" exact meaning="The interface the engine sends its own traffic out of, when it names one.">
            <Reported value={engine.outboundInterface} />
          </KvRow>
        </Kv>
      )
    case 'ipv6Enabled':
      return (
        <Kv>
          <KvRow name="ipv6Enabled" exact>
            {String(engine.ipv6Enabled)}
          </KvRow>
        </Kv>
      )
    case 'ui':
      return null
  }
}

/**
 * The engine: what it reports about itself, who besides SwitchBoard can reach its controller, and the switch
 * for its own web UI. That UI is the engine's, not SwitchBoard's: it is closed unless someone with the highest
 * permission opens it here, for a limited time, and the secret that admits a browser to it is shown once.
 */
export function EnginePage({ rest }: { rest: readonly string[] }) {
  const { api, readings, view, grant, setGrant } = useSession()
  const { engine, engineUi } = readings
  const [typed, setTyped] = useState(String(DefaultLifetimeMinutes))
  const [asked, setAsked] = useState<Asked>(null)
  const [busy, setBusy] = useState(false)
  const [outcome, setOutcome] = useState<Outcome>(null)
  const [copied, setCopied] = useState(false)

  const status = engine.data
  const ui = engineUi.data
  const open = ui?.state === 'Open'
  const facts = status === null ? [] : factsOf(status, ui)
  const ids = facts.map((fact) => fact.id as string)
  const chosen = chosenAmong(ids, rest.length === 1 ? (rest[0] ?? null) : null, facts.length === 0 ? null : mostTellingFact(facts))
  const fact = facts.find((candidate) => candidate.id === chosen) ?? null
  const list = useFollowChosen(chosen)
  const lacks = isStruck(view, 'Administer') ? 'Administer' : null
  const lifetime = lifetimeOf(typed)

  // The secret is shown once, held in memory only, and belongs to one opening. It is dropped from the screen
  // as soon as the engine UI is seen closed, or is seen open under another lifetime than the one it came with:
  // opening again replaces the secret, and an old one would admit nobody.
  const secret = open && grant !== null && grant.engineUi.expiresAt === ui.expiresAt ? grant.secret : null

  const pick = (id: string) => {
    choose('network/engine', [id])
  }

  const ask = (what: Exclude<Asked, null>) => {
    if (busy || lacks !== null || ui === null || (what === 'open') === open || (what === 'open' && lifetime === null)) {
      return
    }

    pick('ui' satisfies FactId)
    setOutcome(null)
    setAsked(what)
  }

  const after = () => {
    setBusy(false)
    setAsked(null)
    engineUi.refresh()
    readings.audit.refresh()
  }

  const openIt = () => {
    setBusy(true)
    setCopied(false)
    api
      .openEngineUi(lifetime)
      .then(
        (answer) => {
          setGrant(answer)
          setOutcome({ opened: answer.engineUi })
        },
        (error: unknown) => {
          setOutcome({ refused: error, call: OpenCall })
        },
      )
      .finally(after)
  }

  const closeIt = () => {
    setBusy(true)
    api
      .closeEngineUi()
      .then(
        (answer) => {
          setGrant(null)
          setOutcome({ closed: answer })
        },
        (error: unknown) => {
          setOutcome({ refused: error, call: CloseCall })
        },
      )
      .finally(after)
  }

  usePageKeys((action) => {
    if (action.do === 'act' && (action.action === 'engine-ui-open' || action.action === 'engine-ui-close')) {
      ask(action.action === 'engine-ui-open' ? 'open' : 'close')
      return true
    }

    return moveChosen(action, ids, chosen, pick)
  })

  const copy = () => {
    if (secret !== null) {
      void navigator.clipboard.writeText(secret).then(
        () => {
          setCopied(true)
        },
        () => {
          setCopied(false)
        },
      )
    }
  }

  const stale = staleSince(engine)

  return (
    <div className="grid gap-3.5">
      <TopRow>
        <StateLine label="The engine now">
          {status === null ? (
            <span className="text-muted">{engine.error === null ? 'asking' : 'not read'}</span>
          ) : (
            <>
              <Lamp status={statusOfController(status.controller)}>
                <span className="font-semibold">{status.version}</span>
              </Lamp>
              <span className="text-ink-2">
                routing mode <span className="text-ink">{status.mode}</span>
              </span>
              <span className="text-ink-2">
                controller <span className="text-ink">{status.controller.isExclusive ? 'exclusive' : `not exclusive, ${status.controller.exposure}`}</span>
              </span>
            </>
          )}
          {ui !== null && (
            <span className="text-ink-2">
              engine UI <span className="text-ink">{ui.state}</span>
            </span>
          )}
        </StateLine>
        {ui !== null && !open && (
          <Button hint={keyOf('engine-ui-open')} lacks={lacks} disabled={busy || asked !== null || lifetime === null} onClick={() => { ask('open') }}>
            Open the engine UI{'…'}
          </Button>
        )}
        {ui !== null && open && (
          <Button hint={keyOf('engine-ui-close')} lacks={lacks} disabled={busy || asked !== null} onClick={() => { ask('close') }}>
            Close the engine UI{'…'}
          </Button>
        )}
      </TopRow>

      <div className="grid items-start gap-3.5 lg:grid-cols-[minmax(0,1.2fr)_minmax(0,1fr)]">
        <div ref={list} className="min-w-0">
          <Panel title="Engine" sub="Who can steer it, and what it reports about itself" sources={[EngineCall, UiCall]} staleSince={stale}>
            {status === null && engine.error !== null ? (
              <Refusal error={engine.error} needs="Observe" call={EngineCall} className="m-3" />
            ) : (
              <Table label="The engine's facts">
                <thead>
                  <tr>
                    <Th>Fact</Th>
                    <Th>Value</Th>
                    <Th>
                      <span className="sr-only">More</span>
                    </Th>
                  </tr>
                </thead>
                <tbody>
                  {status === null && <EmptyRow colSpan={3}>Asking the daemon.</EmptyRow>}
                  {facts.map((entry) => (
                    <Row key={entry.id} chosen={entry.id === chosen} onChoose={() => { pick(entry.id) }}>
                      <Td className="w-44 font-sans text-[12.5px]">
                        <RowName chosen={entry.id === chosen} onChoose={() => { pick(entry.id) }}>
                          {entry.name}
                        </RowName>
                      </Td>
                      <Td className="whitespace-nowrap">{entry.status === null ? <span className="pl-[calc(1.1em+0.375rem)]">{entry.value}</span> : <Lamp status={entry.status}>{entry.value}</Lamp>}</Td>
                      <Td clip className="text-ink-2" title={entry.facts}>
                        {entry.facts}
                      </Td>
                    </Row>
                  ))}
                </tbody>
              </Table>
            )}
          </Panel>
        </div>

        <div className="min-w-0 lg:sticky lg:top-0">
          {fact === null || status === null ? (
            <Panel title="Nothing is chosen" sub="The chosen fact's detail shows here">
              <p className="px-3.5 py-3 text-[12.5px] text-ink-2">Nothing has been read of the engine yet.</p>
            </Panel>
          ) : fact.id !== 'ui' ? (
            <Panel title={fact.name} sub="As the daemon reports it" sources={[EngineCall]} staleSince={stale}>
              <FactDetail fact={fact} engine={status} />
            </Panel>
          ) : (
            <Panel title="Engine UI" sub="The engine's own web UI, not SwitchBoard's" sources={[UiCall, OpenCall, CloseCall]} staleSince={staleSince(engineUi)}>
              {ui === null ? (
                engineUi.error === null ? (
                  <p className="px-3.5 py-3 text-[12.5px] text-ink-2">Asking the daemon.</p>
                ) : (
                  <Refusal error={engineUi.error} needs="Observe" call={UiCall} className="m-3" />
                )
              ) : (
                <>
                  <Kv>
                    <KvRow name="state" exact meaning={open ? 'The gateway listens on loopback until it is closed or its time runs out.' : 'Nothing listens. This is the state at start and whenever nobody has asked for the engine UI.'}>
                      <Lamp status={open ? 'attention' : 'idle'}>{ui.state}</Lamp>
                    </KvRow>
                    {open && (
                      <>
                        <KvRow name="url" exact meaning="Where to open the engine UI in a browser.">
                          {ui.url !== null && isLocalUrl(ui.url) ? (
                            <a href={ui.url} target="_blank" rel="noreferrer noopener" className="text-accent hover:underline">
                              {ui.url}
                            </a>
                          ) : (
                            <Reported value={ui.url} />
                          )}
                        </KvRow>
                        <KvRow name="address" exact meaning="What to enter as the backend in the engine UI.">
                          <Reported value={ui.address} />
                        </KvRow>
                        <KvRow name="expiresAt" exact meaning="It closes by itself then.">
                          {ui.expiresAt === null ? <Reported value={null} /> : <Instant at={ui.expiresAt} form="whole" />}
                        </KvRow>
                      </>
                    )}
                  </Kv>

                  {secret !== null && (
                    <div className="mx-3.5 mb-3 rounded-sm border border-warn bg-warn-wash px-3 py-2">
                      <p className="text-xs text-ink-2">Secret to enter</p>
                      <p className="mt-0.5 flex flex-wrap items-center gap-x-3 gap-y-1">
                        <code className="font-mono text-sm wrap-anywhere select-all">{secret}</code>
                        <Button variant="quiet" className="px-0 py-0" onClick={copy}>
                          {copied ? 'Copied' : 'Copy'}
                        </Button>
                      </p>
                      <p className="mt-1 text-[12.5px] text-ink-2">Shown once. Whoever holds this secret can steer the engine through its own web UI until it closes.</p>
                    </div>
                  )}
                  {open && secret === null && (
                    <p className="px-3.5 pb-3 text-[12.5px] text-ink-2">The secret was shown once, to whoever opened it, and cannot be read again. Opening again replaces it.</p>
                  )}

                  {!open && asked === null && (
                    <div className="flex flex-wrap items-center gap-x-2 gap-y-1.5 px-3.5 pb-3 text-[12.5px] text-ink-2">
                      <label htmlFor="lifetime">Open for</label>
                      <input
                        id="lifetime"
                        type="number"
                        inputMode="numeric"
                        min={1}
                        max={MaxLifetimeMinutes}
                        aria-invalid={lifetime === null}
                        value={typed}
                        onChange={(event) => {
                          setTyped(event.target.value)
                        }}
                        className="w-16 rounded-sm border border-line-2 bg-page px-2 py-1 text-right font-mono text-sm text-ink focus:border-accent aria-[invalid=true]:border-crit"
                      />
                      <span>minutes, 1 to {String(MaxLifetimeMinutes)}</span>
                      <Button className="ml-auto" hint={keyOf('engine-ui-open')} lacks={lacks} disabled={busy || lifetime === null} onClick={() => { ask('open') }}>
                        Open{'…'}
                      </Button>
                    </div>
                  )}
                  {open && asked === null && (
                    <div className="flex px-3.5 pb-3">
                      <Button className="ml-auto" hint={keyOf('engine-ui-close')} lacks={lacks} disabled={busy} onClick={() => { ask('close') }}>
                        Close now{'…'}
                      </Button>
                    </div>
                  )}

                  {asked === 'open' && lifetime !== null && (
                    <div className="px-3.5 pb-3">
                      <Ask
                        what="Engine UI"
                        now={ui.state}
                        next={`Open for ${String(lifetime)} minutes`}
                        explain="The daemon answers with a secret, once. Whoever holds it can steer the engine through its own web UI until it closes: it is the engine's control, past SwitchBoard's permissions."
                        call={`${OpenCall} ${JSON.stringify({ lifetimeMinutes: lifetime })}`}
                        confirm="Open"
                        busy={busy}
                        tone="warn"
                        onConfirm={openIt}
                        onCancel={() => { setAsked(null) }}
                      />
                    </div>
                  )}
                  {asked === 'close' && (
                    <div className="px-3.5 pb-3">
                      <Ask
                        what="Engine UI"
                        now={ui.state}
                        next="Closed"
                        explain="Nothing listens afterwards, and the secret admits nobody."
                        call={`${CloseCall} {}`}
                        confirm="Close now"
                        busy={busy}
                        onConfirm={closeIt}
                        onCancel={() => { setAsked(null) }}
                      />
                    </div>
                  )}
                  {outcome !== null && 'refused' in outcome && <Refusal error={outcome.refused} needs="Administer" call={outcome.call} className="mx-3.5 mb-3" />}
                  {outcome !== null && !('refused' in outcome) && (
                    <ReadBack call={'opened' in outcome ? OpenCall : CloseCall} className="mx-3.5 mb-3 bg-page">
                      the engine UI is <span className="font-semibold">{'opened' in outcome ? outcome.opened.state : outcome.closed.state}</span>
                    </ReadBack>
                  )}

                  <Section title="Who may">
                    <p className="px-3.5 pt-0.5 pb-3 text-[12.5px] text-ink-2">
                      Reading its state takes <span className="font-mono text-sm text-ink">Observe</span>. Opening and closing take <span className="font-mono text-sm text-ink">Administer</span>, and both are in the audit trail.
                    </p>
                  </Section>
                </>
              )}
            </Panel>
          )}
        </div>
      </div>
    </div>
  )
}
