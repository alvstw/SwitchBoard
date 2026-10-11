import { useState } from 'react'
import type { Permission } from '../../api.ts'
import { Routes } from '../../api.ts'
import { useCalls, usePageKeys } from '../../frame/context.ts'
import { PermissionTag } from '../../frame/Rail.tsx'
import { useSession } from '../../frame/session.ts'
import { formatAddress, pageOf } from '../../lib/address.ts'
import { nameOfCall } from '../../lib/calls.ts'
import { chosenAmong } from '../../lib/chosen.ts'
import { keyOf } from '../../lib/keys.ts'
import { Demands, Permissions, whatItAllows } from '../../lib/permissions.ts'
import { choose } from '../../lib/stores.ts'
import { Ask } from '../../ui/ask.tsx'
import { Button } from '../../ui/button.tsx'
import { StateLine, TopRow } from '../../ui/filter.tsx'
import { Instant } from '../../ui/instant.tsx'
import { Kv, KvRow, Section } from '../../ui/kv.tsx'
import { Lamp } from '../../ui/lamp.tsx'
import { moveChosen, useFollowChosen } from '../../ui/list.ts'
import { Panel } from '../../ui/panel.tsx'
import { Row, RowName, Table, Td, Th } from '../../ui/table.tsx'
import type { AccessRow } from './access.ts'
import { rowsOf, statusOfGrant, wordOfGrant } from './access.ts'

const SessionCall = nameOfCall('GET', Routes.session)

function isPermission(id: string): id is Permission {
  return (Permissions as readonly string[]).includes(id)
}

/**
 * Access: this session. What can be known of the token today, where each thing is known from, what the session
 * may do with it, and forgetting it. The token's secret part is never shown.
 */
export function AccessPage({ rest }: { rest: readonly string[] }) {
  const { view, forget, readings } = useSession()
  const calls = useCalls()
  const [asked, setAsked] = useState(false)

  const rows = rowsOf(view)
  const ids = rows.map((row) => row.id as string)
  const lacking = Permissions.find((permission) => view.holds[permission].grant === 'lacking') ?? null
  const chosen = chosenAmong(ids, rest.length === 1 ? (rest[0] ?? null) : null, lacking ?? 'Observe')
  const row = rows.find((candidate) => candidate.id === chosen) ?? null
  const list = useFollowChosen(chosen)
  const route = calls.get(SessionCall)
  const noRoute = readings.session.data !== null && readings.session.data.session === null

  const pick = (id: string) => {
    choose('platform/access', [id])
  }

  usePageKeys((action) => {
    if (action.do === 'act' && action.action === 'forget-token') {
      setAsked(true)
      return true
    }

    return moveChosen(action, ids, chosen, pick)
  })

  const value = (entry: AccessRow) => {
    if ((entry.id === 'issuedAt' || entry.id === 'expiresAt') && (entry.id === 'issuedAt' ? view.issuedAt : view.expiresAt) !== null) {
      return <Instant at={entry.value} form="whole" />
    }

    return entry.status === null ? <span className="pl-[calc(1.1em+0.375rem)]">{entry.value}</span> : <Lamp status={entry.status}>{entry.value}</Lamp>
  }

  return (
    <div className="grid gap-3.5">
      <TopRow>
        <StateLine label="This session">
          <Lamp status={view.confirmed ? 'up' : 'unknown'}>
            <span className="font-semibold">{view.confirmed ? 'accepted' : 'not confirmed'}</span>
          </Lamp>
          <span className="text-ink-2">
            token <span className="wrap-anywhere text-ink">{view.tokenId ?? 'id not read'}</span>
          </span>
          <span className="text-ink-2">{view.knownFrom === 'session' ? 'described by the daemon' : 'permissions known from the calls made so far'}</span>
        </StateLine>
        <Button
          hint={keyOf('forget-token')}
          disabled={asked}
          onClick={() => {
            setAsked(true)
          }}
        >
          Forget token{'…'}
        </Button>
      </TopRow>

      {asked && (
        <Ask
          what="This session"
          now="the token is kept for this tab"
          next="forgotten"
          explain="The page returns to the token gate. Nothing is sent to the daemon: the token itself stays valid until an administrator revokes it, with the command below."
          command={view.tokenId === null ? undefined : `switchboard platform access token revoke ${view.tokenId}`}
          confirm="Forget token"
          busy={false}
          onConfirm={forget}
          onCancel={() => {
            setAsked(false)
          }}
        />
      )}

      <div className="grid items-start gap-3.5 lg:grid-cols-[minmax(0,1.2fr)_minmax(0,1fr)]">
        <div ref={list} className="min-w-0">
          <Panel title="This session" sub="What can be known of the token today" sources={[SessionCall]}>
            <Table label="This session">
              <thead>
                <tr>
                  <Th>What</Th>
                  <Th>Value</Th>
                  <Th className="hidden sm:table-cell">Known from</Th>
                </tr>
              </thead>
              <tbody>
                {rows.map((entry) => (
                  <Row key={entry.id} chosen={entry.id === chosen} onChoose={() => { pick(entry.id) }}>
                    <Td className={isPermission(entry.id) ? 'w-36' : 'w-36 font-sans text-[12.5px]'}>
                      <RowName chosen={entry.id === chosen} onChoose={() => { pick(entry.id) }}>
                        {entry.name}
                      </RowName>
                    </Td>
                    <Td className="max-sm:wrap-anywhere sm:whitespace-nowrap">{value(entry)}</Td>
                    <Td clip className="hidden font-sans text-[12.5px] text-ink-2 sm:table-cell" title={entry.from}>
                      {entry.from}
                    </Td>
                  </Row>
                ))}
              </tbody>
            </Table>
            {noRoute && (
              <p className="border-t border-line px-3.5 py-2.5 text-[12.5px] text-ink-2">
                <span className="font-mono text-sm text-ink">{SessionCall}</span> answered <span className="font-mono text-sm text-ink">{route?.status ?? 404}</span>: this daemon has no route that describes a session. A
                permission is known here from how the daemon answered a call that needs it, and one that no read needs is not known until a change is tried.
              </p>
            )}
          </Panel>
        </div>

        <div className="min-w-0 lg:sticky lg:top-0">
          {row !== null && isPermission(row.id) && (
            <Panel title={<span className="font-mono text-[12.5px] font-bold">{row.id}</span>} sub="Permission" sources={[SessionCall]}>
              <Kv>
                <KvRow name="Allows">
                  <span className="font-sans text-[12.5px]">{whatItAllows(row.id)}</span>
                </KvRow>
                <KvRow name="This session" meaning={view.holds[row.id].evidence}>
                  <Lamp status={statusOfGrant(view.holds[row.id].grant)}>{wordOfGrant(view.holds[row.id].grant)}</Lamp>
                </KvRow>
              </Kv>
              <Section title="Calls that need it, from this dashboard" aside={view.holds[row.id].grant === 'lacking' ? 'struck through: this session lacks it' : undefined}>
                <Table label={`Calls that need ${row.id}`}>
                  <tbody>
                    {Demands.filter((demand) => demand.needs === row.id).map((demand) => (
                      <Row key={nameOfCall(demand.method, demand.route)}>
                        <Td>
                          <span className={view.holds[demand.needs].grant === 'lacking' ? 'block wrap-anywhere text-muted line-through' : 'block wrap-anywhere'}>{nameOfCall(demand.method, demand.route)}</span>
                          <span className="block font-sans text-xs text-ink-2">{demand.does}</span>
                        </Td>
                        <Td align="right" className="align-top">
                          <a href={formatAddress(demand.page)} className="font-sans text-[12.5px] text-accent hover:underline">
                            {pageOf(demand.page).title}
                          </a>
                        </Td>
                      </Row>
                    ))}
                  </tbody>
                </Table>
              </Section>
            </Panel>
          )}
          {row !== null && row.id === 'token' && (
            <Panel title="Token id" sub="The part of the token that is not a secret">
              <Kv>
                <KvRow name="id" exact meaning="The 32 hexadecimal characters between the two underscores. The audit trail names a token by this id.">
                  <span className="wrap-anywhere select-all">{view.tokenId ?? 'not read'}</span>
                </KvRow>
                <KvRow name="Shape">sb_&lt;32 hex id&gt;_&lt;secret&gt;</KvRow>
                <KvRow name="Secret" meaning="It is sent in the Authorization header of every call, kept for this tab only, and shown nowhere: not here, not in a raw view, not in an address.">
                  <span className="text-muted">never shown</span>
                </KvRow>
                <KvRow name="Permissions">
                  <span className="flex flex-wrap gap-1">
                    {Permissions.map((permission) => (
                      <PermissionTag key={permission} permission={permission} grant={view.holds[permission].grant} />
                    ))}
                    {view.others.map((other) => (
                      <span key={other} className="rounded-xs border border-line-2 px-1 py-0.5 font-mono text-2xs leading-none">
                        {other}
                      </span>
                    ))}
                  </span>
                </KvRow>
              </Kv>
              <Section title="To revoke it">
                <p className="px-3.5 pt-0.5 pb-3 text-[12.5px] text-ink-2">
                  An administrator runs <span className="font-mono text-sm wrap-anywhere text-ink select-all">switchboard platform access token revoke {view.tokenId ?? '<id>'}</span>. It stops working at once, and this session ends with the next call.
                </p>
              </Section>
            </Panel>
          )}
          {row !== null && !isPermission(row.id) && row.id !== 'token' && (
            <Panel title={row.name} sub="This session" sources={row.id === 'kept' ? [] : [SessionCall]}>
              <Kv>
                <KvRow name={row.name} meaning={row.from}>
                  {value(row)}
                </KvRow>
              </Kv>
              {row.id === 'kept' && (
                <p className="px-3.5 pb-3 text-[12.5px] text-ink-2">
                  The token is in this tab&apos;s session storage and nowhere else: no cookie, no address, nothing that outlives the tab. Forgetting it removes it at once.
                </p>
              )}
            </Panel>
          )}
        </div>
      </div>
    </div>
  )
}
