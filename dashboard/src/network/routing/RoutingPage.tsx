import { useRef, useState } from 'react'
import type { ProxyGroup } from '../../api.ts'
import { Routes } from '../../api.ts'
import { usePageKeys } from '../../frame/context.ts'
import { useSession } from '../../frame/session.ts'
import { rowIn } from '../../lib/address.ts'
import { nameOfCall } from '../../lib/calls.ts'
import { chosenAmong, edgeOf, stepFrom } from '../../lib/chosen.ts'
import { countOf, passes } from '../../lib/filter.ts'
import { keyOf } from '../../lib/keys.ts'
import { isStruck } from '../../lib/permissions.ts'
import { choose } from '../../lib/stores.ts'
import { Ask } from '../../ui/ask.tsx'
import { Button } from '../../ui/button.tsx'
import { Chip, Filter, TopRow } from '../../ui/filter.tsx'
import { Kv, KvRow, Section } from '../../ui/kv.tsx'
import { Lamp } from '../../ui/lamp.tsx'
import { moveChosen, useFollowChosen } from '../../ui/list.ts'
import { Panel } from '../../ui/panel.tsx'
import { ReadBack } from '../../ui/readback.tsx'
import { Refusal } from '../../ui/refusal.tsx'
import { EmptyRow, Row, RowName, Table, Td, Th } from '../../ui/table.tsx'
import { staleSince } from '../../useResource.ts'
import { chainOf, describeSelection, meaningOfKind, meaningOfMember, meaningOfRoutingMode, mostTellingGroup, noteOfMember, selectionBody, whyNotSelectable } from './routing.ts'

const GroupsCall = nameOfCall('GET', Routes.proxyGroups)
const EngineCall = nameOfCall('GET', Routes.engine)
const SelectCall = nameOfCall('PUT', Routes.selection)

interface Choice {
  group: string
  proxy: string
}

type Outcome = { group: string; asked: string; answer: ProxyGroup } | { group: string; refused: unknown } | null

function Tag({ children }: { children: string }) {
  return <span className="rounded-xs border border-line-2 px-1 py-0.5 font-mono text-2xs leading-none tracking-[0.06em] text-ink-2 uppercase">{children}</span>
}

/**
 * Routing: the proxy groups in the order the engine's configuration declares them, their members, the
 * selection of each, and changing it. A selection changes where traffic leaves, so it is asked for and then
 * confirmed, never one press, and the group is read back afterwards as the engine reports it.
 */
export function RoutingPage({ rest }: { rest: readonly string[] }) {
  const { api, readings, view } = useSession()
  const { groups, engine } = readings
  const field = useRef<HTMLInputElement>(null)
  const [filter, setFilter] = useState('')
  const [selectable, setSelectable] = useState(false)
  const [inMembers, setInMembers] = useState(false)
  const [cursor, setCursor] = useState<Choice | null>(null)
  const [choice, setChoice] = useState<Choice | null>(null)
  const [busy, setBusy] = useState(false)
  const [outcome, setOutcome] = useState<Outcome>(null)

  const all = groups.data ?? []
  const listed = all.filter(
    (group) => (!selectable || group.acceptsManualSelection) && passes(filter, { group: group.name, kind: group.kind, selection: describeSelection(group, all), member: group.members.join(' ') }),
  )
  const ids = listed.map((group) => group.name)
  const chosen = chosenAmong(ids, rowIn(rest, 'proxy-groups'), mostTellingGroup(listed))
  const group = listed.find((candidate) => candidate.name === chosen) ?? null
  const list = useFollowChosen(chosen)
  const lacksControl = isStruck(view, 'Control')

  // The member the keys act on: the one the cursor was moved to in this group, and otherwise the selection.
  const pointed = group === null ? null : cursor !== null && cursor.group === group.name && group.members.includes(cursor.proxy) ? cursor.proxy : (group.selected ?? group.members[0] ?? null)
  const asking = choice !== null && group !== null && choice.group === group.name ? choice : null

  const pick = (name: string) => {
    setInMembers(false)
    choose('network/routing', ['proxy-groups', name])
  }

  /** Whether a member can be asked for now, and why not when it cannot. */
  const refusalOf = (of: ProxyGroup, member: string): string | null => {
    if (!of.acceptsManualSelection) {
      return whyNotSelectable(of)
    }

    return member === of.selected ? `${member} is the selection already.` : null
  }

  const ask = (of: ProxyGroup, member: string) => {
    setCursor({ group: of.name, proxy: member })
    if (busy || lacksControl || refusalOf(of, member) !== null) {
      return
    }

    setOutcome(null)
    setChoice({ group: of.name, proxy: member })
  }

  const confirm = (chosenOne: Choice) => {
    setBusy(true)
    api
      .selectProxy(chosenOne.group, chosenOne.proxy)
      .then(
        (answer) => {
          // The answer is the group as the engine reports it afterwards: it is what is shown as read back.
          setOutcome({ group: chosenOne.group, asked: chosenOne.proxy, answer })
        },
        (error: unknown) => {
          setOutcome({ group: chosenOne.group, refused: error })
        },
      )
      .finally(() => {
        setBusy(false)
        setChoice(null)
        groups.refresh()
        readings.audit.refresh()
      })
  }

  usePageKeys((action) => {
    if (action.do === 'filter') {
      field.current?.focus()
      return true
    }

    if (action.do === 'act' && action.action === 'select') {
      // A group the engine chooses in has nothing to ask for, and says so in its detail.
      if (group !== null && pointed !== null && group.acceptsManualSelection) {
        setInMembers(true)
        ask(group, pointed)
      }

      return true
    }

    if (inMembers && group !== null) {
      if (action.do === 'out') {
        setInMembers(false)
        return true
      }

      if (action.do === 'into' && pointed !== null) {
        ask(group, pointed)
        return true
      }

      if (action.do === 'move' || action.do === 'edge') {
        const next = action.do === 'move' ? stepFrom(group.members, pointed, action.by) : edgeOf(group.members, action.to)
        if (next !== null) {
          setCursor({ group: group.name, proxy: next })
        }

        return true
      }

      return false
    }

    if (action.do === 'into' && group !== null && group.members.length > 0) {
      setInMembers(true)
      return true
    }

    return moveChosen(action, ids, chosen, pick)
  })

  const stale = staleSince(groups)
  const mode = engine.data?.mode ?? null
  const shown = outcome !== null && group !== null && outcome.group === group.name ? outcome : null
  const whyNot = group === null || pointed === null ? null : refusalOf(group, pointed)

  return (
    <div className="grid gap-3.5">
      <TopRow>
        <Filter field={field} value={filter} onChange={setFilter} label="Filter the proxy groups" hint="filter: a group, a kind, a member, selection:DIRECT …" />
        <Chip
          count={countOf(selectable ? all.length : listed.length, all.length)}
          on={!selectable}
          onPress={() => {
            setSelectable(false)
          }}
        >
          proxy groups
        </Chip>
        <Chip
          count={all.filter((candidate) => candidate.acceptsManualSelection).length}
          on={selectable}
          onPress={() => {
            setSelectable(true)
          }}
        >
          take a selection
        </Chip>
      </TopRow>

      <div className="grid items-start gap-3.5 lg:grid-cols-[minmax(0,1.2fr)_minmax(0,1fr)]">
        <div ref={list} className="min-w-0">
          <Panel
            title="Proxy groups"
            sub="In the order the engine's configuration declares them"
            sources={[GroupsCall, EngineCall]}
            staleSince={stale}
            right={
              mode === null ? undefined : (
                <span title={meaningOfRoutingMode(mode)}>
                  routing mode <span className="font-mono text-sm text-ink">{mode}</span>
                </span>
              )
            }
          >
            {groups.data === null && groups.error !== null ? (
              <Refusal error={groups.error} needs="Observe" call={GroupsCall} className="m-3" />
            ) : (
              <Table label="Proxy groups">
                <thead>
                  <tr>
                    <Th>Proxy group</Th>
                    <Th>Kind</Th>
                    <Th>Selection</Th>
                    <Th align="right">Members</Th>
                  </tr>
                </thead>
                <tbody>
                  {groups.data === null && <EmptyRow colSpan={4}>Asking the daemon.</EmptyRow>}
                  {groups.data !== null && all.length === 0 && <EmptyRow colSpan={4}>The engine&apos;s configuration declares no proxy group.</EmptyRow>}
                  {all.length > 0 && listed.length === 0 && <EmptyRow colSpan={4}>No proxy group passes the filter. Escape empties it.</EmptyRow>}
                  {listed.map((entry) => (
                    <Row
                      key={entry.name}
                      chosen={entry.name === chosen}
                      onChoose={() => {
                        pick(entry.name)
                      }}
                    >
                      <Td>
                        <RowName
                          chosen={entry.name === chosen}
                          onChoose={() => {
                            pick(entry.name)
                          }}
                        >
                          {entry.name}
                        </RowName>
                      </Td>
                      <Td className="text-ink-2">{entry.kind}</Td>
                      <Td clip title={describeSelection(entry, all)}>
                        {entry.selected === null ? <Lamp status="unknown">none</Lamp> : describeSelection(entry, all)}
                      </Td>
                      <Td align="right" className="text-ink-2">
                        {entry.members.length}
                      </Td>
                    </Row>
                  ))}
                </tbody>
              </Table>
            )}
          </Panel>
        </div>

        <div className="min-w-0 lg:sticky lg:top-0">
          {group === null ? (
            <Panel title="No proxy group is chosen" sub="The chosen group's members show here">
              <p className="px-3.5 py-3 text-[12.5px] text-ink-2">{groups.data === null ? 'Nothing has been read yet.' : 'There is no proxy group to show.'}</p>
            </Panel>
          ) : (
            <Panel
              title={<span className="font-mono text-[12.5px] font-bold">{group.name}</span>}
              sub={`${group.kind} · ${String(group.members.length)} members`}
              sources={[GroupsCall, SelectCall]}
              staleSince={stale}
              right={
                <Button
                  hint={keyOf('select')}
                  lacks={lacksControl ? 'Control' : null}
                  disabled={busy || asking !== null || pointed === null || whyNot !== null}
                  title={whyNot ?? undefined}
                  onClick={() => {
                    if (pointed !== null) {
                      setInMembers(true)
                      ask(group, pointed)
                    }
                  }}
                >
                  Select{'…'}
                </Button>
              }
            >
              <Kv>
                <KvRow name="kind" exact meaning={meaningOfKind(group.kind)}>
                  {group.kind}
                </KvRow>
                <KvRow name="selected" exact meaning={chainOf(group, all).length > 1 ? `It ends at ${chainOf(group, all).at(-1) ?? ''}, through ${String(chainOf(group, all).length - 1)} more proxy group${chainOf(group, all).length > 2 ? 's' : ''}.` : undefined}>
                  {group.selected === null ? <Lamp status="unknown">none</Lamp> : describeSelection(group, all)}
                </KvRow>
                <KvRow name="acceptsManualSelection" exact meaning={whyNotSelectable(group) ?? undefined}>
                  {String(group.acceptsManualSelection)}
                </KvRow>
              </Kv>

              {asking !== null && (
                <div className="px-3.5 pb-3">
                  <Ask
                    what={`Selection of ${group.name}`}
                    now={group.selected ?? 'none'}
                    next={asking.proxy}
                    explain="It changes where the traffic of this proxy group leaves. The group is read back afterwards as the engine reports it."
                    call={`${SelectCall.replace('{groupName}', encodeURIComponent(group.name))} ${selectionBody(asking.proxy)}`}
                    confirm="Switch"
                    busy={busy}
                    onConfirm={() => {
                      confirm(asking)
                    }}
                    onCancel={() => {
                      setChoice(null)
                    }}
                  />
                </div>
              )}
              {shown !== null && 'refused' in shown && <Refusal error={shown.refused} needs="Control" call={SelectCall} className="mx-3.5 mb-3" />}
              {shown !== null && 'answer' in shown && (
                <ReadBack call={SelectCall} status={shown.answer.selected === shown.asked ? 'up' : 'attention'} className="mx-3.5 mb-3 bg-page">
                  {shown.answer.name} selects <span className="font-semibold">{shown.answer.selected ?? 'none'}</span>
                  {shown.answer.selected !== shown.asked && <span className="text-ink-2"> {'·'} not the {shown.asked} that was asked for</span>}
                </ReadBack>
              )}

              <Section title="Members, in the group's own order" aside={!group.acceptsManualSelection ? 'the engine chooses' : inMembers ? '↑ ↓ move · ⏎ asks · ← back' : '→ into the members'}>
                <Table label={`Members of ${group.name}`}>
                  <thead>
                    <tr>
                      <Th>Member</Th>
                      <Th>Is</Th>
                      <Th align="right">
                        <span className="sr-only">State</span>
                      </Th>
                    </tr>
                  </thead>
                  <tbody>
                    {group.members.length === 0 && <EmptyRow colSpan={3}>This proxy group has no member.</EmptyRow>}
                    {group.members.map((member) => {
                      const note = noteOfMember(member, all)
                      const isSelected = member === group.selected
                      const reason = lacksControl ? 'This session lacks Control.' : refusalOf(group, member)
                      return (
                        <Row
                          key={member}
                          chosen={inMembers && member === pointed}
                          onChoose={() => {
                            setInMembers(true)
                            ask(group, member)
                          }}
                        >
                          <Td className="whitespace-nowrap">
                            <button
                              type="button"
                              aria-pressed={isSelected}
                              aria-disabled={reason !== null}
                              title={reason ?? `Ask to select ${member}`}
                              onClick={(event) => {
                                event.stopPropagation()
                                setInMembers(true)
                                ask(group, member)
                              }}
                              className={isSelected ? 'text-left font-semibold' : 'text-left'}
                            >
                              {member}
                            </button>
                          </Td>
                          <Td clip className="font-sans text-[12.5px] text-ink-2" title={note === null ? undefined : meaningOfMember(note)}>
                            {note ?? ''}
                          </Td>
                          <Td align="right">
                            {asking?.proxy === member ? <Tag>asked</Tag> : isSelected ? <Tag>selected</Tag> : null}
                          </Td>
                        </Row>
                      )
                    })}
                  </tbody>
                </Table>
              </Section>
            </Panel>
          )}
        </div>
      </div>
    </div>
  )
}
