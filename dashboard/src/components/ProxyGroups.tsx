import { useState } from 'react'
import type { ProxyGroup, SwitchBoardApi } from '../api.ts'
import { describeFailure } from '../api.ts'
import type { Resource } from '../useResource.ts'

interface Choice {
  group: string
  proxy: string
}

export function ProxyGroups({ api, groups, onChanged }: { api: SwitchBoardApi; groups: Resource<ProxyGroup[]>; onChanged: () => void }) {
  // A selection changes where traffic leaves, so it is asked for and then confirmed: never one click.
  const [choice, setChoice] = useState<Choice | null>(null)
  const [busy, setBusy] = useState(false)
  const [failure, setFailure] = useState<string | null>(null)

  const confirm = (chosen: Choice) => {
    setBusy(true)
    setFailure(null)
    api
      .selectProxy(chosen.group, chosen.proxy)
      .then(
        () => {
          setChoice(null)
        },
        (error: unknown) => {
          setFailure(describeFailure(error, 'Control'))
        },
      )
      .finally(() => {
        setBusy(false)
        onChanged()
      })
  }

  return (
    <section>
      <h2>Proxy groups</h2>
      {groups.error !== null && <p className="failure">{describeFailure(groups.error, 'Observe')}</p>}
      {failure !== null && <p className="failure">{failure}</p>}
      {groups.data?.map((group) => (
        <article key={group.name} className="group">
          <h3>
            {group.name} <span className="kind">{group.kind}</span>
          </h3>
          {!group.acceptsManualSelection && <p className="hint">The engine chooses in this group. Currently: {group.selected ?? 'nothing'}.</p>}
          <ul className="members">
            {group.members.map((member) => (
              <li key={member}>
                <button
                  type="button"
                  className={member === group.selected ? 'member selected' : 'member'}
                  aria-pressed={member === group.selected}
                  disabled={!group.acceptsManualSelection || busy || member === group.selected}
                  onClick={() => {
                    setFailure(null)
                    setChoice({ group: group.name, proxy: member })
                  }}
                >
                  {member}
                </button>
              </li>
            ))}
          </ul>
          {choice?.group === group.name && (
            <p className="confirm" role="alertdialog" aria-label="Confirm the selection">
              Send {group.name} through {choice.proxy}?{' '}
              <button
                type="button"
                disabled={busy}
                onClick={() => {
                  confirm(choice)
                }}
              >
                Switch
              </button>{' '}
              <button
                type="button"
                className="quiet"
                disabled={busy}
                onClick={() => {
                  setChoice(null)
                }}
              >
                Cancel
              </button>
            </p>
          )}
        </article>
      ))}
    </section>
  )
}
