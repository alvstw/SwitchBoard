import { Fragment } from 'react'
import type { Permission } from '../api.ts'
import type { Owner, PageId } from '../lib/address.ts'
import { Modules, Pages, formatAddress, titleOfOwner } from '../lib/address.ts'
import { cx } from '../lib/cx.ts'
import type { Grant, SessionView } from '../lib/permissions.ts'
import { Permissions, shortId } from '../lib/permissions.ts'

const GrantWords: Record<Grant, string> = { granted: 'held', lacking: 'lacking', unknown: 'not known yet' }

/** A permission as a small tag: held, struck through when the session lacks it, and dashed while not known. */
export function PermissionTag({ permission, grant }: { permission: Permission; grant: Grant }) {
  return (
    <span
      title={`${permission}: ${GrantWords[grant]}`}
      aria-label={`${permission}: ${GrantWords[grant]}`}
      className={cx(
        'inline-block rounded-xs border px-1 py-0.5 font-mono text-2xs leading-none',
        grant === 'granted' && 'border-line-2 text-ink',
        grant === 'lacking' && 'border-dashed border-line-2 text-muted line-through',
        grant === 'unknown' && 'border-dashed border-line-2 text-ink-2',
      )}
    >
      {permission}
      {grant === 'unknown' && '?'}
    </span>
  )
}

function Entry({ id, title, hint, on, sub }: { id: PageId; title: string; hint: string; on: boolean; sub: boolean }) {
  return (
    <a
      href={formatAddress(id)}
      aria-current={on ? 'page' : undefined}
      className={cx(
        'flex items-center gap-2 py-[5px] pr-[18px] whitespace-nowrap',
        sub ? 'pl-8' : 'pl-[18px]',
        on ? 'bg-raised font-semibold text-ink shadow-[inset_2px_0_0_var(--ink)]' : 'text-ink-2 hover:bg-raised/60 hover:text-ink',
      )}
    >
      <span className="min-w-0 flex-1 truncate">{title}</span>
      <kbd className="font-mono text-2xs font-normal text-muted">{hint}</kbd>
    </a>
  )
}

function Heading({ children }: { children: string }) {
  return <h2 className="mt-4 mb-1 px-[18px] font-mono text-2xs leading-none font-medium tracking-[0.12em] text-muted">{children}</h2>
}

/**
 * The rail: the system's own tree. Modules and then their features, then the platform every module stands on.
 * Whoever has read the source tree or the API has already seen this map.
 */
export function Rail({ page, view }: { page: PageId | null; view: SessionView }) {
  const owned = (owner: Owner) => Pages.filter((candidate) => candidate.owner === owner)
  const home = Pages.filter((candidate) => candidate.owner === null)

  return (
    <nav aria-label="Pages" className="hidden w-52 shrink-0 flex-col overflow-y-auto border-r border-line bg-surface pt-3.5 md:flex">
      {home.map((entry) => (
        <Entry key={entry.id} id={entry.id} title={entry.title} hint={entry.key} on={page === entry.id} sub={false} />
      ))}
      <Heading>MODULES</Heading>
      {Modules.map((owner) => (
        <Fragment key={owner}>
          <div className="px-[18px] py-[5px] text-ink">{titleOfOwner(owner)}</div>
          {owned(owner).map((entry) => (
            <Entry key={entry.id} id={entry.id} title={entry.title} hint={entry.key} on={page === entry.id} sub />
          ))}
        </Fragment>
      ))}
      <Heading>PLATFORM</Heading>
      {owned('platform').map((entry) => (
        <Entry key={entry.id} id={entry.id} title={entry.title} hint={entry.key} on={page === entry.id} sub={false} />
      ))}
      <a href={formatAddress('platform/access')} className="mt-auto block border-t border-line px-[18px] pt-3 pb-3.5 text-sm leading-[1.6] text-muted hover:bg-raised/60">
        <span className="block">This session</span>
        <span className="block truncate font-mono text-ink" title={view.tokenId ?? undefined}>
          {view.name ?? (view.tokenId === null ? 'token id not read' : shortId(view.tokenId))}
        </span>
        <span className="mt-1 flex flex-wrap gap-1">
          {Permissions.map((permission) => (
            <PermissionTag key={permission} permission={permission} grant={view.holds[permission].grant} />
          ))}
        </span>
      </a>
    </nav>
  )
}

/** The same pages in one line, for a screen too narrow for the rail. */
export function NarrowNav({ page }: { page: PageId | null }) {
  return (
    <nav aria-label="Pages" className="flex shrink-0 overflow-x-auto border-b border-line bg-surface md:hidden">
      {Pages.map((entry) => (
        <a
          key={entry.id}
          href={formatAddress(entry.id)}
          aria-current={page === entry.id ? 'page' : undefined}
          className={cx(
            'flex shrink-0 items-baseline gap-1.5 px-3 py-2 text-[12.5px] whitespace-nowrap',
            page === entry.id ? 'font-semibold text-ink shadow-[inset_0_-2px_0_var(--ink)]' : 'text-ink-2',
          )}
        >
          <kbd className="font-mono text-2xs font-normal text-muted">{entry.key}</kbd>
          {entry.title}
        </a>
      ))}
    </nav>
  )
}
