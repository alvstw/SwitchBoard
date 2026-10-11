import type { FeatureLine } from '../home/features.ts'
import type { PageId } from '../lib/address.ts'
import { formatAddress, pageOf, titleOfOwner } from '../lib/address.ts'
import { cx } from '../lib/cx.ts'
import { Lamp } from '../ui/lamp.tsx'

/**
 * The bar at the top of every page: where this is, and one lamp for each feature that exists. A lamp is the
 * feature's line on home cut down to its status and its state; it opens the feature's page.
 */
export function Bar({ page, lines }: { page: PageId | null; lines: readonly FeatureLine[] }) {
  const here = page === null ? null : pageOf(page)

  return (
    <header className="flex flex-wrap items-stretch border-b border-line bg-surface">
      <a href={formatAddress('home')} className="flex shrink-0 items-center px-3 py-2.5 text-md leading-none font-semibold md:w-52 md:px-[18px]">
        SwitchBoard
      </a>
      <p className="flex min-w-0 flex-1 basis-40 items-center gap-1.5 px-3 py-2.5 text-[12.5px] text-muted md:px-5" aria-label="This page">
        {here === null ? (
          <span className="text-ink">No page</span>
        ) : (
          <>
            {here.owner !== null && (
              <>
                <span>{titleOfOwner(here.owner)}</span>
                <span aria-hidden="true">/</span>
              </>
            )}
            <span className="truncate font-semibold text-ink">{here.title}</span>
          </>
        )}
      </p>
      <nav aria-label="Features, by their state" className="flex w-full min-w-0 overflow-x-auto border-t border-line md:w-auto md:border-t-0">
        {lines.map((line) => (
          <a
            key={line.page}
            href={formatAddress(line.page)}
            className={cx(
              'flex shrink-0 items-center gap-1.5 border-l border-line px-3.5 py-2 text-[12.5px] whitespace-nowrap text-ink-2 first:border-l-0 hover:bg-raised md:py-2.5 md:first:border-l',
              line.stale && 'opacity-60',
            )}
          >
            <Lamp status={line.status}>
              <span>{pageOf(line.page).title.toLowerCase()}</span> <span className="font-mono text-sm text-ink">{line.state}</span>
            </Lamp>
          </a>
        ))}
      </nav>
    </header>
  )
}
