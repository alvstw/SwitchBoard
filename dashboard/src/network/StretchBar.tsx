import { cx } from '../lib/cx.ts'
import type { Status } from '../lib/status.ts'
import { Hops, coverageOf } from './signals.ts'

const Fills: Record<Status, string> = {
  up: 'fill-good',
  attention: 'fill-warn',
  down: 'fill-crit',
  idle: 'fill-muted',
  notAsked: 'fill-line-2',
  unknown: 'fill-muted',
}

const Cell = 22
const Height = 12
const Width = Cell * Hops.length

/** The runs of hops a probe exercises, as [first, last] pairs of positions on the path. */
function runs(positions: readonly number[]): [number, number][] {
  const found: [number, number][] = []
  for (const position of [...positions].sort((a, b) => a - b)) {
    const last = found.at(-1)
    if (last !== undefined && last[1] === position - 1) {
      last[1] = position
    } else {
      found.push([position, position])
    }
  }

  return found
}

/**
 * The stretch of the path a probe exercises, as a thin bar on the one scale every signal shares: programs at
 * the left, the Internet at the right. A long bar that is down over a short one that is up puts the fault in
 * the part only the long one covers. Hops a request passes by without using are a dotted line.
 *
 * Its geometry is written in SVG attributes, and its colour is the signal's status, which the row also says in
 * a shape and a word.
 */
export function StretchBar({ probe, status, className }: { probe: string; status: Status; className?: string | undefined }) {
  const { covers, passes } = coverageOf(probe)
  const covered = runs(covers.map((hop) => Hops.indexOf(hop)))
  const passed = runs(passes.map((hop) => Hops.indexOf(hop)))
  const said = covers.length === 0 ? 'no stretch of the path' : `${covers.join(', ')}${passes.length > 0 ? `, passing by ${passes.join(', ')}` : ''}`

  return (
    <svg role="img" aria-label={`Covers ${said}`} width={Width} height={Height} viewBox={`0 0 ${String(Width)} ${String(Height)}`} className={cx('inline-block align-[-1px]', className)}>
      <line x1={0} y1={Height / 2} x2={Width} y2={Height / 2} className="stroke-line" strokeWidth={1} />
      {passed.map(([first, last]) => (
        <line
          key={`pass-${String(first)}`}
          x1={first * Cell + 2}
          y1={Height / 2}
          x2={(last + 1) * Cell - 2}
          y2={Height / 2}
          className="stroke-muted"
          strokeWidth={1.5}
          strokeDasharray="1.5 3"
          strokeLinecap="round"
        />
      ))}
      {covered.map(([first, last]) => (
        <rect key={`run-${String(first)}`} x={first * Cell + 1} y={Height / 2 - 2} width={(last - first + 1) * Cell - 2} height={4} rx={2} className={Fills[status]} />
      ))}
    </svg>
  )
}

/** The same scale with its hops named, for the detail of a signal: which hop is which on every bar. */
export function StretchScale({ probe, status }: { probe: string; status: Status }) {
  const { covers, passes } = coverageOf(probe)

  return (
    <ol aria-label="The path a program's traffic takes, and the part this probe exercises" className="grid grid-cols-6 gap-px px-3.5 pt-3 pb-1 font-sans text-2xs">
      {Hops.map((hop) => {
        const covered = covers.includes(hop)
        const passed = passes.includes(hop)
        return (
          <li key={hop} className="min-w-0">
            <svg aria-hidden="true" width="100%" height={8} viewBox="0 0 100 8" preserveAspectRatio="none" className="block">
              <line x1={0} y1={4} x2={100} y2={4} className="stroke-line" strokeWidth={1} vectorEffect="non-scaling-stroke" />
              {passed && <line x1={0} y1={4} x2={100} y2={4} className="stroke-muted" strokeWidth={1.5} strokeDasharray="1.5 3" vectorEffect="non-scaling-stroke" />}
              {covered && <rect x={0} y={2} width={100} height={4} className={Fills[status]} />}
            </svg>
            <span className={cx('mt-1 block truncate', covered ? 'text-ink' : 'text-muted')}>
              {hop}
              {passed && <span className="sr-only"> (passed by)</span>}
              {covered && <span className="sr-only"> (exercised)</span>}
            </span>
          </li>
        )
      })}
    </ol>
  )
}
