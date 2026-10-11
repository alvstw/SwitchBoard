import type { ReactNode } from 'react'
import { freshnessOf } from '../lib/calls.ts'
import { formatAddress } from '../lib/address.ts'
import { cx } from '../lib/cx.ts'
import type { Status } from '../lib/status.ts'
import { clockAt, offsetOfThisMac, utcInstant } from '../lib/time.ts'
import { statusOfController, warnOfController } from '../network/engine/engine.ts'
import { Lamp } from '../ui/lamp.tsx'
import { useCalls } from './context.ts'
import { RefreshEvery, useSession } from './session.ts'

function Alert({ status, what, children }: { status: Status; what: string; children: ReactNode }) {
  return (
    <div role="alert" className={cx('flex flex-wrap items-baseline gap-x-3 gap-y-0.5 border-b px-[18px] py-2 text-[12.5px]', status === 'down' ? 'border-crit bg-crit-wash' : 'border-warn bg-warn-wash')}>
      <Lamp status={status}>
        <span className="font-semibold">{what}</span>
      </Lamp>
      <span className="min-w-0 text-ink-2">{children}</span>
    </div>
  )
}

/**
 * What needs a person, under the bar on every page for as long as it lasts. Each is worked out from what was
 * just read and goes when its cause goes: nothing is stored. There are two today: the daemon not answering,
 * and the engine's controller within reach of anything on this Mac.
 */
export function Alerts() {
  const { readings } = useSession()
  const { silentSince } = freshnessOf(useCalls())
  const controller = readings.engine.data?.controller ?? null
  const warning = controller === null ? '' : warnOfController(controller)

  if (silentSince === null && warning === '') {
    return null
  }

  return (
    <div>
      {silentSince !== null && (
        <Alert status="attention" what="The daemon does not answer">
          Nothing has answered since <span className="font-mono text-sm text-ink">{utcInstant(silentSince)}</span> ({clockAt(silentSince, offsetOfThisMac(silentSince))} on this Mac). Every page keeps what it last read, dimmed, and asks
          again every {String(RefreshEvery / 1000)} s.
        </Alert>
      )}
      {controller !== null && warning !== '' && (
        <Alert status={statusOfController(controller)} what="The controller is not exclusive">
          {warning}{' '}
          <a href={formatAddress('network/engine', ['controller'])} className="text-accent hover:underline">
            engine {'→'}
          </a>
        </Alert>
      )}
    </div>
  )
}
