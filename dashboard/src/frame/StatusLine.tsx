import { freshnessOf } from '../lib/calls.ts'
import { nextTheme } from '../lib/theme.ts'
import { setTheme } from '../lib/stores.ts'
import { clockAt, offsetOfThisMac, utcClock } from '../lib/time.ts'
import { Kbd } from '../ui/kbd.tsx'
import { Lamp } from '../ui/lamp.tsx'
import { useCalls, useNow, useThemeChoice } from './context.ts'
import { RefreshEvery } from './session.ts'

function Hint({ keys, children, onPress }: { keys: string; children: string; onPress: () => void }) {
  return (
    <button type="button" onClick={onPress} className="flex shrink-0 items-center gap-1.5 text-ink-2 hover:text-ink">
      <Kbd>{keys}</Kbd>
      <span>{children}</span>
    </button>
  )
}

interface StatusLineProps {
  onKeys: () => void
  onSources: () => void
  onAskAgain: () => void
}

/**
 * The slim line at the bottom of every page: the keys that work everywhere, how fresh the page is, and the
 * time both on this Mac and in UTC. The page asks every few seconds and says so; it never calls itself live.
 */
export function StatusLine({ onKeys, onSources, onAskAgain }: StatusLineProps) {
  const now = useNow()
  const theme = useThemeChoice()
  const { lastAnswerAt, silentSince } = freshnessOf(useCalls())
  const every = `asked every ${String(RefreshEvery / 1000)} s`

  return (
    <footer className="flex shrink-0 items-stretch border-t border-line bg-surface font-mono text-[11px] leading-none whitespace-nowrap text-ink-2">
      <div className="flex min-w-0 flex-1 items-center gap-4 overflow-x-auto px-3.5 py-[5px]">
        <Hint keys="?" onPress={onKeys}>
          keys
        </Hint>
        <span className="hidden items-center gap-4 sm:flex">
          <Hint keys="{" onPress={onSources}>
            calls
          </Hint>
          <Hint keys="r" onPress={onAskAgain}>
            ask again
          </Hint>
          <Hint
            keys="t"
            onPress={() => {
              setTheme(nextTheme(theme))
            }}
          >
            {`theme ${theme}`}
          </Hint>
        </span>
      </div>
      <div role="status" className="flex shrink-0 items-center border-l border-line px-3.5 py-[5px]">
        {silentSince !== null ? (
          <Lamp status="attention">
            <span className="text-warn-ink">no answer since {utcClock(silentSince)}</span>
            <span className="hidden sm:inline"> {'·'} {every}</span>
          </Lamp>
        ) : lastAnswerAt === null ? (
          <span>asking</span>
        ) : (
          <span>
            <span className="hidden sm:inline">{every} {'·'} </span>
            answered {utcClock(lastAnswerAt)}
          </span>
        )}
      </div>
      <time dateTime={new Date(now).toISOString()} className="hidden shrink-0 items-center border-l border-line px-3.5 py-[5px] sm:flex" title="The time on this Mac">
        {clockAt(now, offsetOfThisMac(now))}
      </time>
      <time dateTime={new Date(now).toISOString()} className="flex shrink-0 items-center border-l border-line px-3.5 py-[5px] text-ink" title="The time in UTC">
        {utcClock(now)}
      </time>
    </footer>
  )
}
