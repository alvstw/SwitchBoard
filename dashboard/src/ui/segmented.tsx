import { Toggle } from '@base-ui/react/toggle'
import { ToggleGroup } from '@base-ui/react/toggle-group'
import { cx } from '../lib/cx.ts'

interface SegmentedProps<Value extends string> {
  /** What is being chosen, for whoever does not see it. */
  label: string
  value: Value
  options: readonly Value[]
  onChange: (value: Value) => void
}

/** One of a few, side by side. The one in force is inverse, so that it cannot be mistaken for a status. */
export function Segmented<Value extends string>({ label, value, options, onChange }: SegmentedProps<Value>) {
  return (
    <ToggleGroup
      aria-label={label}
      value={[value]}
      onValueChange={(next) => {
        // One is always in force: pressing it again leaves it so.
        const chosen = next[0]
        if (chosen !== undefined) {
          onChange(chosen)
        }
      }}
      className="inline-flex overflow-hidden rounded-sm border border-line-2"
    >
      {options.map((option) => (
        <Toggle
          key={option}
          value={option}
          className={cx(
            'border-r border-line-2 px-2 py-[4px] font-mono text-xs leading-none last:border-r-0',
            'text-ink-2 hover:text-ink data-[pressed]:bg-ink data-[pressed]:font-semibold data-[pressed]:text-page',
          )}
        >
          {option}
        </Toggle>
      ))}
    </ToggleGroup>
  )
}
