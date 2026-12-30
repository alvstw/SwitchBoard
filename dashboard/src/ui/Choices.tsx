import { tip } from '../lib/tooltips.ts'
import { Button } from './Button.tsx'

// WKWebView reports a style-src-attr violation even for an empty native select under the gateway policy.
export function Choices<T extends string | number>({ label, options, value, change, format, subtle = false, tooltipFor, labelTooltip }: {
  label: string; options: readonly T[]; value: T; change: (choice: T) => void
  format?: (choice: T) => string; subtle?: boolean; tooltipFor?: (option: T) => string | undefined; labelTooltip?: string
}) {
  const renderLabel = (option: T) => format ? format(option) : option === '' ? 'All' : option
  if (subtle) {
    return <div className="actions gap-2">
      <span className={'text-xs text-secondary' + (labelTooltip ? ' tip-label' : '')} {...tip(labelTooltip, 'top', 'start')}>{label}</span>
      <div className="seg" role="group" aria-label={label}>
        {options.map(option => <button key={option} type="button" aria-pressed={value === option}
          {...tip(tooltipFor?.(option))}
          onClick={() => { change(option) }}>
          {renderLabel(option)}
        </button>)}
      </div>
    </div>
  }
  return <div className="actions gap-1" role="group" aria-label={label}>
    <span className={'mr-2 text-sm text-secondary' + (labelTooltip ? ' tip-label' : '')} {...tip(labelTooltip, 'top', 'start')}>{label}</span>
    {options.map(option => {
      const optionTip = tooltipFor?.(option)
      return <Button key={option} aria-pressed={value === option}
        {...(optionTip ? { tooltip: optionTip } : {})}
        variant={value === option ? 'primary' : 'ghost'} onClick={() => { change(option) }}>
        {renderLabel(option)}
      </Button>
    })}
  </div>
}
