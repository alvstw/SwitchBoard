import { Button as BaseButton } from '@base-ui/react/button'
import type { ReactNode } from 'react'
import type { Permission } from '../api.ts'
import { cx } from '../lib/cx.ts'
import { Kbd } from './kbd.tsx'

type Variant = 'plain' | 'primary' | 'danger' | 'quiet'

const Variants: Record<Variant, string> = {
  plain: 'border-line-2 bg-surface text-ink hover:border-muted',
  primary: 'border-ink bg-ink font-semibold text-page hover:opacity-90',
  danger: 'border-crit bg-surface text-ink hover:bg-crit-wash',
  quiet: 'border-transparent bg-transparent text-accent hover:underline',
}

interface ButtonProps extends Omit<BaseButton.Props, 'className' | 'children'> {
  children?: ReactNode
  variant?: Variant
  /** The key that works it, shown on it. */
  hint?: string | undefined
  /**
   * The permission this session is known to lack for it. The action is then shown and struck through, with
   * that permission named, and does nothing: what the session may not do is never hidden.
   */
  lacks?: Permission | null
  className?: string | undefined
}

/** An action. Its key is shown on it, and so is the permission it lacks when the session may not use it. */
export function Button({ children, variant = 'plain', hint, lacks = null, className, disabled, ...rest }: ButtonProps) {
  const struck = lacks !== null

  return (
    <BaseButton
      {...rest}
      disabled={disabled === true || struck}
      focusableWhenDisabled={struck}
      className={cx(
        'inline-flex shrink-0 items-center gap-2 whitespace-nowrap rounded-sm border px-2.5 py-[5px] text-[12.5px] leading-none font-medium',
        'data-[disabled]:cursor-default',
        struck ? 'border-dashed border-line-2 bg-transparent text-muted' : cx(Variants[variant], 'data-[disabled]:opacity-50'),
        className,
      )}
    >
      <span className={struck ? 'line-through' : undefined}>{children}</span>
      {struck && <span className="font-mono text-2xs text-ink-2">needs {lacks}</span>}
      {hint !== undefined && !struck && <Kbd className={variant === 'primary' ? 'border-page text-page opacity-60' : undefined}>{hint}</Kbd>}
    </BaseButton>
  )
}
