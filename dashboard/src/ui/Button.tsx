import type { ComponentProps } from 'react'

export type ButtonProps = Omit<ComponentProps<'button'>, 'style'> & {
  variant?: 'primary' | 'secondary' | 'ghost' | 'danger'
  busy?: boolean
}

export function Button({ variant = 'secondary', busy, disabled, className = '', type = 'button', ...props }: ButtonProps) {
  return <button {...props} type={type} className={`btn btn-${variant} ${className}`}
    disabled={disabled || busy} aria-busy={busy} />
}
