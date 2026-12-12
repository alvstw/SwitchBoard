import { useEffect, useId, useRef, type ReactNode } from 'react'
import { Button } from './Button.tsx'

export interface DialogProps {
  open: boolean
  title: string
  onClose: () => void
  children: ReactNode
  actions?: ReactNode
}

// Native modal focus trapping and Escape handling require no injected styles.
export function Dialog({ open, title, onClose, children, actions }: DialogProps) {
  const dialog = useRef<HTMLDialogElement>(null)
  const heading = useId()
  useEffect(() => {
    const element = dialog.current
    if (open) element?.showModal()
    return () => element?.close()
  }, [open])
  if (!open) return null
  return <dialog ref={dialog} aria-labelledby={heading} onCancel={event => {
    event.preventDefault()
    onClose()
  }}>
    <header className="between">
      <h2 id={heading}>{title}</h2>
      <Button variant="ghost" onClick={onClose} aria-label="Close dialog">×</Button>
    </header>
    {children}
    {actions && <footer className="actions">{actions}</footer>}
  </dialog>
}
