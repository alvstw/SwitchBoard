import { Dialog as BaseDialog } from '@base-ui/react/dialog'
import type { ReactNode } from 'react'
import { Button } from './button.tsx'

interface DialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  title: string
  /** A line under the title that says what the dialog is. */
  description: string
  children: ReactNode
}

/** A dialog over the page: it takes the keyboard until it is closed, and Escape closes it. */
export function Dialog({ open, onOpenChange, title, description, children }: DialogProps) {
  return (
    <BaseDialog.Root open={open} onOpenChange={onOpenChange}>
      <BaseDialog.Portal>
        <BaseDialog.Backdrop className="fixed inset-0 bg-[rgb(0_0_0/0.55)]" />
        <BaseDialog.Popup className="fixed top-[12vh] left-1/2 flex max-h-[76vh] w-[min(44rem,calc(100vw-2rem))] -translate-x-1/2 flex-col overflow-hidden rounded-lg border border-line-2 bg-surface shadow-[0_24px_80px_rgba(0,0,0,0.45)]">
          <header className="flex items-baseline gap-3 border-b border-line px-4 py-3">
            <BaseDialog.Title className="text-md font-semibold">{title}</BaseDialog.Title>
            <BaseDialog.Description className="min-w-0 truncate text-sm text-muted">{description}</BaseDialog.Description>
            <BaseDialog.Close render={<Button hint="esc" className="ml-auto" />}>Close</BaseDialog.Close>
          </header>
          <div className="overflow-y-auto">{children}</div>
        </BaseDialog.Popup>
      </BaseDialog.Portal>
    </BaseDialog.Root>
  )
}
