import { ScopeTag } from './Badge.tsx'
import { Button } from './Button.tsx'
import { Dialog, type DialogProps } from './Dialog.tsx'

export type ConfirmDialogProps = Omit<DialogProps, 'actions'> & {
  confirmLabel: string
  onConfirm: () => void
  busy?: boolean
  tone?: 'primary' | 'caution' | 'danger'
  immediate?: boolean
}

export function ConfirmDialog({
  confirmLabel, onConfirm, busy = false, tone = 'primary', immediate = false, children, ...props
}: ConfirmDialogProps) {
  return <Dialog {...props} actions={<>
    <Button onClick={props.onClose}>Cancel</Button>
    <Button variant={tone} immediate={immediate} busy={busy} onClick={onConfirm}>{confirmLabel}</Button>
  </>}>
    {immediate ? <div className="space-y-3">
      <ScopeTag kind="live">Applies immediately</ScopeTag>
      {children}
    </div> : children}
  </Dialog>
}
