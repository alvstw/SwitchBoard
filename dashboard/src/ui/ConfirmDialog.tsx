import { Button } from './Button.tsx'
import { Dialog, type DialogProps } from './Dialog.tsx'

export type ConfirmDialogProps = Omit<DialogProps, 'actions'> & {
  confirmLabel: string; onConfirm: () => void; busy?: boolean; danger?: boolean
}

export function ConfirmDialog({ confirmLabel, onConfirm, busy = false, danger = false, ...props }: ConfirmDialogProps) {
  return <Dialog {...props} actions={<>
    <Button onClick={props.onClose}>Cancel</Button>
    <Button variant={danger ? 'danger' : 'primary'} busy={busy} onClick={onConfirm}>{confirmLabel}</Button>
  </>} />
}
