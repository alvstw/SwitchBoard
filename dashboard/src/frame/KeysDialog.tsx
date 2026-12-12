import { destinations } from '../lib/address.ts'
import { Dialog } from '../ui/Dialog.tsx'
import { Kbd } from '../ui/Kbd.tsx'
import { Kv } from '../ui/Kv.tsx'

export function KeysDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  return <Dialog title="Keyboard shortcuts" open={open} onClose={onClose}>
    <Kv rows={[
      ...destinations.map(({ label }, i) => [label, <Kbd>{i + 1}</Kbd>] as const),
      ['Focus filter or route test', <Kbd>/</Kbd>],
      ['Next or previous item', <><Kbd>j</Kbd> <Kbd>k</Kbd></>],
      ['Close dialog or clear selection', <Kbd>Esc</Kbd>],
      ['Keyboard shortcuts', <Kbd>?</Kbd>],
    ]} />
  </Dialog>
}
