import { listKeys } from '../lib/keys.ts'
import { Dialog } from '../ui/dialog.tsx'
import { Kbd } from '../ui/kbd.tsx'

/** The list behind '?': every key there is, by where it works. It is made from the table the keys are read from. */
export function KeysDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange} title="Keys" description="Every action is reachable without a pointer, and shows its key">
      <div className="grid gap-x-8 gap-y-1 px-4 py-3 sm:grid-cols-2">
        {listKeys().map((section) => (
          <section key={section.title} className="mb-3 break-inside-avoid">
            <h3 className="mb-1 text-xs text-muted">{section.title}</h3>
            <dl className="grid grid-cols-[max-content_minmax(0,1fr)] items-baseline gap-x-3 gap-y-1.5">
              {section.lines.map((line) => (
                <div key={line.says} className="contents">
                  <dt className="flex gap-1">
                    {line.keys.map((key) => (
                      <Kbd key={key}>{key}</Kbd>
                    ))}
                  </dt>
                  <dd className="text-[12.5px]">{line.says}</dd>
                </div>
              ))}
            </dl>
          </section>
        ))}
      </div>
    </Dialog>
  )
}
