import { useState } from 'react'
import { Button } from './Button.tsx'

export const commands = {
  ui: 'switchboard ui',
  unseal: 'switchboard unseal',
  issue: 'switchboard platform token issue LABEL --permission Observe',
  approve: 'switchboard machine tampering approve --seen-digest HEX',
} as const

export function CliHint({ command }: { command: string }) {
  const [copied, setCopied] = useState<string | null>(null)
  async function copy() {
    try {
      await navigator.clipboard.writeText(command)
      setCopied(command)
    } catch {
      setCopied('')
    }
  }
  return <div className="cli">
    <code>{command}</code>
    <Button variant="ghost" onClick={() => { void copy() }} aria-live="polite">
      {copied === command ? 'Copied' : copied === '' ? 'Select to copy' : 'Copy'}
    </Button>
  </div>
}
