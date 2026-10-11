import type { ErrorInfo, ReactNode } from 'react'
import { Component } from 'react'
import { Button } from '../ui/button.tsx'

interface MishapProps {
  children: ReactNode
  /** Ends the session in this tab, for when showing the pages again does not help. */
  onForget: () => void
}

interface MishapState {
  met: string | null
}

/**
 * What stands where the pages were when drawing them failed. Without it one fault anywhere takes the whole
 * dashboard away and leaves an empty page, which says nothing and looks like the daemon is gone. With it the
 * fault is said, in the dashboard's own words and not the daemon's, and a person can try again or leave.
 */
export class Mishap extends Component<MishapProps, MishapState> {
  override state: MishapState = { met: null }

  static getDerivedStateFromError(error: unknown): MishapState {
    return { met: error instanceof Error ? error.message : String(error) }
  }

  override componentDidCatch(error: unknown, info: ErrorInfo): void {
    // For whoever looks in the browser's own console. Nothing is sent anywhere.
    console.error('The dashboard could not draw a page.', error, info.componentStack)
  }

  override render(): ReactNode {
    if (this.state.met === null) {
      return this.props.children
    }

    return (
      <main className="mx-auto mt-[18vh] max-w-xl px-6 text-[13px] text-ink">
        <div role="alert" className="rounded-sm border border-crit bg-crit-wash px-3.5 py-3">
          <p className="font-semibold">The dashboard could not draw this page.</p>
          <p className="mt-1 text-ink-2">
            The fault is in the dashboard, not in the daemon or the engine: nothing was changed, and what the daemon keeps is as it was.
          </p>
          <p className="mt-2 font-mono text-xs wrap-anywhere text-ink-2">{this.state.met}</p>
        </div>
        <div className="mt-3 flex gap-2">
          <Button
            variant="primary"
            onClick={() => {
              this.setState({ met: null })
            }}
          >
            Show the pages again
          </Button>
          <Button onClick={this.props.onForget}>Forget token</Button>
        </div>
      </main>
    )
  }
}
