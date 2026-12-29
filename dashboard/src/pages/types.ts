import type { ConfigSnapshot, SecretChangeDto } from '../api.ts'
import type { Destination } from '../lib/address.ts'

export type Navigate = (destination: Destination) => void

export interface StagedSetupDraft {
  config: ConfigSnapshot
  changes: SecretChangeDto[]
  initialTab?: 'rules' | 'groups' | 'exits' | 'settings'
  notice?: string[]
}

export interface PageProps {
  navigate: Navigate
  stagedSetupDraft?: StagedSetupDraft | null
  openConfigWithDraft?: (draft: StagedSetupDraft) => void
  consumeStagedSetupDraft?: () => void
  pendingOpenAssets?: boolean
  openConfigAssets?: () => void
  consumeOpenAssets?: () => void
  setupSkipped?: boolean
  setSetupSkipped?: (next: boolean) => void
  watchDismissed?: boolean
  setWatchDismissed?: (next: boolean) => void
}
