import type { Destination } from '../lib/address.ts'

export type Navigate = (destination: Destination) => void
export interface PageProps {
  navigate: Navigate
}
