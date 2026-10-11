// Where a page lives, and what it is called: the one place that says either. Pages are addressed after the
// '#', so the web gateway serves one page as it does now and no address ever reaches a server. An address is
// the dashboard's own. Today each follows the words of the API's route for it, which is how it was first laid out.

export type PageId = 'home' | 'network' | 'network/routing' | 'network/engine' | 'network/leaks' | 'network/routes' | 'machine/posture' | 'platform/access' | 'platform/audit'

export type Owner = 'network' | 'machine' | 'platform'

/** The modules, in the order of the rail. The network is the first thing SwitchBoard manages, and Machine is the second module. */
export const Modules: readonly Exclude<Owner, 'platform'>[] = ['network', 'machine']

export interface Page {
  id: PageId
  /** What the page is called on screen. */
  title: string
  /** The page's words after '#/'. Home has none. */
  words: readonly string[]
  /** Whose it is: a module, or the platform. Home belongs to neither. */
  owner: Owner | null
  /** The digit that opens it. */
  key: string
  /** What the page answers, in a line. */
  answers: string
}

/** Every page there is, in the order of the rail. There is no page for what the daemon cannot answer. */
export const Pages: readonly Page[] = [
  { id: 'home', title: 'Home', words: [], owner: null, key: '1', answers: 'Every feature in one line' },
  { id: 'network', title: 'Managed network', words: ['network'], owner: 'network', key: '2', answers: 'The recovery mode, the diagnosis, and the signals behind it' },
  { id: 'network/routing', title: 'Routing', words: ['network', 'routing'], owner: 'network', key: '3', answers: 'Proxy groups, their members, and the selection' },
  { id: 'network/engine', title: 'Engine', words: ['network', 'engine'], owner: 'network', key: '4', answers: 'The engine’s facts, its controller, and the engine UI' },
  { id: 'network/leaks', title: 'Leaks', words: ['network', 'leaks'], owner: 'network', key: '5', answers: 'The leak audit: where the engine lets traffic leave another way than the rules say' },
  { id: 'network/routes', title: 'Routes', words: ['network', 'routes'], owner: 'network', key: '6', answers: 'This Mac’s own routes: whether anything sends traffic around the tunnel, and whether the gateway is the machine it was' },
  { id: 'machine/posture', title: 'Posture', words: ['machine', 'posture'], owner: 'machine', key: '7', answers: 'Every protection of this Mac, and how its latest reading stands' },
  { id: 'platform/access', title: 'Access', words: ['platform', 'access'], owner: 'platform', key: '8', answers: 'This session and what it may do' },
  { id: 'platform/audit', title: 'Audit', words: ['platform', 'audit'], owner: 'platform', key: '9', answers: 'Who changed what, newest first' },
]

const OwnerTitles: Record<Owner, string> = { network: 'Network', machine: 'Machine', platform: 'Platform' }

export function pageOf(id: PageId): Page {
  const page = Pages.find((candidate) => candidate.id === id)
  if (page === undefined) {
    throw new Error(`There is no page ${id}.`)
  }

  return page
}

export function titleOfOwner(owner: Owner): string {
  return OwnerTitles[owner]
}

export interface Address {
  /** The page, or null when the address names none. */
  page: PageId | null
  /** What follows the page's own words: the row it has chosen, in the API's words. */
  rest: readonly string[]
}

function decode(segment: string): string | null {
  try {
    return decodeURIComponent(segment)
  } catch {
    return null
  }
}

/**
 * Reads what stands after the '#'. The longest page whose words begin the address is the page, and whatever
 * follows names a row on it. An address that begins with no page's words is no page: it is said, not guessed.
 */
export function parseAddress(hash: string): Address {
  const text = hash.startsWith('#') ? hash.slice(1) : hash
  const segments: string[] = []
  for (const raw of text.split('/')) {
    if (raw === '') {
      continue
    }

    const segment = decode(raw)
    if (segment === null) {
      return { page: null, rest: [] }
    }

    segments.push(segment)
  }

  if (segments.length === 0) {
    return { page: 'home', rest: [] }
  }

  const byLength = [...Pages].sort((a, b) => b.words.length - a.words.length)
  for (const page of byLength) {
    if (page.words.length > 0 && page.words.every((word, index) => segments[index] === word)) {
      return { page: page.id, rest: segments.slice(page.words.length) }
    }
  }

  return { page: null, rest: segments }
}

/** Writes an address. Each word is one escaped segment, so a name can never change which page it is. */
export function formatAddress(page: PageId, rest: readonly string[] = []): string {
  const words = [...pageOf(page).words, ...rest].map(encodeURIComponent)
  return `#/${words.join('/')}`
}

/** The row an address names in one of a page's collections: ['signals', 'EngineDns'] under 'signals'. */
export function rowIn(rest: readonly string[], collection: string): string | null {
  return rest.length === 2 && rest[0] === collection ? (rest[1] ?? null) : null
}
