// The look's arithmetic: which theme is shown, and whether a colour can be read on the surface it stands on.
// The colours themselves live in styles.css and nowhere else; the test reads them from there, so what is
// measured is what ships.

export type ThemeChoice = 'system' | 'dark' | 'light'
export type Theme = 'dark' | 'light'

const Order: readonly ThemeChoice[] = ['system', 'dark', 'light']

export function isThemeChoice(value: unknown): value is ThemeChoice {
  return typeof value === 'string' && (Order as readonly string[]).includes(value)
}

/** The choice after this one: system, dark, light, and round again. */
export function nextTheme(choice: ThemeChoice): ThemeChoice {
  return Order[(Order.indexOf(choice) + 1) % Order.length] ?? 'system'
}

function channel(value: number): number {
  const share = value / 255
  return share <= 0.04045 ? share / 12.92 : ((share + 0.055) / 1.055) ** 2.4
}

/** The relative luminance of a colour written as #rrggbb, as WCAG 2 defines it. */
export function luminance(hex: string): number {
  const match = /^#([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})$/i.exec(hex)
  if (match === null) {
    throw new Error(`${hex} is not a colour written as #rrggbb.`)
  }

  const [red, green, blue] = [match[1], match[2], match[3]].map((pair) => channel(Number.parseInt(pair ?? '', 16)))
  return 0.2126 * (red ?? 0) + 0.7152 * (green ?? 0) + 0.0722 * (blue ?? 0)
}

/** The contrast of two colours, from 1 to 21, as WCAG 2 defines it. */
export function contrast(one: string, other: string): number {
  const [lighter, darker] = [luminance(one), luminance(other)].sort((a, b) => b - a)
  return ((lighter ?? 0) + 0.05) / ((darker ?? 0) + 0.05)
}

export type Tokens = Readonly<Record<string, string>>

/**
 * Reads the colours out of the stylesheet: every `--name: light-dark(#light, #dark);` it declares, for the
 * theme asked for. A token that is not written that way is not a colour of the look and is left out.
 */
export function readTokens(css: string, theme: Theme): Tokens {
  const tokens: Record<string, string> = {}
  const declared = /--([a-z0-9-]+):\s*light-dark\(\s*(#[0-9a-f]{6})\s*,\s*(#[0-9a-f]{6})\s*\)\s*;/gi
  for (const match of css.matchAll(declared)) {
    const [, name, light, dark] = match
    if (name !== undefined && light !== undefined && dark !== undefined) {
      tokens[name] = theme === 'light' ? light : dark
    }
  }

  return tokens
}

/** What a mark must reach against its surface, and what text must: WCAG 2's 1.4.11 and 1.4.3. */
export const MarkContrast = 3
export const TextContrast = 4.5

/** The surfaces a status can stand on: the page, a panel, a chosen row, and the two washes of an alert. */
export const Surfaces: readonly string[] = ['page', 'surface', 'raised', 'warn-wash', 'crit-wash']

/** The colours a status's shape is drawn in. Each must reach the contrast of a mark on every surface. */
export const MarkColours: readonly string[] = ['good', 'warn', 'crit', 'muted']

/** The colours text is written in. Each must reach the contrast of text on every surface it is used on. */
export const TextColours: readonly string[] = ['ink', 'ink-2', 'good-ink', 'warn-ink', 'crit-ink', 'accent']
