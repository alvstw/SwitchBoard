import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import type { Theme } from './theme.ts'
import { MarkColours, MarkContrast, Surfaces, TextColours, TextContrast, contrast, isThemeChoice, luminance, nextTheme, readTokens } from './theme.ts'

// The colours are read from the stylesheet that ships. What is measured here is what a person sees.
const Css = readFileSync(new URL('../styles.css', import.meta.url), 'utf8')
const Themes: readonly Theme[] = ['dark', 'light']

function colour(theme: Theme, name: string): string {
  const value = readTokens(Css, theme)[name]
  assert.ok(value !== undefined, `styles.css declares no --${name} as light-dark(#rrggbb, #rrggbb)`)
  return value
}

await test('contrast is measured as WCAG 2 defines it', () => {
  assert.equal(contrast('#000000', '#ffffff'), 21)
  assert.equal(contrast('#ffffff', '#000000'), 21)
  assert.equal(contrast('#777777', '#777777'), 1)
  assert.ok(Math.abs(contrast('#767676', '#ffffff') - 4.54) < 0.01)
  assert.equal(luminance('#FFFFFF'), 1)
  assert.throws(() => luminance('white'))
  assert.throws(() => luminance('#fff'))
})

// The drawn light theme kept the dark one's status colours: its attention mark stood at 1.79 to 1 on a panel
// and its up mark at 2.89 to 1 on a chosen row. Those two figures are held here so the fault stays found.
await test('the status colours the mockup drew for dark fail on light surfaces, as measured', () => {
  assert.equal(contrast('#fab219', '#fcfcfb').toFixed(2), '1.79')
  assert.equal(contrast('#0ca30c', '#efeeea').toFixed(2), '2.89')
})

await test('every token the look needs is declared for both themes', () => {
  for (const theme of Themes) {
    for (const name of [...Surfaces, ...MarkColours, ...TextColours, 'line', 'line-2']) {
      assert.match(colour(theme, name), /^#[0-9a-f]{6}$/)
    }
  }
})

await test('a status’s shape reaches 3 to 1 on every surface it can stand on, in both themes', () => {
  for (const theme of Themes) {
    for (const mark of MarkColours) {
      for (const surface of Surfaces) {
        const ratio = contrast(colour(theme, mark), colour(theme, surface))
        assert.ok(ratio >= MarkContrast, `${theme}: --${mark} on --${surface} is ${ratio.toFixed(2)} to 1`)
      }
    }
  }
})

await test('text reaches 4.5 to 1 on every surface, in both themes', () => {
  for (const theme of Themes) {
    for (const text of TextColours) {
      for (const surface of Surfaces) {
        const ratio = contrast(colour(theme, text), colour(theme, surface))
        assert.ok(ratio >= TextContrast, `${theme}: --${text} on --${surface} is ${ratio.toFixed(2)} to 1`)
      }
    }
  }
})

// Muted text is for the page, a panel, and a chosen row. It is not written on an alert's wash, where it
// would fall short; the words there are ink.
await test('muted text reaches 4.5 to 1 on the page, a panel, and a chosen row, in both themes', () => {
  for (const theme of Themes) {
    for (const surface of ['page', 'surface', 'raised']) {
      const ratio = contrast(colour(theme, 'muted'), colour(theme, surface))
      assert.ok(ratio >= TextContrast, `${theme}: --muted on --${surface} is ${ratio.toFixed(2)} to 1`)
    }
  }
})

await test('the action that is in force is inverse, and can be read', () => {
  for (const theme of Themes) {
    assert.ok(contrast(colour(theme, 'page'), colour(theme, 'ink')) >= TextContrast)
  }
})

await test('the colours are read for the theme asked for, and only from tokens written as a pair', () => {
  const css = ':root { --a: light-dark(#111111, #eeeeee); --b: #123456; --c: light-dark( #ABCDEF ,#000000 ); }'

  assert.deepEqual(readTokens(css, 'light'), { a: '#111111', c: '#ABCDEF' })
  assert.deepEqual(readTokens(css, 'dark'), { a: '#eeeeee', c: '#000000' })
})

await test('the theme goes from the system’s to dark to light and round again', () => {
  assert.equal(nextTheme('system'), 'dark')
  assert.equal(nextTheme('dark'), 'light')
  assert.equal(nextTheme('light'), 'system')
  assert.equal(isThemeChoice('dark'), true)
  assert.equal(isThemeChoice('sepia'), false)
  assert.equal(isThemeChoice(null), false)
})
