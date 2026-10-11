import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { App } from './App.tsx'
import { applyTheme, currentTheme } from './lib/stores.ts'
import './styles.css'

const root = document.getElementById('root')
if (root === null) {
  throw new Error('The page has no root element.')
}

// The chosen theme is put on the page before anything is drawn. Without a choice the page follows the system.
applyTheme(currentTheme())

createRoot(root).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
