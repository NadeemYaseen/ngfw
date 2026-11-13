import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { describe, expect, it, vi } from 'vitest'
import App from './App'
import { ThemeProvider } from './design/theme/ThemeProvider'

// jsdom has no canvas; replace the echarts wrapper with an accessible stub.
vi.mock('./design/charts/EChart', () => ({
  EChart: ({ ariaLabel }: { ariaLabel: string }) => <div role="img" aria-label={ariaLabel} />,
}))

function renderAt(path: string) {
  return render(
    <ThemeProvider>
      <MemoryRouter initialEntries={[path]}>
        <App />
      </MemoryRouter>
    </ThemeProvider>,
  )
}

describe('App shell', () => {
  it('redirects / to the dashboard and renders its widgets', () => {
    renderAt('/')
    expect(screen.getByRole('heading', { level: 1, name: 'Dashboard' })).toBeInTheDocument()
    expect(screen.getByRole('img', { name: /Traffic by zone/ })).toBeInTheDocument()
    expect(screen.getByRole('table', { name: 'Recent alerts' })).toBeInTheDocument()
    expect(screen.getByLabelText('Severity critical')).toBeInTheDocument()
  })

  it('navigates via the primary navigation and marks the active link', async () => {
    const user = userEvent.setup()
    renderAt('/dashboard')
    const nav = screen.getByRole('navigation', { name: 'Primary navigation' })
    await user.click(screen.getByRole('link', { name: 'Policy' }))
    expect(screen.getByRole('heading', { level: 1, name: 'Policy' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Policy' })).toHaveAttribute('aria-current', 'page')
    expect(nav).toBeInTheDocument()
  })

  it('renders a not-found page for unknown routes', () => {
    renderAt('/nope')
    expect(screen.getByRole('heading', { level: 1, name: 'Page not found' })).toBeInTheDocument()
  })

  it('toggles the colour theme from the header', async () => {
    const user = userEvent.setup()
    renderAt('/dashboard')
    await user.click(screen.getByRole('button', { name: 'Toggle color theme' }))
    expect(document.documentElement.getAttribute('data-theme')).toBe('dark')
  })
})
