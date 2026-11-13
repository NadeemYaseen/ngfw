import { act, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, describe, expect, it } from 'vitest'
import { ThemeProvider, useTheme } from './ThemeProvider'

function Probe() {
  const { preference, resolved, setPreference, toggle } = useTheme()
  return (
    <div>
      <span data-testid="pref">{preference}</span>
      <span data-testid="res">{resolved}</span>
      <button onClick={toggle}>toggle</button>
      <button onClick={() => setPreference('system')}>system</button>
    </div>
  )
}

describe('ThemeProvider', () => {
  beforeEach(() => {
    window.localStorage.clear()
    document.documentElement.removeAttribute('data-theme')
  })

  it('defaults to system and writes data-theme on the root element', () => {
    render(
      <ThemeProvider>
        <Probe />
      </ThemeProvider>,
    )
    expect(screen.getByTestId('pref')).toHaveTextContent('system')
    expect(document.documentElement.getAttribute('data-theme')).toBe('system')
  })

  it('toggles to an explicit theme and persists it', async () => {
    const user = userEvent.setup()
    render(
      <ThemeProvider>
        <Probe />
      </ThemeProvider>,
    )
    await act(() => user.click(screen.getByText('toggle')))
    expect(screen.getByTestId('res')).toHaveTextContent('dark')
    expect(document.documentElement.getAttribute('data-theme')).toBe('dark')
    expect(window.localStorage.getItem('gencore.theme')).toBe('dark')
  })

  it('throws outside the provider', () => {
    expect(() => render(<Probe />)).toThrow(/within ThemeProvider/)
  })
})
