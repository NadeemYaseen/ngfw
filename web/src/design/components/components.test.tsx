import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import {
  Badge,
  Button,
  DataTable,
  Input,
  SeverityBadge,
  StatTile,
  Tabs,
  severityFromSuricata,
} from '.'

describe('Button', () => {
  it('defaults to type=button and applies the variant class', () => {
    render(<Button variant="danger">Delete</Button>)
    const b = screen.getByRole('button', { name: 'Delete' })
    expect(b).toHaveAttribute('type', 'button')
    expect(b.className).toContain('gc-btn--danger')
  })
})

describe('Badge', () => {
  it('maps Suricata severities onto the five-step scale', () => {
    expect(severityFromSuricata(1)).toBe('critical')
    expect(severityFromSuricata(2)).toBe('high')
    expect(severityFromSuricata(3)).toBe('medium')
    expect(severityFromSuricata(4)).toBe('low')
    expect(severityFromSuricata(9)).toBe('info')
  })
  it('exposes severity to assistive tech', () => {
    render(<SeverityBadge severity="high" />)
    expect(screen.getByLabelText('Severity high')).toBeInTheDocument()
    render(<Badge tone="success">ok</Badge>)
    expect(screen.getByText('ok').className).toContain('gc-badge--success')
  })
})

describe('StatTile', () => {
  it('colours deltas by direction and honours inversion', () => {
    const { rerender } = render(<StatTile label="Sessions" value="10" delta={5} />)
    expect(screen.getByText('+5.0%').className).toBe('gc-stat__delta--up')
    rerender(<StatTile label="Alerts" value="10" delta={5} deltaInverted />)
    expect(screen.getByText('+5.0%').className).toBe('gc-stat__delta--down')
  })
  it('shows a skeleton while loading', () => {
    render(<StatTile label="x" value="1" loading />)
    expect(screen.getByRole('group')).toHaveAttribute('aria-busy', 'true')
    expect(screen.queryByText('1')).not.toBeInTheDocument()
  })
})

describe('Tabs', () => {
  it('supports arrow-key navigation per WAI-ARIA tabs pattern', async () => {
    const user = userEvent.setup()
    render(
      <Tabs
        items={[
          { id: 'a', label: 'A', content: 'panel a' },
          { id: 'b', label: 'B', content: 'panel b' },
        ]}
      />,
    )
    const tabA = screen.getByRole('tab', { name: 'A' })
    tabA.focus()
    await user.keyboard('{ArrowRight}')
    expect(screen.getByRole('tab', { name: 'B' })).toHaveAttribute('aria-selected', 'true')
    expect(screen.getByText('panel b')).toBeVisible()
    expect(screen.queryByText('panel a')).not.toBeInTheDocument()
    await user.keyboard('{End}')
    expect(screen.getByRole('tab', { name: 'B' })).toHaveAttribute('aria-selected', 'true')
    await user.keyboard('{Home}')
    expect(screen.getByRole('tab', { name: 'A' })).toHaveAttribute('aria-selected', 'true')
  })
})

describe('Input', () => {
  it('links label, hint and error for screen readers', () => {
    render(<Input label="Hostname" hint="FQDN" error="Required" />)
    const input = screen.getByLabelText('Hostname')
    expect(input).toHaveAttribute('aria-invalid', 'true')
    const ids = input.getAttribute('aria-describedby')!.split(' ')
    expect(ids).toHaveLength(2)
    expect(screen.getByRole('alert')).toHaveTextContent('Required')
  })
})

describe('DataTable', () => {
  const rows = [
    { id: '1', name: 'b', bytes: 20 },
    { id: '2', name: 'a', bytes: 300 },
    { id: '3', name: 'c', bytes: 1 },
  ]
  const columns = [
    { id: 'name', header: 'Name', accessor: (r: (typeof rows)[number]) => r.name, sortable: true },
    {
      id: 'bytes',
      header: 'Bytes',
      accessor: (r: (typeof rows)[number]) => r.bytes,
      sortable: true,
      numeric: true,
    },
  ]
  const firstCells = () =>
    screen
      .getAllByRole('row')
      .slice(1)
      .map((r) => within(r).getAllByRole('cell')[0].textContent)

  it('sorts numerically and toggles asc → desc → none', async () => {
    const user = userEvent.setup()
    render(<DataTable columns={columns} rows={rows} rowKey={(r) => r.id} />)
    expect(firstCells()).toEqual(['b', 'a', 'c'])
    const sortBytes = screen.getByRole('button', { name: 'Sort by Bytes' })
    await user.click(sortBytes)
    expect(firstCells()).toEqual(['c', 'b', 'a'])
    expect(screen.getByRole('columnheader', { name: /Bytes/ })).toHaveAttribute(
      'aria-sort',
      'ascending',
    )
    await user.click(sortBytes)
    expect(firstCells()).toEqual(['a', 'b', 'c'])
    await user.click(sortBytes)
    expect(firstCells()).toEqual(['b', 'a', 'c'])
  })

  it('renders an empty message', () => {
    render(<DataTable columns={columns} rows={[]} rowKey={(r) => r.id} emptyMessage="Nothing" />)
    expect(screen.getByText('Nothing')).toBeInTheDocument()
  })
})
