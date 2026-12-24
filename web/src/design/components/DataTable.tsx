import { useEffect, useMemo, useRef, useState } from 'react'
import type { HTMLAttributes } from 'react'
import type { ReactNode } from 'react'
import { t } from '../../i18n'

export interface Column<Row> {
  id: string
  header: ReactNode
  /** Accessor used for rendering and (by default) sorting. */
  accessor: (row: Row) => string | number | null | undefined
  cell?: (row: Row) => ReactNode
  sortable?: boolean
  numeric?: boolean
  width?: string | number
}

export interface DataTableProps<Row> {
  columns: Column<Row>[]
  rows: Row[]
  rowKey: (row: Row) => string
  caption?: string
  emptyMessage?: ReactNode
  initialSort?: { column: string; dir: 'asc' | 'desc' }
  loading?: boolean
  maxHeight?: number | string
  /** Mouse shortcut for a row; keep a link or button in the row for keyboard users. */
  onRowClick?: (row: Row) => void
  /** Extra attributes of a row's <tr> (drag and drop, a selected state). */
  rowProps?: (row: Row) => HTMLAttributes<HTMLTableRowElement>
}

type SortState = { column: string; dir: 'asc' | 'desc' } | null

function compare(a: unknown, b: unknown): number {
  if (a == null && b == null) return 0
  if (a == null) return 1
  if (b == null) return -1
  if (typeof a === 'number' && typeof b === 'number') return a - b
  return String(a).localeCompare(String(b), undefined, { numeric: true })
}

/** Whether the element scrolls (its content is wider or taller than it), kept up to date. */
function useOverflows<E extends HTMLElement>() {
  const ref = useRef<E>(null)
  const [overflows, setOverflows] = useState(false)
  useEffect(() => {
    const el = ref.current
    if (!el || typeof ResizeObserver === 'undefined') return
    const check = () =>
      setOverflows(el.scrollWidth > el.clientWidth + 1 || el.scrollHeight > el.clientHeight + 1)
    const ro = new ResizeObserver(check)
    ro.observe(el)
    if (el.firstElementChild) ro.observe(el.firstElementChild)
    check()
    return () => ro.disconnect()
  }, [])
  return [ref, overflows] as const
}

export function DataTable<Row>({
  columns,
  rows,
  rowKey,
  caption,
  emptyMessage = 'No data',
  initialSort,
  loading,
  maxHeight,
  onRowClick,
  rowProps,
}: DataTableProps<Row>) {
  const [sort, setSort] = useState<SortState>(initialSort ?? null)
  const [wrapRef, overflows] = useOverflows<HTMLDivElement>()

  const sorted = useMemo(() => {
    if (!sort) return rows
    const col = columns.find((c) => c.id === sort.column)
    if (!col) return rows
    const copy = [...rows]
    copy.sort((x, y) => {
      const r = compare(col.accessor(x), col.accessor(y))
      return sort.dir === 'asc' ? r : -r
    })
    return copy
  }, [rows, sort, columns])

  const toggleSort = (id: string) => {
    setSort((s) => {
      if (!s || s.column !== id) return { column: id, dir: 'asc' }
      if (s.dir === 'asc') return { column: id, dir: 'desc' }
      return null
    })
  }

  return (
    <div
      ref={wrapRef}
      className="gc-table-wrap"
      style={maxHeight ? { maxHeight, overflowY: 'auto' } : undefined}
      // A table that scrolls is reached and scrolled with the keyboard too (WCAG 2.1.1).
      {...(overflows ? { tabIndex: 0, role: 'region', 'aria-label': caption } : {})}
    >
      <table className="gc-table" aria-busy={loading || undefined}>
        {caption && <caption className="visually-hidden">{caption}</caption>}
        <thead>
          <tr>
            {columns.map((c) => {
              const active = sort?.column === c.id
              const ariaSort = active ? (sort.dir === 'asc' ? 'ascending' : 'descending') : 'none'
              return (
                <th
                  key={c.id}
                  scope="col"
                  className={c.numeric ? 'num' : undefined}
                  style={c.width ? { width: c.width } : undefined}
                  aria-sort={c.sortable ? ariaSort : undefined}
                >
                  {c.sortable ? (
                    <button
                      type="button"
                      className="gc-table__sort"
                      onClick={() => toggleSort(c.id)}
                      aria-label={t('table.sortBy', { column: String(c.header) })}
                    >
                      {c.header}
                      <span aria-hidden="true">
                        {active ? (sort.dir === 'asc' ? '▲' : '▼') : '↕'}
                      </span>
                    </button>
                  ) : (
                    c.header
                  )}
                </th>
              )
            })}
          </tr>
        </thead>
        <tbody>
          {sorted.length === 0 && (
            <tr>
              <td colSpan={columns.length} className="gc-table__empty">
                {loading ? t('common.loading') : emptyMessage}
              </td>
            </tr>
          )}
          {sorted.map((row) => {
            const extra = rowProps?.(row) ?? {}
            const cls = [onRowClick ? 'is-clickable' : '', extra.className ?? '']
              .filter(Boolean)
              .join(' ')
            return (
              <tr
                key={rowKey(row)}
                {...extra}
                className={cls || undefined}
                onClick={
                  onRowClick
                    ? (e) => {
                        // A click on the row's own link or button does its own thing.
                        if (!(e.target as HTMLElement).closest('a, button')) onRowClick(row)
                      }
                    : undefined
                }
              >
                {columns.map((c) => (
                  <td key={c.id} className={c.numeric ? 'num' : undefined}>
                    {c.cell ? c.cell(row) : (c.accessor(row) ?? '')}
                  </td>
                ))}
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}
