import { useMemo } from 'react'
import { EChart } from './EChart'
import type { EChartsCoreOption } from './EChart'

export interface TopNItem {
  label: string
  value: number
}

export interface TopNBarChartProps {
  items: TopNItem[]
  ariaLabel: string
  height?: number
  valueFormatter?: (v: number) => string
  loading?: boolean
}

/** Horizontal ranked bars, largest on top. */
export function TopNBarChart({
  items,
  ariaLabel,
  height = 280,
  valueFormatter = (v) => String(v),
  loading,
}: TopNBarChartProps) {
  const option = useMemo<EChartsCoreOption>(() => {
    const sorted = [...items].sort((a, b) => a.value - b.value)
    return {
      grid: { left: 8, right: 48, top: 8, bottom: 8, containLabel: true },
      tooltip: {
        trigger: 'axis',
        axisPointer: { type: 'shadow' },
        valueFormatter: (v: unknown) => (typeof v === 'number' ? valueFormatter(v) : String(v)),
      },
      xAxis: { type: 'value', axisLabel: { formatter: (v: number) => valueFormatter(v) } },
      yAxis: {
        type: 'category',
        data: sorted.map((i) => i.label),
        axisLabel: { width: 140, overflow: 'truncate' },
      },
      series: [
        {
          type: 'bar',
          data: sorted.map((i) => i.value),
          itemStyle: { borderRadius: [0, 4, 4, 0] },
          label: {
            show: true,
            position: 'right',
            formatter: (p: { value: unknown }) =>
              typeof p.value === 'number' ? valueFormatter(p.value) : '',
          },
        },
      ],
    }
  }, [items, valueFormatter])
  return <EChart option={option} height={height} ariaLabel={ariaLabel} loading={loading} />
}
