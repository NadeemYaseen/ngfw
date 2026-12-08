import { useMemo } from 'react'
import { EChart } from './EChart'
import type { EChartsCoreOption } from './EChart'

export interface Series {
  name: string
  /** [timestamp ms, value] pairs */
  points: Array<[number, number]>
  area?: boolean
}

export interface TimeSeriesChartProps {
  series: Series[]
  ariaLabel: string
  height?: number
  valueFormatter?: (v: number) => string
  stacked?: boolean
  loading?: boolean
  /** Off for charts updated every second (no transition on each update). */
  animation?: boolean
}

export function TimeSeriesChart({
  series,
  ariaLabel,
  height = 280,
  valueFormatter = (v) => String(v),
  stacked,
  loading,
  animation = true,
}: TimeSeriesChartProps) {
  const option = useMemo<EChartsCoreOption>(
    () => ({
      animation,
      grid: { left: 56, right: 16, top: 32, bottom: 32 },
      tooltip: {
        trigger: 'axis',
        valueFormatter: (v: unknown) => (typeof v === 'number' ? valueFormatter(v) : String(v)),
      },
      legend: { top: 0, left: 0 },
      xAxis: { type: 'time' },
      yAxis: {
        type: 'value',
        axisLabel: { formatter: (v: number) => valueFormatter(v) },
      },
      series: series.map((s) => ({
        name: s.name,
        type: 'line',
        stack: stacked ? 'total' : undefined,
        data: s.points,
        areaStyle: s.area || stacked ? { opacity: 0.15 } : undefined,
        emphasis: { focus: 'series' },
      })),
    }),
    [series, valueFormatter, stacked, animation],
  )
  return <EChart option={option} height={height} ariaLabel={ariaLabel} loading={loading} />
}
