import { useEffect, useRef } from 'react'
import * as echarts from 'echarts/core'
import { BarChart, LineChart, PieChart } from 'echarts/charts'
import {
  DataZoomComponent,
  GridComponent,
  LegendComponent,
  TitleComponent,
  TooltipComponent,
} from 'echarts/components'
import { CanvasRenderer } from 'echarts/renderers'
import type { EChartsCoreOption, ECharts } from 'echarts/core'
import { GENCORE_THEME, registerGencoreTheme } from './echartsTheme'
import { useTheme } from '../theme/ThemeProvider'

echarts.use([
  BarChart,
  LineChart,
  PieChart,
  GridComponent,
  TooltipComponent,
  LegendComponent,
  TitleComponent,
  DataZoomComponent,
  CanvasRenderer,
])

export type { EChartsCoreOption }

export interface EChartProps {
  option: EChartsCoreOption
  height?: number | string
  /** Accessible description of what the chart shows; rendered for screen readers. */
  ariaLabel: string
  loading?: boolean
  onInit?: (chart: ECharts) => void
  className?: string
}

/**
 * Thin, theme-aware wrapper around echarts. Lazily inits on mount, resizes via ResizeObserver,
 * re-registers the Gencore theme when the color theme changes and disposes on unmount.
 */
export function EChart({
  option,
  height = 280,
  ariaLabel,
  loading,
  onInit,
  className,
}: EChartProps) {
  const ref = useRef<HTMLDivElement>(null)
  const chartRef = useRef<ECharts | null>(null)
  const { resolved } = useTheme()

  useEffect(() => {
    const el = ref.current
    if (!el) return
    registerGencoreTheme()
    const chart = echarts.init(el, GENCORE_THEME, { renderer: 'canvas' })
    chartRef.current = chart
    onInit?.(chart)
    const ro = new ResizeObserver(() => chart.resize())
    ro.observe(el)
    return () => {
      ro.disconnect()
      chart.dispose()
      chartRef.current = null
    }
    // Re-init on theme change so the registered theme's new palette is picked up.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [resolved])

  useEffect(() => {
    chartRef.current?.setOption(option, { notMerge: true, lazyUpdate: true })
  }, [option, resolved])

  useEffect(() => {
    const c = chartRef.current
    if (!c) return
    if (loading) c.showLoading('default', { text: '', color: 'var(--color-primary)' })
    else c.hideLoading()
  }, [loading, resolved])

  return (
    <div
      ref={ref}
      role="img"
      aria-label={ariaLabel}
      className={className}
      style={{ width: '100%', height, minWidth: 0 }}
    />
  )
}
