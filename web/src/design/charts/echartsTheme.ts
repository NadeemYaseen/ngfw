import * as echarts from 'echarts/core'

export const GENCORE_THEME = 'gencore'

function cssVar(name: string, fallback: string): string {
  if (typeof window === 'undefined') return fallback
  const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim()
  return v || fallback
}

/** Reads the current token values and (re)registers the echarts theme. Call on theme change. */
export function registerGencoreTheme(): void {
  const palette = [1, 2, 3, 4, 5, 6, 7, 8].map((i) => cssVar(`--chart-${i}`, '#0f5fd6'))
  const text = cssVar('--color-text', '#1b2230')
  const muted = cssVar('--color-text-muted', '#5a6578')
  const grid = cssVar('--chart-grid', '#e2e8f0')
  const axis = cssVar('--chart-axis', '#5a6578')
  const surface = cssVar('--color-surface', '#ffffff')
  const border = cssVar('--color-border', '#d7dee8')
  const font = cssVar('--font-sans', 'system-ui, sans-serif')

  echarts.registerTheme(GENCORE_THEME, {
    color: palette,
    backgroundColor: 'transparent',
    textStyle: { color: text, fontFamily: font, fontSize: 12 },
    title: { textStyle: { color: text, fontWeight: 600, fontSize: 14 } },
    legend: { textStyle: { color: muted }, icon: 'roundRect', itemWidth: 10, itemHeight: 10 },
    tooltip: {
      backgroundColor: surface,
      borderColor: border,
      textStyle: { color: text, fontSize: 12 },
      extraCssText: 'box-shadow: 0 4px 12px rgba(16,24,40,.12); border-radius: 8px;',
    },
    categoryAxis: {
      axisLine: { lineStyle: { color: grid } },
      axisTick: { show: false },
      axisLabel: { color: axis },
      splitLine: { show: false },
    },
    valueAxis: {
      axisLine: { show: false },
      axisTick: { show: false },
      axisLabel: { color: axis },
      splitLine: { lineStyle: { color: grid, type: 'dashed' } },
    },
    timeAxis: {
      axisLine: { lineStyle: { color: grid } },
      axisTick: { show: false },
      axisLabel: { color: axis },
      splitLine: { show: false },
    },
    line: { smooth: false, symbol: 'none', lineStyle: { width: 2 } },
    bar: { itemStyle: { borderRadius: [4, 4, 0, 0] }, barMaxWidth: 28 },
  })
}
