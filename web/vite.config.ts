/// <reference types="vitest/config" />
import react from '@vitejs/plugin-react'
import { writeFileSync } from 'node:fs'
import { defineConfig } from 'vite'
import type { Plugin } from 'vite'

/** dist/.keep is committed so the Go embed (web/embed.go) compiles on a fresh clone; Vite empties
 *  dist on every build, so the marker is recreated here. */
const keepMarker = (): Plugin => ({
  name: 'gencore-keep-marker',
  closeBundle() {
    writeFileSync('dist/.keep', '')
  },
})

// https://vite.dev/config/
export default defineConfig({
  plugins: [react(), keepMarker()],
  server: { port: 5173, proxy: { '/api': 'http://127.0.0.1:8080' } },
  build: {
    // echarts/zrender alone are ~590 kB minified; they live in their own cached chunk below.
    chunkSizeWarningLimit: 650,
    rollupOptions: {
      // Two single-page apps share the design system: the appliance UI and Gencore Central.
      input: { appliance: 'index.html', central: 'central.html' },
      output: {
        // Keep the chart engine in its own long-lived chunk (Rolldown API in Vite 8).
        advancedChunks: {
          groups: [{ name: 'echarts', test: /node_modules[\\/](echarts|zrender)[\\/]/ }],
        },
      },
    },
  },
  test: {
    environment: 'jsdom',
    globals: true,
    setupFiles: ['./src/test/setup.ts'],
    css: false,
  },
})
