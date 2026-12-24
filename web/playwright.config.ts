import { defineConfig, devices } from '@playwright/test'

/**
 * End-to-end tests (UI-10, ADR-0097): the agent binary with the web UI embedded, started fresh
 * for each run (e2e/agent.sh), driven by Chromium. `e2e/run.sh` runs them in the pinned
 * Playwright container so screenshots compare across machines.
 */
const port = Number(process.env.GENCORE_E2E_PORT ?? 18080)
const browser = { ...devices['Desktop Chrome'], viewport: { width: 1280, height: 800 } }

/** The administrator's session, left by the setup project for the others. */
export const adminState = 'e2e/out/admin.json'

export default defineConfig({
  testDir: 'e2e',
  testMatch: '**/*.e2e.ts',
  // One agent, one appliance configuration.
  fullyParallel: false,
  workers: 1,
  forbidOnly: !!process.env.CI,
  retries: 0,
  reporter: process.env.CI
    ? [['list'], ['html', { open: 'never', outputFolder: 'e2e/out/report' }]]
    : 'list',
  outputDir: 'e2e/out/results',
  snapshotPathTemplate: '{testDir}/__screenshots__/{testFileName}/{arg}{ext}',
  expect: {
    toHaveScreenshot: { maxDiffPixelRatio: 0.002, animations: 'disabled', caret: 'hide' },
  },
  use: {
    baseURL: `http://127.0.0.1:${port}`,
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
    locale: 'en-GB',
    timezoneId: 'UTC',
  },
  projects: [
    // The first-boot wizard on the fresh agent; it leaves the administrator's session behind.
    { name: 'setup', testMatch: 'setup.e2e.ts', use: browser },
    {
      name: 'chromium',
      testIgnore: 'setup.e2e.ts',
      dependencies: ['setup'],
      use: { ...browser, storageState: adminState },
    },
  ],
  webServer: {
    command: `sh e2e/agent.sh ${port}`,
    url: `http://127.0.0.1:${port}/`,
    reuseExistingServer: false,
    timeout: 30_000,
    // The agent logs to e2e/out/agent.log (e2e/agent.sh).
    stdout: 'ignore',
    stderr: 'pipe',
  },
})
