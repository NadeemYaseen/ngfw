import AxeBuilder from '@axe-core/playwright'
import { expect, type Page } from '@playwright/test'

export const admin = { username: 'admin', password: 'e2e-Password-123' }

/**
 * The accessibility audit (UI-10): WCAG 2.1 A and AA rules of axe-core on what the page shows
 * now. Any violation fails, with the rule, its impact and the elements it found.
 */
export async function expectAccessible(page: Page, what: string) {
  const result = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
    .analyze()
  const found = result.violations.map(
    (v) =>
      `${v.id} (${v.impact}): ${v.help}\n` +
      v.nodes
        .slice(0, 5)
        .map(
          (n) => `    ${n.target.join(' ')}: ${n.failureSummary?.split('\n').slice(1).join('; ')}`,
        )
        .join('\n'),
  )
  expect(found, `accessibility violations on ${what}`).toEqual([])
}

/** Waits until the page has no loading indicator, so a screenshot or audit sees its content. */
export async function settled(page: Page) {
  await page.waitForLoadState('networkidle')
  await expect(page.locator('[aria-busy="true"]')).toHaveCount(0)
}
