import { expect, test } from '@playwright/test'
import { admin, expectAccessible, settled } from './helpers.ts'

test('a policy and a zone added to the candidate are committed as a new version', async ({
  page,
}) => {
  // A fresh appliance has no firewall policy: the page offers to create one with a first zone.
  await page.goto('/policy/zones')
  await settled(page)
  await expect(page.getByRole('heading', { name: 'No firewall policy yet' })).toBeVisible()
  await expectAccessible(page, 'zones without a policy')
  await page.getByRole('button', { name: 'Create policy' }).click()
  await expect(page.getByRole('cell', { name: 'lan', exact: true })).toBeVisible()

  await page.getByRole('button', { name: 'Add zone' }).click()
  const dialog = page.getByRole('dialog')
  await expect(dialog).toBeVisible()
  await expectAccessible(page, 'the zone dialog')
  await dialog.getByLabel('Name').fill('e2e-guests')
  await dialog.getByRole('button', { name: 'Save to candidate' }).click()
  await expect(dialog).toBeHidden()
  await expect(page.getByRole('cell', { name: 'e2e-guests', exact: true })).toBeVisible()

  await page.goto('/system/config')
  await settled(page)
  const versions = page.getByRole('table', { name: 'Versions' })
  const before = await versions.getByRole('row').count()
  await page.getByRole('button', { name: 'Commit' }).click()
  await expect(page.getByText(/Committed as version \d+/)).toBeVisible()
  await expect(versions.getByRole('row')).toHaveCount(before + 1)

  await page.goto('/policy/zones')
  await expect(page.getByRole('cell', { name: 'e2e-guests', exact: true })).toBeVisible()
  await settled(page)
  await expect(page).toHaveScreenshot('zones.png')
  await page.evaluate(() => localStorage.setItem('gencore.theme', 'dark'))
  await page.reload()
  await expect(page.getByRole('cell', { name: 'e2e-guests', exact: true })).toBeVisible()
  await settled(page)
  await expect(page).toHaveScreenshot('zones-dark.png')
  await page.evaluate(() => localStorage.removeItem('gencore.theme'))
})

test.describe('signed out', () => {
  // A session of its own: signing out must not end the one the other tests share.
  test.use({ storageState: { cookies: [], origins: [] } })

  test('sign-in with a wrong password fails; with the right one it works; sign-out', async ({
    page,
  }) => {
    await page.goto('/dashboard')
    await expect(page).toHaveURL(/\/login/)
    await settled(page)
    await expectAccessible(page, 'the sign-in page')
    await expect(page).toHaveScreenshot('login.png')

    await page.getByLabel('User name').fill(admin.username)
    await page.getByLabel('Password').fill('not-the-password')
    await page.getByRole('button', { name: 'Sign in' }).click()
    await expect(page.getByRole('alert')).toBeVisible()
    await expect(page).toHaveURL(/\/login/)
    await expectAccessible(page, 'the sign-in page with an error')

    await page.getByLabel('Password').fill(admin.password)
    await page.getByRole('button', { name: 'Sign in' }).click()
    await expect(page).toHaveURL(/\/dashboard$/)

    await page.getByRole('button', { name: 'Log out' }).click()
    await expect(page).toHaveURL(/\/login/)
    await page.goto('/system/config')
    await expect(page).toHaveURL(/\/login/)
  })

  test('the IPDR portal has its own sign-in page', async ({ page }) => {
    await page.goto('/ipdr/cases')
    await expect(page).toHaveURL(/\/ipdr\/login$/)
    await settled(page)
    await expectAccessible(page, 'the IPDR sign-in page')
    await page.getByLabel('User name').fill(admin.username)
    await page.getByLabel('Password').fill(admin.password)
    await page.getByRole('button', { name: 'Sign in' }).click()
    await expect(page).toHaveURL(/\/ipdr\/cases$/)
    await expect(page.getByRole('heading', { level: 1 })).toBeVisible()
  })
})
