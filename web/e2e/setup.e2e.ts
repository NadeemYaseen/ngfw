import { expect, test } from '@playwright/test'
import { adminState } from '../playwright.config.ts'
import { admin, expectAccessible, settled } from './helpers.ts'

test('first boot: the setup wizard sets the administrator password and signs in', async ({
  page,
}) => {
  await page.goto('/')
  await expect(page).toHaveURL(/\/setup$/)
  await expect(page.getByRole('heading', { name: 'Welcome to Gencore NGFW' })).toBeVisible()
  await settled(page)
  await expectAccessible(page, 'setup, step 1')
  await expect(page).toHaveScreenshot('setup.png')

  await page.getByRole('button', { name: 'Next' }).click()
  await expect(page.getByLabel('Administrator account')).toHaveValue(admin.username)
  await page.getByLabel('Password', { exact: true }).fill('short')
  await expect(page.getByRole('alert')).toHaveText(/at least 12 characters/i)
  const submit = page.getByRole('button', { name: 'Set password and sign in' })
  await expect(submit).toBeDisabled()
  await page.getByLabel('Password', { exact: true }).fill(admin.password)
  await page.getByLabel('Confirm password').fill(admin.password)
  await expectAccessible(page, 'setup, step 2')
  await submit.click()
  await expect(page).toHaveURL(/\/dashboard$/)

  await page.context().storageState({ path: adminState })
})
