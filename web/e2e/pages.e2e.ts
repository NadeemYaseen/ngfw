import { expect, test } from '@playwright/test'
import { expectAccessible, settled } from './helpers.ts'

// Every page of the navigation, as the administrator of a fresh appliance sees it: it renders
// inside the shell with its title, throws nothing, and passes the accessibility audit.
const pages: [string, string][] = [
  ['/dashboard', 'Dashboard'],
  ['/network', 'Interfaces'],
  ['/network/routes', 'Static routes'],
  ['/network/routing', 'Routing'],
  ['/network/vpn', 'VPN'],
  ['/network/dhcp', 'DHCP'],
  ['/network/dns', 'DNS'],
  ['/network/advanced', 'Network advanced'],
  ['/policy', 'Rules'],
  ['/policy/zones', 'Zones'],
  ['/policy/objects', 'Objects'],
  ['/policy/nat', 'NAT'],
  ['/policy/profiles', 'Profiles'],
  ['/policy/queues', 'Queues'],
  ['/policy/wan-routes', 'WAN routes'],
  ['/policy/connections', 'Connections'],
  ['/policy/defaults', 'Policy defaults'],
  ['/policy/users', 'Network users'],
  ['/applications', 'Applications'],
  ['/threats', 'Threats'],
  ['/clients', 'Clients'],
  ['/forensics', 'Forensics'],
  ['/ipdr', 'IPDR overview'],
  ['/ipdr/search', 'IPDR search'],
  ['/ipdr/subscribers', 'IPDR subscribers'],
  ['/ipdr/cases', 'IPDR cases'],
  ['/ipdr/searches', 'IPDR search log'],
  ['/ipdr/capacity', 'IPDR capacity'],
  ['/ipdr/verify', 'IPDR verification'],
  ['/ipdr/settings', 'IPDR settings'],
  ['/system', 'System overview'],
  ['/system/config', 'Configuration'],
  ['/system/users', 'Users'],
  ['/system/api-keys', 'API keys'],
  ['/system/backup', 'Backup'],
  ['/system/audit', 'Audit log'],
  ['/system/notifications', 'Notifications'],
  ['/system/account', 'Account'],
  ['/system/hardware', 'Hardware'],
  ['/system/about', 'About'],
  ['/system/management', 'Management access'],
  ['/system/snmp', 'SNMP'],
  ['/system/logging', 'Logging'],
  ['/system/central', 'Central'],
  ['/system/updates', 'Updates'],
  ['/system/support', 'Support'],
]

for (const [path, name] of pages) {
  test(`${name} (${path})`, async ({ page }) => {
    const errors: string[] = []
    page.on('pageerror', (e) => errors.push(e.message))
    await page.goto(path)
    await expect(page).toHaveURL(new RegExp(`${path}$`))
    await expect(page.getByRole('main')).toBeVisible()
    await expect(page.getByRole('heading', { level: 1 })).toBeVisible()
    await settled(page)
    await expectAccessible(page, path)
    expect(errors, `uncaught errors on ${path}`).toEqual([])
  })
}

test('an unknown page says so inside the application shell', async ({ page }) => {
  await page.goto('/no-such-page')
  await expect(page.getByRole('navigation').first()).toBeVisible()
  await expect(page.getByRole('heading', { level: 1 })).toBeVisible()
})

for (const path of ['/dashboard', '/policy/zones', '/system/config']) {
  test(`${path} in the dark theme`, async ({ page }) => {
    await page.addInitScript(() => localStorage.setItem('gencore.theme', 'dark'))
    await page.goto(path)
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark')
    await settled(page)
    await expectAccessible(page, `${path} in the dark theme`)
  })
}
