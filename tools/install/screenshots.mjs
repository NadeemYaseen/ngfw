// Captures the screenshots of docs/guide/admin-guide.md from a running appliance UI.
//   SET=demo: a populated appliance (tools/demo/demo-a.sh up; traffic, apps, ids)
//   SET=fresh: an appliance right after tools/install/install.sh
//   SET=vpn: the VPN page of an appliance with a WireGuard tunnel
//   SET=pages: the Applications, Diagnostics and Notifications pages
//   SET=nat: the NAT log of an appliance with NAT traffic (NAT_PUBLIC = its public address)
//   SET=routing: Network › Dynamic routing of an appliance with a BGP session up
// Run (Playwright's image; documentation tooling only):
//   docker run --rm --network host -v "$PWD:/w" -e SET=demo -e UI=http://127.0.0.1:18082 \
//     -e PASS=... -e OUT=/w/docs/guide/img mcr.microsoft.com/playwright:v1.49.1-noble \
//     sh -c 'cd /tmp && npm i --no-save playwright@1.49.1 >/dev/null && cp /w/tools/install/screenshots.mjs . && node screenshots.mjs'
import { chromium } from 'playwright'

const UI = process.env.UI ?? 'http://127.0.0.1:18082'
const PASS = process.env.PASS
const OUT = process.env.OUT ?? 'docs/guide/img'
const SET = process.env.SET ?? 'demo'

const browser = await chromium.launch()
const page = await browser.newPage({ viewport: { width: 1440, height: 900 }, ignoreHTTPSErrors: true })
page.setDefaultTimeout(20000)

async function shot(name, path, { wait, action, full = false } = {}) {
  if (path) await page.goto(UI + path, { waitUntil: 'networkidle' })
  if (wait) await page.getByText(wait, { exact: false }).first().waitFor()
  if (action) await action()
  await page.waitForTimeout(1000)
  await page.screenshot({ path: `${OUT}/${name}.png`, fullPage: full })
  console.log('captured', name)
}

async function login() {
  await page.goto(UI + '/login', { waitUntil: 'networkidle' })
  await page.getByLabel('User name').fill('admin')
  await page.getByLabel('Password').fill(PASS)
  await page.getByRole('button', { name: 'Sign in' }).click()
  await page.waitForURL('**/dashboard')
}

if (SET === 'fresh') {
  await shot('01-login', '/login', { wait: 'Sign in' })
  await login()
  await shot('03-interfaces', '/network')
  await shot('04-routes', '/network/routes')
  await shot('05b-rules-initial', '/policy')
  await shot('10-nat', '/policy/nat')
  await shot('11-profiles', '/policy/profiles', { full: true })
  await shot('15b-threats-inspection', '/threats')
  await shot('17-system', '/system', { full: true })
} else if (SET === 'vpn') {
  // WireGuard (ADR-0040) on an appliance with a tunnel: the page, then a client being created
  // (the candidate it leaves is discarded at the end).
  await login()
  await shot('28-vpn', '/network/vpn', { wait: 'Appliance public key', full: true })
  await page.getByRole('button', { name: 'Add client' }).first().click()
  await page.getByRole('dialog').getByLabel('Name').fill('laptop-anna')
  await shot('29-vpn-client', null, { wait: 'Tunnel address of the client' })
  await page.getByRole('dialog').getByRole('button', { name: 'Create client' }).click()
  await shot('30-vpn-client-config', null, { wait: 'Configuration for laptop-anna' })
  await page.getByRole('dialog').getByRole('button', { name: 'Close' }).last().click()
  await page.goto(UI + '/system/config', { waitUntil: 'networkidle' })
  await page.getByRole('button', { name: 'Discard' }).click()
  const confirm = page.getByRole('dialog').getByRole('button', { name: /Discard/ })
  if (await confirm.count()) await confirm.click()
} else if (SET === 'pages') {
  // Applications (UI-07), Diagnostics (ADR-0045) and Notifications (ADR-0044).
  await login()
  await shot('31-applications', '/applications?window=24h', { wait: 'Five largest', full: true })
  await page.goto(UI + '/forensics', { waitUntil: 'networkidle' })
  await page.getByLabel('Host or address').fill('10.2.0.10')
  await page.getByRole('button', { name: 'Ping' }).click()
  await shot('32-diagnostics', null, { wait: 'packet loss', full: true })
  await shot('33-notifications', '/system/notifications', { wait: 'E-mail notifications' })
} else if (SET === 'routing') {
  // Network › Dynamic routing (ADR-0048) on an appliance with a BGP session up.
  await login()
  await shot('34-routing', '/network/routing', { wait: 'Established', full: true })
} else if (SET === 'nat') {
  // NAT log (ADR-0039) on an appliance with NAT traffic: one public address, recent time.
  await login()
  const at = new Date(Date.now() - 60_000 - new Date().getTimezoneOffset() * 60_000).toISOString().slice(0, 19)
  await shot('26-nat-log', `/clients?view=nat&public=${process.env.NAT_PUBLIC ?? ''}`, { wait: 'NAT translations', full: true })
  await shot('27-nat-log-at', `/clients?view=nat&public=${process.env.NAT_PUBLIC ?? ''}&at=${at}`, { wait: 'NAT translations' })
  await shot('14b-sessions-public', '/clients?view=sessions&window=1h', { wait: 'Public' })
} else {
  await login()
  await shot('02-dashboard', '/dashboard', { full: true })
  await shot('05-rules', '/policy', { wait: 'Hits' })
  await shot('06-rule-edit', null, {
    action: async () => {
      await page.getByRole('button', { name: /^Edit / }).first().click()
      await page.getByRole('dialog').waitFor()
    },
  })
  await page.keyboard.press('Escape')
  await shot('07-zones', '/policy/zones')
  await shot('08-objects', '/policy/objects')
  await shot('09-applications', null, {
    action: async () => {
      await page.getByRole('tab', { name: 'Applications' }).click()
    },
  })
  await shot('12-connections', '/policy/connections', { wait: 'Inside' })
  await shot('13-clients', '/clients')
  await shot('14-sessions', '/clients?view=sessions', { full: true })
  await shot('15-threats', '/threats', { full: true })
  await shot('16-configuration', '/system/config', { full: true })
  await shot('18-audit', '/system/audit')
  await shot('19-backup', '/system/backup')
  // A pending change: the banner, then Validate on the Configuration page; then discard it.
  await page.goto(UI + '/policy', { waitUntil: 'networkidle' })
  await page.getByRole('checkbox').nth(1).click()
  await shot('20-candidate-banner', null, { wait: 'Uncommitted changes' })
  await page.goto(UI + '/system/config', { waitUntil: 'networkidle' })
  await page.getByRole('button', { name: 'Validate' }).click()
  await shot('21-commit', null, { wait: 'The candidate is valid', full: true })
  await page.getByRole('button', { name: 'Discard' }).click()
  const confirm = page.getByRole('dialog').getByRole('button', { name: /Discard/ })
  if (await confirm.count()) await confirm.click()
  await page.waitForTimeout(1000)
  await shot('22-client-detail', '/clients/192.168.10.10', { full: true })
  await shot('23-dhcp', '/network/dhcp')
  await shot('24-users', '/system/users')
  await shot('25-account-mfa', '/system/account', { full: true })
}
await browser.close()
