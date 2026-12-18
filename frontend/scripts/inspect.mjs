// Visual inspection: drives a real mission through the UI and captures every screen.
// usage: node scripts/inspect.mjs [baseUrl] [outDir] [scenario]
import { chromium } from '@playwright/test'
import fs from 'node:fs'

const base = process.argv[2] ?? 'http://127.0.0.1:5173'
const out = process.argv[3] ?? 'screenshots'
const scenario = process.argv[4] ?? 'success'
fs.mkdirSync(out, { recursive: true })

const browser = await chromium.launch()
const page = await browser.newPage({ viewport: { width: 1680, height: 1050 } })
const errors = []
page.on('console', (m) => m.type() === 'error' && errors.push(m.text()))
page.on('pageerror', (e) => errors.push(String(e)))

await page.goto(base + '/')
await page.waitForSelector('[data-testid=dashboard]')
await page.screenshot({ path: `${out}/01-dashboard-before.png`, fullPage: true })

await page.selectOption('select[aria-label=Scenario]', scenario)
await page.selectOption('[data-testid=speed]', '8')
await page.click('[data-testid=start-demo]')
await page.waitForSelector('[data-testid=mission-control]', { timeout: 60000 })
await page.waitForTimeout(6000)
await page.screenshot({ path: `${out}/02-mission-running.png`, fullPage: true })

const t0 = Date.now()
let approvalShot = false
while (Date.now() - t0 < 240000) {
  const status = await page.locator('header').innerText()
  if (await page.locator('[data-testid=approve]').first().isVisible().catch(() => false)) {
    if (!approvalShot) {
      await page.screenshot({ path: `${out}/03-mission-approval.png`, fullPage: true })
      approvalShot = true
    }
    await page.locator('[data-testid=approve]').first().click({ timeout: 3000 }).catch(() => {})
    await page.waitForTimeout(2500)
  }
  if (/Completed|Blocked|Failed/.test(status)) break
  await page.waitForTimeout(1000)
}
await page.waitForTimeout(2000)
await page.screenshot({ path: `${out}/04-mission-done.png`, fullPage: true })

const pages = ['assets', 'graph', 'threats', 'vulnerabilities', 'recovery', 'restart', 'assurance', 'agents', 'approvals', 'evidence', 'settings', '']
for (const [i, p] of pages.entries()) {
  await page.goto(`${base}/${p}`)
  await page.waitForTimeout(2200)
  await page.screenshot({ path: `${out}/${String(i + 5).padStart(2, '0')}-${p || 'dashboard-after'}.png`, fullPage: true })
}
console.log(JSON.stringify({ errors: errors.slice(0, 20), errorCount: errors.length }, null, 1))
await browser.close()
