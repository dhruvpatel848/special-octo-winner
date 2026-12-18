import { chromium } from '@playwright/test'
const b = await chromium.launch(); const p = await b.newPage({ viewport: { width: 1500, height: 950 } })
const logs = []; p.on('console', (m) => m.type() !== 'debug' && logs.push(m.type() + ': ' + m.text().slice(0, 300))); p.on('pageerror', (e) => logs.push('PAGEERROR ' + e))
await p.goto('http://127.0.0.1:5173/mission'); await p.waitForTimeout(2500)
await p.evaluate(() => {
  window.__mut = 0
  new MutationObserver((ms) => { for (const m of ms) for (const n of m.removedNodes) if (n.querySelector && (n.matches?.('[data-testid=approval-card]') || n.querySelector('[data-testid=approval-card]'))) window.__mut++ }).observe(document.body, { childList: true, subtree: true })
})
await p.selectOption('[data-testid=speed]', '8'); await p.click('[data-testid=start-demo]')
await p.waitForSelector('[data-testid=approve]', { timeout: 90000 })
for (let i = 0; i < 6; i++) { await p.waitForTimeout(500); console.log('cards', await p.locator('[data-testid=approval-card]').count(), 'removed', await p.evaluate(() => window.__mut)) }
console.log(logs.slice(0, 20).join('\n'))
await b.close()
