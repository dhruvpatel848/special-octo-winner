import { chromium } from '@playwright/test'
const b = await chromium.launch(); const p = await b.newPage({ viewport: { width: 1680, height: 1050 } })
const errs = []; p.on('pageerror', (e) => errs.push(String(e))); p.on('console', (m) => m.type() === 'error' && errs.push(m.text()))
await p.goto('http://127.0.0.1:5173/graph'); await p.waitForTimeout(4000)
await p.screenshot({ path: '../screenshots/17-graph-gcp.png' })
await p.goto('http://127.0.0.1:5173/assets'); await p.waitForTimeout(2500)
await p.screenshot({ path: '../screenshots/18-assets-gcp.png' })
console.log(JSON.stringify({ errs }))
await b.close()
