// Screenshots of the live-host screens. Usage: node scripts/shot-live.mjs [prefix] [pages...]
import { chromium } from '@playwright/test'
const prefix = process.argv[2] ?? 'idle'
const pages = (process.argv.slice(3).length ? process.argv.slice(3) : ['home', 'graph', 'mission']).map((x) => (x === 'home' ? '/' : '/' + x.replace(/^.*\//, '')))
const b = await chromium.launch()
const p = await b.newPage({ viewport: { width: 1680, height: 1050 } })
const errs = []
p.on('pageerror', (e) => errs.push(String(e)))
p.on('console', (m) => m.type() === 'error' && errs.push(m.text()))
for (const path of pages) {
  await p.goto(`http://127.0.0.1:5173${path}`)
  await p.waitForTimeout(path === '/' ? 7000 : 4500)
  const name = path === '/' ? 'dashboard' : path.slice(1).replace(/\//g, '-')
  await p.screenshot({ path: `../screenshots/live/${prefix}-${name}.png`, fullPage: path === '/' })
}
if (pages.includes('/graph')) {
  await p.goto('http://127.0.0.1:5173/graph')
  await p.waitForTimeout(3500)
  const pos = await p.evaluate(() => { const c = window.__cy; const n = c.nodes('.server')[0]; const r = n.renderedPosition(); const box = c.container().getBoundingClientRect(); return { x: box.left + r.x, y: box.top + r.y } })
  await p.mouse.move(pos.x, pos.y)
  await p.waitForTimeout(800)
  await p.screenshot({ path: `../screenshots/live/${prefix}-graph-hover.png` })
}
console.log(JSON.stringify({ errs: errs.slice(0, 10) }))
await b.close()
