import { chromium } from '@playwright/test'
const b = await chromium.launch(); const p = await b.newPage({ viewport: { width: 1500, height: 950 } })
const logs = []; p.on('console', (m) => logs.push(m.type() + ': ' + m.text()))
await p.goto('http://127.0.0.1:5173/graph'); await p.waitForTimeout(3000)
console.log(await p.evaluate(() => { const c = window.__cy; if (!c) return 'no cy'; const bb = c.elements().boundingBox(); return JSON.stringify({ n: c.nodes().length, e: c.edges().length, w: c.width(), h: c.height(), zoom: c.zoom(), pan: c.pan(), bb, vis: c.nodes().filter(n=>n.visible()).length }) }))
console.log(logs.filter(l => !l.includes('React DevTools')).slice(0, 15).join('\n'))
await b.close()
