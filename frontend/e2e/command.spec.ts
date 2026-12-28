import { expect, test } from '@playwright/test'

test('command overview exposes the source and lets a mobile observer explore the twin', async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 850 })
  await page.goto('/')
  const overview = page.getByTestId('command')
  await expect(overview.getByRole('heading', { name: 'Defence command' })).toBeVisible()
  await expect(overview.getByText('Synthetic reference', { exact: true }).first()).toBeVisible()
  await expect(overview.getByText('Verified prevention is unmeasured in this scope.')).toBeVisible()
  await expect(page.getByTestId('start-demo')).toHaveCount(0)

  const focus = page.getByRole('combobox', { name: 'Focus on' })
  const previous = await focus.inputValue()
  const options = await focus.locator('option').allTextContents()
  expect(options.length).toBeGreaterThan(1)
  await focus.selectOption({ index: 1 })
  await expect(focus).not.toHaveValue(previous)
  await expect(page.getByTestId('command-twin').getByText(options[1], { exact: true }).first()).toBeVisible()
  const width = await page.evaluate(() => document.documentElement.scrollWidth)
  expect(width).toBeLessThanOrEqual(375)

  const navigation = page.getByRole('navigation', { name: 'Main' })
  await expect(navigation.getByRole('link')).toHaveCount(16)
  await expect(navigation.getByText('More')).toHaveCount(0)
  await navigation.getByRole('button', { name: 'Next destinations' }).click()
  await expect(navigation.getByRole('button', { name: 'Previous destinations' })).toBeEnabled()
  await page.getByRole('link', { name: 'Mission lab' }).click()
  await expect(page.getByTestId('start-demo')).toBeVisible()
})

test('an unavailable refresh keeps the prior snapshot visibly stale', async ({ page }) => {
  await page.goto('/')
  await expect(page.getByTestId('command-twin')).toBeVisible()
  await page.route('**/api/command', route => route.fulfill({ status: 503, json: { detail: 'Unavailable' } }))
  await expect(page.getByRole('alert')).toContainText('Showing the last received snapshot.', { timeout: 20_000 })
  await expect(page.getByText('Posture unconfirmed', { exact: true })).toBeVisible()
  await expect(page.getByTestId('command-twin')).toBeVisible()
})

test('the overview observes a policy-authorized sandbox result without an approval', async ({ page }) => {
  const viewer = process.env.DEFENCE_VIEWER_TOKEN
  test.skip(process.env.COMMAND_AUTOMATION_E2E !== '1' || !viewer, 'Requires a separately armed sandbox and viewer credentials.')
  const recovery = process.env.DEFENCE_SANDBOX_PROFILE === 'recovery'
  await page.goto('/defence')
  await page.getByLabel('Access token').fill(viewer!)
  await page.getByRole('button', { name: 'Connect', exact: true }).click()
  await expect(page.getByRole('heading', { name: 'Enrolled services' })).toBeVisible()
  await page.getByRole('link', { name: 'Overview', exact: true }).click()
  const sandbox = page.getByRole('region', { name: 'Sandbox defence' })
  await expect(sandbox.getByText(recovery ? 'Private service recovery' : 'Public access closure', { exact: true })).toBeVisible()
  await expect(sandbox.getByText(/^verified$/i)).toBeVisible()
  await expect(sandbox.getByText(/Public access closed · private service healthy/)).toBeVisible()
  await expect(sandbox.getByText(/Worker last succeeded/)).toBeVisible()
  const response = await page.request.get('/api/defence', { headers: { Authorization: `Bearer ${viewer}` } })
  const { actions } = await response.json()
  expect(actions).toHaveLength(1)
  expect(actions[0]).toMatchObject({ state: 'verified', requested_by: 'sandbox-policy', approved_by: 'sandbox-policy' })
})

test('dashboard and exports use recorded alerts only', async ({ page }) => {
  await page.goto('/')
  await expect(page.locator('.metrics a')).toHaveCount(5)
  await page.getByLabel('Alert period').selectOption('168')
  await expect(page.locator('.queue')).toBeVisible()
  await page.getByRole('link',{name:'Check Alerts'}).click()
  await expect(page.locator('.queue')).toBeVisible()
  const alerts = await (await page.request.get('/api/alerts')).json()
  const since=Date.now()-24*3600*1000
  const rows=alerts.filter((row:{ts:string})=>Date.parse(row.ts)>=since && Date.parse(row.ts)<=Date.now())
  await expect(page.locator('.queue tbody tr')).toHaveCount(rows.length)
  const download=page.getByRole('button',{name:'Export alerts'})
  if(rows.length){
    const pending=page.waitForEvent('download')
    await download.click()
    const file=await pending
    const {readFile}=await import('node:fs/promises')
    expect(JSON.parse(await readFile(await file.path(),'utf8')).alerts).toEqual(rows)
  } else await expect(download).toBeDisabled()
  await page.setViewportSize({width:375,height:812})
  expect(await page.locator('main').evaluate(el=>el.scrollWidth<=el.clientWidth)).toBe(true)
})

test('diagnostics prioritizes real findings without a geographic fallback',async({page})=>{
  await page.goto('/diagnostics')
  const panel=page.getByTestId('priority-exposures')
  await expect(panel).toBeVisible()
  await expect(page.getByText(/Threat Heatmap|Mumbai, India/)).toHaveCount(0)
  const {investigation_table:items}=await (await page.request.get('/api/soc/executive')).json()
  const rows=panel.getByRole('link')
  expect(items.length).toBeGreaterThan(0)
  await expect(rows).toHaveCount(Math.min(items.length,6))
  const item=items[0]
  await expect(rows.first()).toContainText(item.title)
  await expect(rows.first()).toHaveAttribute('href',(item.kind==='finding'?'/vulnerabilities':'/threats')+'?id='+encodeURIComponent(item.id))
  await rows.first().click()
  await expect(page.getByRole('dialog')).toContainText(item.title)
})

test('all workspaces are direct navigation destinations at laptop size', async ({page}) => {
  await page.setViewportSize({ width: 1280, height: 720 })
  await page.goto('/')
  const links = page.getByRole('navigation').getByRole('link').filter({hasNotText:'Emberwatch'})
  await expect(page.getByRole('link',{name:'Emberwatch home'})).toHaveAttribute('href','/')
  await expect(page.getByRole('navigation', {name:'Main'}).getByRole('link')).toHaveCount(10)
  await expect(links).toHaveCount(16)
  await page.evaluate(() => document.fonts.ready)
  await expect(links.last()).toBeInViewport({ratio:1})
  for (const link of await links.all()) {
    const href = await link.getAttribute('href')
    await link.click()
    await expect(page).toHaveURL('http://127.0.0.1:5173'+href)
    await expect(link).toHaveAttribute('aria-current','page')
    await expect(page.getByText('Something went wrong rendering this screen', {exact:false})).toHaveCount(0)
  }
})
