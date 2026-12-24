import { expect, test, type Page } from '@playwright/test'

const API = 'http://127.0.0.1:8000'

function trackErrors(page: Page) {
  const errors: string[] = []
  page.on('console', (m) => m.type() === 'error' && errors.push(m.text()))
  page.on('pageerror', (e) => errors.push(String(e)))
  return errors
}

async function currentMission(page: Page) {
  const res = await page.request.get(`${API}/api/missions/current`)
  return (await res.json()) as { id: string; status: string } | null
}

/** Start a scenario in the mission lab and wait for a terminal state. */
async function runMission(page: Page, scenario: string, decision: 'approve' | 'reject' = 'approve') {
  await page.goto('/mission')
  await page.selectOption('select[aria-label=Scenario]', scenario)
  await page.selectOption('[data-testid=speed]', '8')
  const prevId = (await currentMission(page))?.id
  await page.getByTestId('start-demo').click()
  await page.getByTestId('mission-control').waitFor({ timeout: 60_000 })
  await expect.poll(async () => (await currentMission(page))?.id, { timeout: 60_000 }).not.toBe(prevId)

  const deadline = Date.now() + 240_000
  while (Date.now() < deadline) {
    const btn = page.getByTestId(decision).first()
    if (await btn.isVisible().catch(() => false)) {
      await btn.click({ timeout: 3000 }).catch(() => {}) // card may re-render mid-click
      await page.waitForTimeout(1500)
    }
    const m = await currentMission(page)
    if (m && ['completed', 'completed_with_warnings', 'blocked', 'failed', 'cancelled'].includes(m.status)) {
      const approvals = await (await page.request.get(`${API}/api/approvals`)).json()
      const decided = approvals.filter((a: any) => a.mission_id === m.id && a.status === (decision === 'approve' ? 'approved' : 'rejected')).length
      return { mission: m, decided }
    }
    await page.waitForTimeout(1000)
  }
  throw new Error(`mission ${scenario} did not finish in time`)
}

test.describe.configure({ mode: 'serial' })

test('all workspaces render without console errors', async ({ page }) => {
  const errors = trackErrors(page)
  const screens: [string, RegExp][] = [
    ['/', /Defence command/i],
    ['/diagnostics', /Security diagnostics/],
    ['/mission', /Live agentic workflow/],
    ['/assets', /Asset/],
    ['/graph', /Dependency/],
    ['/threats', /Threat Detection & Containment/],
    ['/vulnerabilities', /Vulnerab/],
    ['/recovery', /Recovery/],
    ['/restart', /Restart/],
    ['/assurance', /Independent Assurance/],
    ['/agents', /Agent/],
    ['/approvals', /Approval & Policy Center/],
    ['/evidence', /Evidence/],
    ['/settings', /Settings/],
  ]
  for (const [path, heading] of screens) {
    await page.goto(path)
    await expect(page.locator('main')).toContainText(heading)
  }
  await page.goto('/assets')
  await expect(page.getByTestId('gcp-discovery')).toBeVisible() // read-only GCP discovery panel
  await page.goto('/graph')
  await expect(page.getByRole('heading', {name:'Direct connections'})).toBeVisible()
  await page.locator('.network-hub button').click()
  const drawer = page.getByRole('dialog')
  await expect(drawer.getByText('Recommended actions',{exact:true})).toBeVisible()
  await drawer.getByRole('tab',{name:/Vulnerabilities/}).click()
  await expect(drawer.getByText('Vulnerabilities and exposure')).toBeVisible()
  await drawer.getByRole('tab',{name:/Connections/}).click()
  await drawer.locator('.asset-connection:enabled').first().click()
  await drawer.getByText('Back to previous asset').click()
  await expect(drawer.getByLabel('Search connections')).toBeVisible()
  await drawer.getByRole('tab',{name:/Attack paths/}).click()
  await expect(drawer.getByRole('heading',{name:'Predicted attack paths'})).toBeVisible()
  await page.keyboard.press('Escape')
  await page.locator('.network-group').first().click()
  await expect(page.getByRole('button',{name:'Show all',exact:true})).toBeVisible()
  await page.locator('.network-member [aria-label^="Focus "]').first().click()
  await page.getByRole('button',{name:'Reset view'}).click()
  await page.getByRole('tab',{name:'Full graph'}).click()
  await page.locator('.flow-row summary').first().click()
  await expect(page.locator('.flow-pairs button').first()).toBeVisible()
  await page.getByLabel('Search relationships').fill('no-matches-for-this-search')
  await expect(page.getByText(/No matching assets/)).toBeVisible()
  await page.getByLabel('Search relationships').clear()
  await page.getByRole('button',{name:'Node canvas'}).click()
  await expect(page.getByTestId('enterprise-graph').locator('canvas').first()).toBeVisible()
  await page.getByRole('tab',{name:/Attack paths/}).click()
  await expect(page.getByRole('heading',{name:'Predicted attack paths'})).toBeVisible()
  const routes=page.locator('.route-menu button')
  if (await routes.count()) {
    await routes.last().click()
    await expect(routes.last()).toHaveAttribute('aria-pressed','true')
    await page.locator('.route-hop summary').first().click()
    await expect(page.locator('.route-hop p').first()).toBeVisible()
    await page.locator('.route-step').last().click()
    await expect(page.getByRole('dialog')).toBeVisible()
    await page.keyboard.press('Escape')
  } else {
    await expect(page.getByText('No predicted paths reported.')).toBeVisible()
  }
  expect(errors).toEqual([])
})

test('policy simulator denies automated PLC shutdown', async ({ page }) => {
  await page.goto('/approvals')
  await page.getByTestId('sim-action').selectOption('shutdown')
  await page.getByTestId('sim-asset').selectOption('ot-plc-line1')
  await page.getByTestId('sim-evaluate').click()
  await expect(page.getByTestId('sim-result')).toContainText(/deny/i)
  await expect(page.getByTestId('sim-result')).toContainText(/prohibited/)
})

test('success scenario completes end to end with independent PASS', async ({ page }) => {
  const errors = trackErrors(page)
  const { mission, decided } = await runMission(page, 'success')
  expect(mission.status).toBe('completed')
  expect(decided).toBeGreaterThanOrEqual(1) // generated-agent activation gate
  await expect(page.getByTestId('stage-Mission Report')).toHaveAttribute('data-status', 'completed')
  await expect(page.getByTestId('recovery-clock')).toBeVisible()

  await page.goto('/assurance')
  await expect(page.getByTestId('assurance-verdict')).toContainText('PASS')
  await expect(page.locator('main')).toContainText('mission closure permitted')

  await page.goto('/agents')
  await expect(page.locator('main')).toContainText('ot-cipx-passive-parser')

  const report = await page.request.get(`${API}/api/missions/${mission.id}/report?format=json`)
  expect(report.ok()).toBeTruthy()
  const r = await report.json()
  expect(r.assurance.overall).toBe('PASS')

  await page.goto('/')
  const evidenceLink = page.getByRole('list').filter({ has: page.locator('a[href^="/evidence?id="]') }).locator('a').first()
  const evidenceTitle = await evidenceLink.innerText()
  await evidenceLink.click()
  await expect(page.getByRole('dialog')).toContainText(evidenceTitle)
  expect(errors).toEqual([])
})

test('critical-asset approval rejected blocks restart', async ({ page }) => {
  const { mission, decided } = await runMission(page, 'critical_approval', 'reject')
  expect(decided).toBeGreaterThanOrEqual(1)
  expect(['blocked', 'completed_with_warnings']).toContain(mission.status)
  await page.goto('/approvals')
  await expect(page.locator('main')).toContainText('Rejected')
})

test('patch failure rolls back and assurance blocks closure', async ({ page }) => {
  const { mission } = await runMission(page, 'patch_failure')
  expect(mission.status).toBe('blocked')
  await page.goto('/assurance')
  await expect(page.getByTestId('assurance-verdict')).toContainText('FAIL')
  await expect(page.locator('main')).toContainText('Mission closure BLOCKED')
})

test('recovery failure stops before restart', async ({ page }) => {
  const { mission } = await runMission(page, 'recovery_failure')
  expect(mission.status).toBe('blocked')
  await page.goto('/mission')
  await expect(page.getByTestId('stage-Trusted Cyber Recovery')).toHaveAttribute('data-status', 'blocked')
})

test('pause and resume a running mission', async ({ page }) => {
  await page.goto('/mission')
  await page.selectOption('select[aria-label=Scenario]', 'success')
  await page.selectOption('[data-testid=speed]', '1')
  await page.getByTestId('start-demo').click()
  await page.getByTestId('mission-control').waitFor()
  await page.waitForTimeout(3000)
  await page.getByTestId('pause').click()
  await expect.poll(async () => (await currentMission(page))?.status).toBe('paused')
  await page.getByTestId('resume').click()
  await expect.poll(async () => (await currentMission(page))?.status).toBe('running')
  await page.getByTestId('reset').click()
  await expect.poll(async () => (await currentMission(page))?.status ?? 'none', { timeout: 30_000 })
    .not.toBe('running')
})
