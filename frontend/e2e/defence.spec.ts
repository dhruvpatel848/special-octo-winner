import { expect, test, type Page } from '@playwright/test'

const requester = process.env.DEFENCE_REQUESTER_TOKEN
const approver = process.env.DEFENCE_APPROVER_TOKEN
const operator = process.env.DEFENCE_OPERATOR_TOKEN
const recovering = process.env.DEFENCE_SANDBOX_PROFILE === 'recovery'

test.use({ trace: 'off' })

async function connect(page: Page, token: string) {
  await page.getByLabel('Access token').fill(token)
  await page.getByRole('button', { name: 'Connect', exact: true }).click()
  await expect(page.getByRole('heading', { name: 'Enrolled services' })).toBeVisible()
}

test('sandbox intervention uses separate roles and verifies effective state', async ({ page }) => {
  test.skip(!requester || !approver || !operator, 'Requires a fresh sandbox ledger and three local access tokens.')
  if (!requester || !approver || !operator) return
  if (recovering) await page.setViewportSize({ width: 390, height: 844 })

  await page.goto('/defence')
  await expect(page.getByRole('heading', { name: 'Defence Console' })).toBeVisible()
  expect((await page.request.get('/api/defence')).status()).toBe(401)
  await page.getByLabel('Access token').fill('invalid-sandbox-token')
  await page.getByRole('button', { name: 'Connect', exact: true }).click()
  await expect(page.getByRole('alert')).toContainText('access token was rejected')
  await page.getByRole('button', { name: 'Disconnect' }).click()

  await connect(page, requester)
  const request = page.getByRole('button', { name: recovering ? /Request recovery for/ : /Request closure for/ }).first()
  await request.click()
  await expect(page.getByText('Awaiting approval', { exact: true })).toBeVisible()
  const approval = page.getByRole('button', { name: recovering ? 'Approve recovery' : 'Approve closure' })
  await expect(approval).toHaveCount(0)
  await expect(page.getByRole('button', { name: 'Emergency stop' })).toHaveCount(0)
  const requesterHeaders = { Authorization: `Bearer ${requester}` }
  const action = (await (await page.request.get('/api/defence', { headers: requesterHeaders })).json()).actions[0]
  expect((await page.request.post(`/api/defence/actions/${encodeURIComponent(action.id)}/approve`, {
    headers: requesterHeaders, data: {},
  })).status()).toBe(403)
  expect((await page.request.post('/api/defence/stop', { headers: requesterHeaders, data: {} })).status()).toBe(403)
  await page.getByRole('button', { name: 'Disconnect' }).click()

  await connect(page, approver)
  expect((await page.request.post('/api/defence/actions', {
    headers: { Authorization: `Bearer ${approver}` }, data: { target_id: action.target_id },
  })).status()).toBe(403)
  await approval.click()
  await expect(page.getByText('Verified', { exact: true })).toBeVisible()
  const ledger = page.getByRole('region', { name: 'Action ledger' })
  await expect(ledger.getByText('Public access closed', { exact: true }).first()).toBeVisible()
  await expect(ledger.getByText('Service healthy', { exact: true }).first()).toBeVisible()
  await expect(page.getByRole('heading', { name: 'Audit trail' })).toBeVisible()
  await page.getByRole('button', { name: 'Disconnect' }).click()

  await connect(page, operator)
  await page.getByRole('button', { name: 'Emergency stop' }).click()
  await expect(page.getByText('Execution frozen', { exact: true })).toBeVisible()
  await page.getByRole('button', { name: 'Resume execution' }).click()
  await page.getByRole('button', { name: 'Confirm resume' }).click()
  await expect(page.getByText('Execution enabled', { exact: true })).toBeVisible()
})
