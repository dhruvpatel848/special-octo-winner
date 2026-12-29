import assert from 'node:assert/strict'

// Called by the isolated gateway test after the administrator enables its fallback.
export async function runWorkbench(page, origin) {
  const changes = []
  const monitor = req => {
    if (req.method() !== 'GET' && new URL(req.url()).pathname.startsWith('/api/enforcement'))
      changes.push(req.url())
  }
  page.on('request', monitor)
  try {
    await page.goto(origin+'/threats?id=scope-visible')
    const panel = page.getByRole('region', {name:'AI SOC Workbench'})
    await panel.getByText('Review evidence sent to the model').click()
    await panel.getByText(/Google Compute VM/).waitFor()
    await panel.getByLabel('Investigation specialist').selectOption('soc-cloud-response')
    const reply = page.waitForResponse(r => r.url().endsWith('/api/soc/workbench') && r.request().method() === 'POST')
    await panel.getByRole('button', {name:'Analyze evidence'}).click()
    const response = await reply
    assert.equal(response.status(), 200)
    const result = await response.json()
    assert.equal(result.agent, 'soc-cloud-response')
    await panel.getByText(result.assessment, {exact:true}).waitFor()
    await page.reload()
    await panel.getByText(result.assessment, {exact:true}).waitFor()
    const review = panel.getByRole('link',{name:'Review firewall scope for Review host'})
    const target = new URL(await review.getAttribute('href'),origin)
    assert.equal(target.pathname,'/settings')
    assert.equal(target.searchParams.get('asset'),'test-host')
    assert.equal(target.searchParams.get('alert'),'scope-visible')
    assert.equal(target.hash,'#settings-Enforcement')
    assert.deepEqual(changes,[])
    console.log('SOC evidence, cloud response, persistence and review-only handoff passed.')
  } finally { page.off('request', monitor) }
}
