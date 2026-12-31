// Run after npm run build. Uses a private temporary SQLite database and no collectors.
import { chromium } from 'playwright'
import { spawn, execFileSync } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import { mkdtempSync, writeFileSync, rmSync, readFileSync, existsSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { once } from 'node:events'
import { fileURLToPath } from 'node:url'
import assert from 'node:assert/strict'

const tokens = Object.fromEntries(['admin'].map(role=>[role,randomBytes(32).toString('hex')]))
const users = Object.fromEntries(Object.entries(tokens).map(([role,token])=>[role,{role,sha256:createHash('sha256').update(token).digest('hex')}]))
const dir=mkdtempSync(join(tmpdir(),'review-test-'))
const python=process.env.TEST_PYTHON || (process.platform==='win32'?'.venv/Scripts/python.exe':'.venv/bin/python')
const credential=randomBytes(32).toString('hex')
const server=spawn(python,['-u','-c',`
import asyncio, os, socket, uvicorn, sys
from pathlib import Path
sys.path.insert(0, "tests")
from tls_mailbox import mailbox
directory=Path(os.environ["CYBER_DATA_DIR"])
class Messages:
    def append(self,message):
        name=str(message["To"]).split("@")[0]+"-"+str(message["Subject"]).split()[-1]
        path=directory/name
        tmp=path.with_suffix(".tmp")
        tmp.write_text(message.get_content())
        tmp.replace(path)
listener,cert=mailbox(directory,Messages())
os.environ["SSL_CERT_FILE"]=cert
(directory/"port").write_text(str(listener.port))
from contextlib import asynccontextmanager
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
sock = socket.socket()
sock.bind(("127.0.0.1",0))
sock.listen(32)
origin = "http://127.0.0.1:"+str(sock.getsockname()[1])
os.environ["AEGIS_ORIGIN"] = origin
from app.main import app
from app.connections import scheduler
from app import oidc
oidc.CHECK_SECONDS=1
import connector_receiver
receiver=connector_receiver.start(directory,os.environ["TEST_API_KEY"])
from app.identity import check_configuration
from app.events import bus
from app.db import init_db, session_scope, Asset, Vulnerability, Alert, utcnow
@asynccontextmanager
async def isolated(app):
    init_db()
    check_configuration()
    bus.bind_loop(asyncio.get_running_loop())
    with session_scope() as db:
        db.add(Asset(id="test-host", hostname="Review host", category="server", asset_type="Server", environment="it"))
        db.flush()
        db.add(Alert(id="scope-visible",title="Review incident",status="new",asset_id="test-host",
                     rule="scope",severity="high",confidence=0.8,tactic="",technique="",source="test",ts=utcnow()))
        db.add(Vulnerability(id="test-finding", asset_id="test-host", title="Outdated service", cve="test",
            software="service",installed_version="1", fixed_version="2",cvss=6,exploitability=0.5))
    async with scheduler():
        yield
from fastapi import FastAPI
backend=app
app=FastAPI(lifespan=isolated)
app.mount("/assets",StaticFiles(directory="../frontend/dist/assets"))
@app.get("/")
@app.get("/threats")
@app.get("/settings")
@app.get("/diagnostics")
@app.get("/graph")
@app.get("/approvals")
def page():
    return FileResponse("../frontend/dist/index.html")
@app.get("/favicon.svg")
def logo():
    return FileResponse("../frontend/dist/favicon.svg")
app.mount("/",backend)
import threading,sys
server=uvicorn.Server(uvicorn.Config(app,log_level="error",access_log=False,timeout_graceful_shutdown=3))
def stop():
    sys.stdin.readline()
    server.should_exit=True
threading.Thread(target=stop,daemon=True).start()
print(origin)
with asyncio.Runner(loop_factory=asyncio.SelectorEventLoop) as runner:
    runner.run(server.serve(sockets=[sock]))
receiver.shutdown()
listener.stop()
`],{cwd:fileURLToPath(new URL('../../backend/',import.meta.url)),windowsHide:true,
  env:{...process.env,TEST_API_KEY:credential,EMBER_ADMIN_EMAIL:'test-admin@example.org',EMBER_SMTP_HOST:'',AEGIS_USERS:JSON.stringify(users),AEGIS_ADMIN_TOKEN:'',AEGIS_ENV:'production',
    CYBER_DATA_DIR:dir,SANDBOX_RUNTIME:join(dir,'runtime'),DATA_SOURCE:'live',DEFENCE_SANDBOX:'0',
    ENABLE_LEGACY_HOST_WRITES:'0',GCP_DISCOVERY:'0',LLM_MODE:'offline',AEGIS_INTEGRATION_KEY:randomBytes(32).toString('base64url')+'='}})
server.stderr.pipe(process.stderr)
let browser
try {
  const origin=await new Promise((resolve,reject)=>{
    let output=''
    server.stdout.on('data',chunk=>{
      output+=chunk
      const found=output.match(/^http:\/\/127\.0\.0\.1:\d+\r?$/m)
      if(found)resolve(found[0].trim())
    })
    server.once('error',reject)
    server.once('exit',()=>reject(Error('Test API exited')))
  })
  async function delivered(role,kind){
    const path=join(dir,'test-'+role+'-'+kind)
    for(let i=0;i<100&&!existsSync(path);i++)await new Promise(resolve=>setTimeout(resolve,100))
    return readFileSync(path,'utf8').split(/\r?\n/)[2]
  }
  browser=await chromium.launch()
  const login=async(role,path)=>{
    const page=await browser.newPage({viewport:role==='operator'?{width:390,height:844}:{width:1440,height:900}})
    page.setDefaultTimeout(8000)
    page.on('pageerror',console.error)
    page.on('response',r=>{if(r.status()>=400)console.log(r.status(),new URL(r.url()).pathname)})
    await page.goto(origin+path)
    const email='test-'+role+'@example.org'
    let password=randomBytes(30).toString('base64url')
    await page.getByText('Activate account',{exact:true}).click()
    await page.getByLabel('Email address').fill(email)
    await page.getByLabel('Activation code').fill(tokens[role])
    await page.locator('[name=password]').fill(password)
    await page.getByText('Set up MFA').click()
    await page.getByText('Enter setup key manually').click()
    const secret=await page.locator('details code').innerText()
    const otp=()=>execFileSync(python,['-c','import sys,pyotp;print(pyotp.TOTP(sys.stdin.read()).now())'],{input:secret,encoding:'utf8',cwd:fileURLToPath(new URL('../../backend/',import.meta.url))}).trim()
    await page.getByLabel('Authenticator code').fill(otp())
    await page.getByText('Verify code').click()
    await page.getByText('Save your backup codes').waitFor()
    const backup=await page.locator('form code').first().innerText()

    await page.getByRole('checkbox').check()
    await page.getByText('Open workspace').click()
    await page.locator('.profile').waitFor()
    if(role!=='admin'){
      await page.locator('.profile').click()
      await page.getByText('Sign out',{exact:true}).click()
      await page.getByLabel('Email address').fill(email)
      if(role==='operator'){
        await page.getByText('Forgot password?',{exact:true}).click()
        await page.getByRole('button',{name:'Continue'}).click()
        await page.getByText(/check your inbox/).waitFor()
        await page.getByLabel('Recovery code').fill(await delivered(role,'recovery'))
        password=randomBytes(30).toString('base64url')
        await page.locator('[name=password]').fill(password)
        await new Promise(resolve=>setTimeout(resolve,31000-Date.now()%30000))
        await page.getByLabel('Authenticator code').fill(otp())
        await page.getByRole('button',{name:'Reset password'}).click()
        await page.getByText(/Password updated/).waitFor()
      }
      await page.locator('[name=password]').fill(password)
      await page.getByLabel('Authenticator code').fill(backup)
      await page.getByRole('button',{name:'Sign in',exact:true}).click()
      await page.locator('.profile').waitFor()
    }
    return page
  }
  const admin=await login('admin','/settings')
  await admin.getByText('Configure SSO',{exact:true}).click()
  await admin.getByLabel('Issuer URL').fill('https://127.0.0.1:'+readFileSync(join(dir,'api-port'),'utf8')+'/oidc')
  await admin.getByLabel('Client ID',{exact:true}).fill('browser')
  await admin.getByLabel('Client secret',{exact:true}).fill(credential)
  await admin.getByLabel('Group name 1').fill('soc')
  await admin.getByLabel('Workspace role 1').selectOption('operator')
  await admin.getByText('Add group',{exact:true}).click()
  await admin.getByLabel('Group name 2').fill('review')
  await admin.getByLabel('Workspace role 2').selectOption('approver')
  await admin.getByText('Test provider',{exact:true}).click()
  await admin.getByText(/signing keys and client introspection passed/).waitFor()
  await admin.getByText('Verify and enable SSO',{exact:true}).click()
  await admin.getByText(/SSO enabled/).waitFor()
  const fed=await browser.newPage({ignoreHTTPSErrors:true})
  fed.setDefaultTimeout(10000)
  await fed.goto(origin+'/')
  async function federate(group){
    writeFileSync(join(dir,'membership'),group)
    await fed.getByText('Continue with SSO').click()
    await fed.waitForURL(origin+'/diagnostics')
    await fed.locator('.profile').waitFor()
    return (await fed.request.get(origin+'/api/session')).json()
  }
  const first=await federate('soc')
  assert.equal(first.role,'operator')
  assert.equal((await fed.request.get(origin+'/api/integrations/oidc')).status(),403)
  writeFileSync(join(dir,'membership'),'review')
  await new Promise(resolve=>setTimeout(resolve,1300))
  assert.equal((await fed.request.get(origin+'/api/assets')).status(),401)
  await fed.getByText('Continue with SSO').waitFor({timeout:35000})
  const second=await federate('review')
  assert.equal(second.principal,first.principal)
  assert.equal(second.role,'approver')
  await admin.getByText('Refresh sessions',{exact:true}).click()
  await admin.getByText('user-01 · approver',{exact:false}).waitFor()
  await admin.getByText('End session',{exact:true}).click()
  await admin.getByText(/Session ended. Remove/).waitFor()
  assert.equal((await fed.request.get(origin+'/api/assets')).status(),401)
  await fed.getByText('Continue with SSO').waitFor({timeout:35000})
  writeFileSync(join(dir,'membership'),'soc review')
  await fed.getByText('Continue with SSO').click()
  await fed.getByText(/SSO denied/).waitFor()
  assert.equal((await fed.request.get(origin+'/api/assets')).status(),401)
  await federate('soc')
  const permissions=admin.locator('#settings-Resources')
  const target=permissions.getByLabel('User or group')
  await permissions.getByText('Reload permissions').click()
  await target.selectOption({label:'soc · SSO group'})
  await permissions.getByLabel('graph for Review host').check()
  admin.once('dialog',dialog=>dialog.accept())
  await permissions.getByText('Save permissions').click()
  await permissions.getByText('Resource permissions saved.').waitFor()
  await fed.getByLabel('Focus asset').waitFor()
  assert.equal((await fed.request.get(origin+'/api/alerts')).status(),403)
  await target.selectOption({label:'soc · SSO group · Restricted'})
  admin.once('dialog',dialog=>dialog.accept())
  await permissions.getByText('Remove restriction').click()
  await permissions.getByText('Restriction removed.').waitFor()
  admin.once('dialog',dialog=>dialog.accept())
  await admin.getByText('Enable SCIM',{exact:true}).click()
  const directoryToken=await admin.getByTestId('directory-token').innerText()
  await admin.getByText('Hide token',{exact:true}).click()
  const directory=await browser.newContext()
  async function sync(method,path,data){
    const response=await directory.request.fetch(origin+'/api/scim/v2/'+path,{method,
      headers:{Authorization:'Bearer '+directoryToken,'Content-Type':'application/scim+json'},data})
    assert.ok(response.ok(),method+' '+path+' '+response.status())
    if(response.status()!==204)return response.json()
  }
  async function accessDenied(){
    assert.equal((await fed.request.get(origin+'/api/assets')).status(),401)
    await fed.getByText('Continue with SSO').waitFor({timeout:35000})
  }
  await accessDenied()
  const account=await sync('POST','Users',{userName:'directory@example.org',externalId:'user-01',active:true})
  const group=await sync('POST','Groups',{displayName:'soc',members:[{value:account.id}]})
  await admin.getByText('directory@example.org',{exact:true}).waitFor()
  await admin.getByLabel('Search directory').fill('no-such-user')
  await admin.getByLabel('Search directory').press('Enter')
  await admin.getByText('No matching users.',{exact:true}).waitFor()
  await admin.locator('#settings-Directory').getByText('Clear',{exact:true}).click()
  await admin.getByText('directory@example.org',{exact:true}).waitFor()
  await admin.locator('#settings-Directory').getByText('Groups',{exact:true}).click()
  await admin.locator('#settings-Directory').getByText('1 member',{exact:true}).waitFor()
  assert.equal((await federate('soc')).role,'operator')
  await sync('PATCH','Groups/'+group.id,{Operations:[{op:'remove',path:'members[value eq "'+account.id+'"]'}]})
  await accessDenied()
  await sync('PATCH','Groups/'+group.id,{Operations:[{op:'add',path:'members',value:[{value:account.id}]}]})
  await federate('soc')
  await sync('PATCH','Users/'+account.id,{Operations:[{op:'replace',path:'active',value:false}]})
  await accessDenied()
  await fed.getByText('Continue with SSO').click()
  await fed.getByText(/SSO denied/).waitFor()
  await sync('PATCH','Users/'+account.id,{Operations:[{op:'replace',path:'active',value:true}]})
  await federate('soc')
  await sync('DELETE','Users/'+account.id)
  await accessDenied()
  await sync('DELETE','Groups/'+group.id)
  await directory.close()
  console.log('PASS: Settings SCIM provisioning, membership loss, reactivation, deletion and session revocation')
  admin.once('dialog',dialog=>dialog.accept())
  await admin.getByText('Disable SSO',{exact:true}).click()
  await admin.getByText(/SSO disabled/).waitFor()
  assert.equal((await fed.request.get(origin+'/api/assets')).status(),401)
  await fed.close()
  console.log('PASS: HTTPS OIDC browser redirects, operator and approver mapping, auto-revocation and SSO shutdown')
  await admin.getByText('Configure SMTP',{exact:true}).click()
  await admin.getByLabel('SMTP host',{exact:true}).fill('127.0.0.1')
  await admin.getByLabel('Port',{exact:true}).fill(readFileSync(join(dir,'port'),'utf8'))
  await admin.getByLabel('Sender email').fill('workspace@example.org')
  await admin.getByText('Send test & save').click()
  await admin.getByText(/Relay accepted the test/).waitFor()
  await delivered('admin','test')
  for(const role of ['operator','approver']){
    await admin.getByRole('button',{name:'Add user'}).click()
    await admin.getByLabel('Email address',{exact:true}).fill('test-'+role+'@example.org')
    await admin.getByRole('combobox',{name:'Workspace role'}).selectOption(role)
    await admin.getByRole('button',{name:'Create account'}).click()
    await admin.getByText(/Activation email accepted/).waitFor()
    tokens[role]=await delivered(role,'activation')
  }
  await admin.reload()
  await admin.locator('[data-account="test-operator@example.org"]').waitFor()
  await admin.locator('[data-account="test-approver@example.org"]').waitFor()
  const submitter=await login('operator','/graph')
  await submitter.locator('.network-hub button').click()
  await submitter.getByText('Review fix & impact').click()
  await submitter.getByText('Potential impact').waitFor()
  const reviewer=await login('approver','/approvals')
  await permissions.getByText('Reload permissions').click()
  await target.selectOption('user:test-approver@example.org')
  await permissions.getByLabel('approvals for Review host').check()
  await permissions.getByText('Save permissions').click()
  await permissions.getByText('Resource permissions saved.').waitFor()
  await reviewer.getByText('Assigned workspace').waitFor()
  await permissions.getByText('Reload permissions').click()
  await target.selectOption('user:test-operator@example.org')
  for(const view of ['assets','detections','reports','remediation'])await permissions.getByLabel(view+' for Review host').check()
  await permissions.getByText('Save permissions').click()
  await permissions.getByText('Resource permissions saved.').waitFor()
  await submitter.getByText('Assigned workspace').waitFor()
  await submitter.getByText('Review host',{exact:true}).waitFor()
  await submitter.getByRole('button',{name:'Detections'}).click()
  await submitter.getByText('Review incident').waitFor()
  assert.equal((await submitter.request.get(origin+'/api/graph')).status(),403)
  assert.equal((await submitter.request.get(origin+'/api/command')).status(),403)
  await submitter.getByRole('button',{name:'Incident reports'}).click()
  const download=submitter.waitForEvent('download')
  await submitter.getByText('Export incidents').click()
  const report=JSON.parse(readFileSync(await (await download).path(),'utf8'))
  assert.deepEqual(report.map(item=>item.id),['scope-visible'])
  assert(await submitter.evaluate(()=>document.documentElement.scrollWidth<=innerWidth))
  console.log('PASS: group graph scope, individual view permissions, direct API denials and scoped report export')
  await submitter.getByRole('button',{name:'Remediation'}).click()
  await submitter.getByRole('button',{name:/Outdated service/}).click()
  await submitter.getByText('Proposed fix · 2').waitFor()
  await submitter.locator('textarea').fill('Check service owner')
  await submitter.getByText('Send for approval').click()
  await submitter.getByText(/pending · Requested by test-operator/).waitFor()
  await reviewer.reload()
  await reviewer.getByRole('button',{name:/Outdated service/}).click()
  await reviewer.getByText(/Requester note · Check service owner/).waitFor()
  await reviewer.locator('textarea').fill('Review completed')
  await reviewer.getByRole('button',{name:'Approve',exact:true}).click()
  await reviewer.getByText(/approved · Requested by test-operator/).waitFor()
  await submitter.getByText('Refresh reviews',{exact:true}).click()
  await submitter.getByText(/approved · Requested by test-operator/).waitFor()
  await submitter.getByText(/Reviewed by test-approver.*Review completed/).waitFor()
  const asset=await admin.evaluate(async()=>await (await fetch('/api/assets/test-host')).json())
  assert.equal(asset.vulnerabilities[0].status,'open')
  const events=await admin.evaluate(async()=>await (await fetch('/api/audit?kind=approval')).json())
  assert.deepEqual(events.map(e=>e.agent),['test-approver@example.org','test-operator@example.org'])
  console.log('PASS: assigned operator request and approver decision, audit and unchanged finding')
  const pilot=admin.locator('#settings-Enforcement')
  await pilot.getByRole('button',{name:'Pilot comparison'}).click()
  await pilot.locator('select[name=review] option').nth(1).waitFor({state:'attached'})
  await pilot.locator('select[name=review]').selectOption({index:1})
  await pilot.locator('select[name=source]').selectOption('manual')
  await pilot.getByLabel('Baseline seconds').fill('120')
  for(const field of ['before','after'])await pilot.locator('select[name='+field+']').selectOption('yes')
  await pilot.getByLabel(/Equivalent case/).check()
  await pilot.getByRole('button',{name:'Record comparison'}).click()
  await pilot.getByText('Manual review · 1 matched').waitFor()
  await pilot.getByRole('button',{name:'Refresh comparisons'}).click()
  await pilot.getByText('Complete evidence 1/1 → 1/1').waitFor()
  console.log('PASS: matched pilot comparison on decided asset review')
  await admin.locator('[data-account="test-operator@example.org"]').getByRole('button',{name:'Disable'}).click()
  await admin.getByRole('button',{name:'Confirm change'}).click()
  await admin.locator('[data-account="test-operator@example.org"]').getByText('Disabled').waitFor()
  assert.equal((await (await submitter.request.get(new URL('/api/session',submitter.url()).href)).json()).authenticated,false)
  const connections=admin.locator('#settings-Connections')
  const url='https://127.0.0.1:'+readFileSync(join(dir,'api-port'),'utf8')
  for (const [provider,name] of [['servicenow','Inventory'],['elastic','Operations'],['splunk','Splunk test'],['wazuh','Wazuh test'],['sentinel','Sentinel test'],['crowdstrike','Falcon test'],['securityhub','Hub test'],['aws','AWS test'],['guardduty','GuardDuty test'],['azure','Azure test'],['defendercloud','Defender Cloud test'],['gcp','GCP test'],['scc','SCC test'],['aws_assets','Config test'],['azure_assets','Resource Graph test'],['gcp_assets','Cloud Asset test'],['aws_logs','AWS logs'],['azure_logs','Azure logs'],['gcp_logs','GCP logs']]){
    await connections.getByText('Add connection',{exact:true}).click()
    await connections.getByRole('combobox',{name:/Provider/}).selectOption(provider)
    if(provider==='wazuh')await connections.getByRole('combobox',{name:/Authentication/}).selectOption('Bearer')
    await connections.getByLabel('Connection name').fill(name)
    const guid='12345678-1234-1234-1234-123456789abc'
    if(['azure_logs','azure_assets','azure','sentinel','defendercloud'].includes(provider)){
      await connections.getByLabel(provider==='azure_logs'?'Workspace ID':'Subscription ID').fill(guid)
      await connections.getByLabel('Tenant ID / Client ID').fill(guid+'/'+guid)
      if(provider==='sentinel'){
        await connections.getByLabel('Resource group').fill('security')
        await connections.getByLabel('Workspace name').fill('incident-workspace')
      }
    }else if(provider==='crowdstrike'){
      await connections.getByLabel('Client ID').fill('test-falcon-client')
    }else if(['aws_logs','aws_assets','aws','securityhub','guardduty'].includes(provider)){
      if(provider==='aws_logs')await connections.getByLabel('Log group').fill('/aws/flow')
      if(provider==='guardduty')await connections.getByLabel('Detector ID').fill('a'.repeat(32))
      await connections.getByLabel('AWS region').fill('us-east-1')
      await connections.getByLabel('Access key ID').fill('AKIA'+'X'.repeat(16))
    }else if(['gcp_logs','gcp_assets','gcp','scc'].includes(provider)){
      await connections.getByLabel('Project ID').fill('project-test')
      await connections.getByLabel('Service account email').fill('reader@project-test.iam.gserviceaccount.com')
      await connections.getByLabel('PEM private key').fill(readFileSync(join(dir,'test.key'),'utf8'))
    }else await connections.getByLabel('API URL').fill(url)
    if(!['gcp_logs','gcp_assets','gcp','scc'].includes(provider))await connections.getByLabel('Credential',{exact:true}).fill(credential)
    await connections.getByLabel('Sync interval (minutes)').fill('1')
    await connections.getByText('Test connection',{exact:true}).click()
    await connections.getByText(/Connection verified/).waitFor()
    await connections.getByText('Save connection',{exact:true}).click()
    const row=connections.locator('[data-connection="'+name+'"]')
    await row.getByText('Active',{exact:true}).waitFor({timeout:24000})
    await row.getByText('Pause',{exact:true}).click()
    await row.getByText('Paused',{exact:true}).waitFor()
    await row.getByText('Sync now',{exact:true}).click()
    await row.locator('button:enabled').first().waitFor()
    const response=await admin.request.get(origin+'/api/integrations/connections')
    assert(!(await response.text()).includes(credential))
    assert.equal((await response.json()).connections.find(c=>c.name===name).count,({azure_logs:9,scc:2,gcp_assets:3,azure_assets:2,aws_assets:3})[provider]??1)
  }
  const splunkRow=connections.locator('[data-connection="Splunk test"]')
  await splunkRow.getByRole('button',{name:'Review asset coverage'}).click()
  await splunkRow.getByText('0 of 1 retained alerts linked to inventory',{exact:true}).waitFor()
  await splunkRow.getByRole('link',{name:/Inspect EXT-/}).click()
  await admin.locator('.det-detail h2').filter({hasText:'Access review'}).waitFor()
  console.log('PASS: unresolved connector observation opens its detection')
  await admin.goto(origin+'/diagnostics')
  await admin.getByText('Investigation queue',{exact:true}).waitFor()
  const health = admin.locator('details').filter({hasText:'Collection health'})
  await health.locator('summary').click()
  assert(await health.locator('li').count()>=19)
  await health.locator('summary').click()
  await admin.getByRole('button',{name:'Recent',exact:true}).click()
  await admin.setViewportSize({width:1440,height:960})
  await admin.screenshot({path:join(dir,'diagnostics-desktop.png')})
  await admin.setViewportSize({width:390,height:844})
  await admin.screenshot({path:join(dir,'diagnostics-mobile.png')})
  assert(await admin.evaluate(()=>document.documentElement.scrollWidth<=innerWidth))
  await admin.getByRole('button',{name:'Cloud access',exact:true}).click()
  for(const [name,metric,n] of [['AWS logs','Network allows','1'],['GCP logs','Access denials','1'],['Azure logs','Network denies','7']]){
    const card=admin.locator('.diagnosis article').filter({hasText:name})
    await card.getByText(metric,{exact:true}).locator('..').getByText(n,{exact:true}).waitFor()
  }
  assert(await admin.evaluate(()=>document.documentElement.scrollWidth<=innerWidth))
  await admin.setViewportSize({width:1440,height:960})
  console.log('PASS: mobile diagnostics and provider access summaries')
  await admin.goto(origin+'/graph')
  await admin.getByRole('tab',{name:'Access logs',exact:true}).click()
  const azureSummary=admin.locator('.diagnosis article').filter({hasText:'Azure logs'})
  await azureSummary.getByText('Network denies').locator('..').getByText('7',{exact:true}).waitFor()
  await azureSummary.locator('summary').click()
  await azureSummary.getByText(/Only available tables contribute/).waitFor()
  await admin.getByRole('tab',{name:'Cloud',exact:true}).click()
  await admin.getByText(/World ingress/).first().waitFor()
  await admin.getByRole('button',{name:'IAM',exact:true}).click()
  await admin.getByText(/roles\/storage.objectViewer/).waitFor()
  await admin.getByText(/sql-reader/).waitFor()
  await admin.getByRole('button',{name:'Dependencies',exact:true}).click()
  for(const relation of ['protected by','role scope','granted role'])await admin.getByText(relation,{exact:true}).waitFor()
  await admin.getByRole('tab',{name:/Attack paths/}).click()
  const trail=admin.locator('article').filter({hasText:'sg-web'}).filter({hasText:'front-end'})
  await trail.getByText('Reachability unknown · Why?').click()
  await trail.getByText(/cannot confirm this path/).waitFor()
  await trail.getByRole('button',{name:/front-end/}).click()
  await admin.getByRole('tab',{name:/Connections/}).last().click()
  await admin.locator('.asset-connection').filter({hasText:'sg-web'}).waitFor()
  console.log('PASS: multi-cloud grants, exposure, dependencies and cloud path to asset details')
  for(const [hostname,title,count] of [['aws-test','Hub exposure',2],['aws-test','GuardDuty exposure',2],['az-test','Azure exposure',1],['gce-test','SCC exposure',1],['logs-bucket','Hub exposure',2],['logs-bucket','GuardDuty exposure',2],['orders-db','Azure exposure',1],['edge-rule','Firewall exposure',1]]){
    await admin.goto(origin+'/graph')
    await admin.getByLabel('Search network assets').fill(hostname)
    const member=admin.locator('.network-member').filter({hasText:hostname})
    await member.getByText(count+' cloud alert'+(count===1?'':'s'),{exact:true}).waitFor()
    await member.locator('button').first().click()
    await admin.getByRole('link',{name:new RegExp(title)}).click()
    await admin.getByText('Source revisions',{exact:true}).waitFor()
    await admin.locator('summary').filter({hasText:'#1 ·'}).click()
    await admin.locator('.det-asset').filter({hasText:hostname}).click()
    await admin.getByRole('tab',{name:/Actions/}).waitFor()
  }
  console.log('PASS: four cloud finding sources, Graph to Detections and linked asset, including inventory after finding')
  await admin.goto(origin+'/threats')
  await admin.getByLabel('Search alerts').fill('billing.internal')
  await admin.locator('button.det-row').filter({hasText:'billing.internal'}).click()
  await admin.getByText('Observed evidence').waitFor()
  await admin.locator('.det-asset').click()
  await admin.getByRole('tab',{name:/Actions/}).waitFor()
  console.log('PASS: scheduled nineteen-provider HTTPS sync, linked detection and asset panel')
  console.log('PASS: STARTTLS invitations, UI enrollment, password recovery, mobile submission, independent approval, audit events, no remediation')
} finally {
  if(browser)for(const context of browser.contexts())await context.close()
  await browser?.close()
  if(server.exitCode===null && server.pid){const stopped=once(server,'exit');server.stdin.end("stop\n");await stopped}
  try {rmSync(dir,{recursive:true,force:true,maxRetries:4})} catch(e){console.error(e.message)}
}
