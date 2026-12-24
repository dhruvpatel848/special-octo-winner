// Run after npm run build. Uses a private temporary SQLite database and no collectors.
import { chromium } from 'playwright'
import { spawn, execFileSync } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync, readFileSync, existsSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { once } from 'node:events'
import { fileURLToPath } from 'node:url'
import assert from 'node:assert/strict'

const tokens = Object.fromEntries(['admin'].map(role=>[role,randomBytes(32).toString('hex')]))
const users = Object.fromEntries(Object.entries(tokens).map(([role,token])=>[role,{role,sha256:createHash('sha256').update(token).digest('hex')}]))
const dir=mkdtempSync(join(tmpdir(),'review-test-'))
const python=process.env.TEST_PYTHON || (process.platform==='win32'?'.venv/Scripts/python.exe':'.venv/bin/python')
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
origin = "http://127.0.0.1:"+str(sock.getsockname()[1])
os.environ["AEGIS_ORIGIN"] = origin
from app.main import app
from app.identity import check_configuration
from app.events import bus
from app.db import init_db, session_scope, Asset, Vulnerability
@asynccontextmanager
async def isolated(app):
    init_db()
    check_configuration()
    bus.bind_loop(asyncio.get_running_loop())
    with session_scope() as db:
        db.add(Asset(id="test-host", hostname="Review host", category="server", asset_type="Server", environment="it"))
        db.flush()
        db.add(Vulnerability(id="test-finding", asset_id="test-host", title="Outdated service", cve="test",
            software="service",installed_version="1", fixed_version="2",cvss=6,exploitability=0.5))
    yield
from fastapi import FastAPI
backend=app
app=FastAPI(lifespan=isolated)
app.mount("/assets",StaticFiles(directory="../frontend/dist/assets"))
@app.get("/threats")
@app.get("/settings")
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
listener.stop()
`],{cwd:fileURLToPath(new URL('../../backend/',import.meta.url)),windowsHide:true,
  env:{...process.env,EMBER_ADMIN_EMAIL:'test-admin@example.org',EMBER_SMTP_HOST:'',AEGIS_USERS:JSON.stringify(users),AEGIS_ADMIN_TOKEN:'',AEGIS_ENV:'production',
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
  await submitter.locator('textarea').fill('Check service owner')
  await submitter.getByText('Send for approval').click()
  await submitter.getByText(/pending · Requested by test-operator/).waitFor()
  const reviewer=await login('approver','/approvals')
  await reviewer.getByText(/Requester note · Check service owner/).waitFor()
  await reviewer.getByPlaceholder('Decision comment (optional)').fill('Review completed')
  await reviewer.getByTestId('approve').click()
  await submitter.getByText(/approved · Requested by test-operator/).waitFor()
  await submitter.getByText(/Approval history/).click()
  await submitter.getByText('Audit trail').click()
  await submitter.getByText(/approved for test-host/).waitFor()
  await submitter.getByText(/submitted for test-host/).waitFor()
  const asset=await submitter.evaluate(async()=>await (await fetch('/api/assets/test-host')).json())
  assert.equal(asset.vulnerabilities[0].status,'open')
  const events=await admin.evaluate(async()=>await (await fetch('/api/audit?kind=approval')).json())
  assert.deepEqual(events.map(e=>e.agent),['test-approver@example.org','test-operator@example.org'])
  await admin.locator('[data-account="test-operator@example.org"]').getByRole('button',{name:'Disable'}).click()
  await admin.getByRole('button',{name:'Confirm change'}).click()
  await admin.locator('[data-account="test-operator@example.org"]').getByText('Disabled').waitFor()
  assert.equal((await (await submitter.request.get(new URL('/api/session',submitter.url()).href)).json()).authenticated,false)
  const inventory=admin.locator('#settings-Inventory')
  await inventory.getByLabel('Connection name').fill('IT inventory')
  await inventory.getByText('Add inventory source').click()
  const inventoryToken=await inventory.getByLabel('Inventory token',{exact:true}).inputValue()
  const imported=await admin.request.post(origin+'/api/ingest/assets',{
    headers:{Authorization:'Bearer '+inventoryToken},
    data:{result:[{sys_id:'ci-1',name:'billing.internal'}]}
  })
  assert.equal(imported.status(),200)
  const assetId=(await imported.json()).ids['ci-1']
  const alerts=admin.locator('#settings-Alerts')
  await alerts.getByLabel('Source format').selectOption('Splunk')
  await alerts.getByLabel('Source name').fill('Operations')
  await alerts.getByText('Register source').click()
  const alertToken=await alerts.getByLabel('Source token').inputValue()
  const received=await admin.request.post(origin+'/api/ingest/alerts',{
    headers:{Authorization:'Bearer '+alertToken},
    data:{sid:'event-1',search_name:'Policy review',result:{asset_id:assetId,severity:'high',host:'billing.internal'}}
  })
  assert.equal(received.status(),200)
  await admin.goto(origin+'/threats')
  await admin.getByLabel('Search alerts').fill('billing.internal')
  await admin.locator('button.det-row').filter({hasText:'billing.internal'}).click()
  await admin.getByText('Observed evidence').waitFor()
  await admin.locator('.det-asset').click()
  await admin.getByRole('tab',{name:/Actions/}).waitFor()
  console.log('PASS: CMDB import, Splunk event, linked detection and asset panel')
  console.log('PASS: STARTTLS invitations, UI enrollment, password recovery, mobile submission, independent approval, audit events, no remediation')
} finally {
  if(browser)for(const context of browser.contexts())await context.close()
  await browser?.close()
  if(server.exitCode===null && server.pid){const stopped=once(server,'exit');server.stdin.end("stop\n");await stopped}
  try {rmSync(dir,{recursive:true,force:true,maxRetries:4})} catch(e){console.error(e.message)}
}
