// Run after npm run build. Isolated SQL database, actual auth + scheduler, intercepted Google transport.
import assert from 'node:assert/strict'
import { chromium, expect } from '@playwright/test'
import { generateKeyPairSync, randomBytes } from 'node:crypto'
import { spawn } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { fileURLToPath } from 'node:url'
import { once } from 'node:events'

const dir = mkdtempSync(join(tmpdir(),'ember-gcp-'))
const {privateKey,publicKey} = generateKeyPairSync('rsa',{modulusLength:2048})
const token = randomBytes(32).toString('hex')
const python = process.env.TEST_PYTHON || (process.platform==='win32'?'.venv/Scripts/python.exe':'.venv/bin/python')
const server = spawn(python,['-u','-c',`
import asyncio, os, socket, uvicorn, sys, threading
from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from cryptography.hazmat.primitives.serialization import load_pem_public_key
sock = socket.socket()
sock.bind(("127.0.0.1",0))
sock.listen(32)
origin = "http://127.0.0.1:"+str(sock.getsockname()[1])
os.environ["AEGIS_ORIGIN"] = origin
sys.path.insert(0,"tests")
from app.main import app as backend
from app.db import init_db
from app.events import bus
from app.connections import scheduler
from app import connection_http
from test_gcp_accounts import google_transport
connection_http.exchange,_ = google_transport(load_pem_public_key(os.environ["TEST_PUBLIC_KEY"].encode()))
@asynccontextmanager
async def isolated(app):
    init_db()
    bus.bind_loop(asyncio.get_running_loop())
    async with scheduler():
        yield
dist = Path(os.environ["TEST_DIST"])
app = FastAPI(lifespan=isolated)
app.mount("/assets",StaticFiles(directory=dist/"assets"))
@app.get("/settings")
def page():
    return FileResponse(dist/"index.html")
@app.get("/favicon.svg")
def logo():
    return FileResponse(dist/"favicon.svg")
app.mount("/",backend)
server = uvicorn.Server(uvicorn.Config(app,log_level="error",timeout_graceful_shutdown=2))
def stop():
    sys.stdin.readline()
    server.should_exit = True
threading.Thread(target=stop,daemon=True).start()
print(origin)
with asyncio.Runner(loop_factory=asyncio.SelectorEventLoop) as runner:
    runner.run(server.serve(sockets=[sock]))
`],{cwd:fileURLToPath(new URL('../../backend/',import.meta.url)),windowsHide:true,env:{
  ...process.env,TEST_PUBLIC_KEY:publicKey.export({type:'spki',format:'pem'}),AEGIS_ADMIN_TOKEN:token,
  TEST_DIST:process.env.TEST_DIST||fileURLToPath(new URL('../dist/',import.meta.url)),
  EMBER_ADMIN_EMAIL:'', AEGIS_USERS:'{}', AEGIS_ENV:'production', DATA_SOURCE:'live', DEFENCE_SANDBOX:'0',
  CYBER_DATA_DIR:dir,DATABASE_URL:'sqlite:///'+join(dir,'gcp.db').replaceAll('\\','/'),
  CHECKPOINT_DB:join(dir,'checkpoints.db'),SANDBOX_RUNTIME:join(dir,'runtime'),
  ENABLE_LEGACY_HOST_WRITES:'0',GCP_DISCOVERY:'0',LLM_MODE:'offline',
  AEGIS_INTEGRATION_KEY:randomBytes(32).toString('base64url')+'=',
}})
server.stderr.pipe(process.stderr)
let browser
try {
  const origin = await new Promise((resolve,reject)=>{
    let output=''
    server.stdout.on('data',chunk=>{
      output+=chunk
      const found=output.match(/^http:\/\/127\.0\.0\.1:\d+\r?$/m)
      if(found)resolve(found[0].trim())
    })
    server.once('error',reject)
    server.once('exit',()=>reject(Error('Test API exited')))
  })
  browser = await chromium.launch()
  const page = await browser.newPage()
  page.setDefaultTimeout(10000)
  const errors=[]
  page.on('pageerror',e=>errors.push(e.message))
  await page.goto(origin+'/settings')
  await page.getByLabel('Workspace access token').fill(token)
  await page.getByRole('button',{name:'Sign in'}).click()
  const panel=page.locator('#google-accounts')
  await panel.getByLabel('Service account email').fill('inventory@sample-project.iam.gserviceaccount.com')
  await panel.getByLabel('Private key (PEM)').evaluate((input, pem)=>{
    const clipboardData = new DataTransfer()
    clipboardData.setData('text/plain',pem)
    input.dispatchEvent(new ClipboardEvent('paste',{clipboardData,bubbles:true,cancelable:true}))
  },privateKey.export({format:'pem',type:'pkcs8'}))
  await panel.getByText('Test credential',{exact:true}).click()
  await panel.getByText(/Credential verified/).waitFor()
  await panel.getByText('Verify and save',{exact:true}).click()
  await panel.getByText(/Credential saved/).waitFor()
  await page.reload()
  await panel.getByText('Test and discover',{exact:true}).click()
  await panel.getByText(/Connection verified/).waitFor()
  await panel.getByLabel('Project',{exact:true}).selectOption('sample-project')
  await panel.getByText('Check IAM access',{exact:true}).click()
  await panel.getByText('Test and schedule 4 selected',{exact:true}).click()
  await panel.getByText(/Selected services passed/).waitFor()
  const feeds = page.locator('[data-connection^="sample-project "]')
  await expect(feeds).toHaveCount(4)
  await expect.poll(async()=>{
    const res = await page.request.get(origin+'/api/integrations/connections')
    const {connections} = await res.json()
    return connections.filter(c=>c.last_success && !c.error).length
  },{timeout:20000}).toBe(4)
  const {accounts}=await (await page.request.get(origin+'/api/integrations/gcp')).json()
  assert.equal(accounts.length,1)
  assert.ok(!Object.hasOwn(accounts[0],'credential'))
  const resources = await page.request.post(origin+'/api/integrations/gcp/'+accounts[0].id+'/resources?revision=1&project=sample-project',{headers:{Origin:origin}})
  assert.ok((await resources.json()).instances[0].asset_id)
  await page.setViewportSize({width:390,height:844})
  assert.ok(await panel.evaluate(el=>el.scrollWidth<=el.clientWidth+1))
  assert.deepEqual(errors,[])
  console.log('GCP Settings sign-in, credential test, discovery, IAM, four automatic syncs, mapped asset and mobile panel passed.')
} finally {
  await browser?.close()
  if (server.exitCode===null) {
    const stopped=once(server,'exit')
    server.stdin.end('\n')
    await stopped
  }
  rmSync(dir,{recursive:true,force:true,maxRetries:4,retryDelay:200})
}
