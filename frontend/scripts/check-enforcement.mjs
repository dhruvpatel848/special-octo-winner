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
const identities=Object.fromEntries(['ops','reviewer','owner'].map(name=>[name,randomBytes(32).toString('hex')]))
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

import pytest, json, time
from types import SimpleNamespace
from app import enforcement as console, gcp_accounts, gcp_pilot
from app.access import WorkspaceUser, digest
from app.db import session_scope, Asset
from test_gcp_pilot import intercept_google
from archive_fixture import StorageAPI
from app import case_tickets
record=dict(number='ticket-001',state='-5',sys_id='a'*32,u_emberwatch_status='')
def ticket_exchange(url,method,headers,data,timeout):
    assert url.startswith('https://isolated.service-now.com/api/')
    if method=='PATCH':
        record.update(json.loads(data))
        return {'result':{'sys_id':record['sys_id']}}
    return {'result':[record.copy()]}
case_tickets.exchange=ticket_exchange
bucket = StorageAPI()
console.dispatch_enabled=lambda:True
console.gcp_archive.Google=lambda:bucket
project="owned-project-1"
scope=dict(id="scope-1",project=project,asset_id="1001",rule_id="2001")
# Monitoring timestamps round-trip at microsecond precision. Keep the virtual
# clock exact so a just-published observation cannot round into the future.
state=SimpleNamespace(scopes=[scope],now=[int(time.time())])
os.environ["GCP_PILOT_REHEARSAL_SCOPES"]="[]"
model=intercept_google(state,pytest.MonkeyPatch(),Path(os.environ["CYBER_DATA_DIR"]))
gcp_accounts.account_email=lambda *_:"readonly@owned-project-1.iam.gserviceaccount.com"
gcp_accounts.discover=lambda *_: dict(project_number="123456",networks=[],instances=[
    dict(id="1001",asset_id="asset-1",name="pilot-vm",zone="us-central1-a",interfaces=[dict(name="nic0",network="pilot-vpc")],
    service_accounts=[model.compute.spec["target_service_account"]])],
    policies=[dict(id="2001",networks=["pilot-vpc"],name="dedicated-pilot",rules=model.compute.spec["rules"],
                   description="aegis-live:scope-1:ready",fingerprint=model.compute.revision)])
class TestReader:
    def projects(self):
        return [dict(id=project,name=project,number="123456")]
gcp_accounts.reader=lambda *_:TestReader()
gcp_pilot.clock=lambda: state.now[0]
observe=console.ConsolePilot.verify_pair
def samples(self,cid):
    with console.storage().transaction(write=False) as db:
        case=self.case(db,self.scope,cid)
    state.now[0]+=31
    n=len(model.compute.requests)
    model.policy.publish(case,state.now[0],model.compute.revision,value=n==0,labels=dict(private_route="fallback" if n==2 else "primary"))
    model.health.publish(case,state.now[0],model.compute.revision,value=n!=1,labels=dict(fallback_route="fallback",fallback_ready="true"))
    return observe(self,cid)
console.ConsolePilot.verify_pair=samples
@asynccontextmanager
async def isolated(app):
    init_db()
    bus.bind_loop(asyncio.get_running_loop())
    from app.db import utcnow
    with session_scope() as db:
        db.add(Asset(id="asset-1",hostname="pilot-vm",category="server",asset_type="device",environment="it"))
        db.add(gcp_accounts.GoogleAccount(id="discovery",email=gcp_accounts.account_email(),credential="",revision=1,verified_at=utcnow(),project_count=1))
        for name,key in json.loads(os.environ["TEST_IDENTITIES"]).items():
            db.add(WorkspaceUser(principal=name,role="operator" if name=="ops" else "approver",token_hash=digest(key)))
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
  ...process.env,TEST_IDENTITIES:JSON.stringify(identities),TEST_PUBLIC_KEY:publicKey.export({type:'spki',format:'pem'}),AEGIS_ADMIN_TOKEN:token,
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
  async function login(key){
    const page=await browser.newPage()
    page.setDefaultTimeout(8000)
    await page.goto(origin+'/settings')
    await page.getByLabel('Workspace access token').fill(key)
    await page.getByRole('button',{name:'Sign in'}).click()
    return page.locator('#settings-Enforcement')
  }
  const button=(p,name)=>p.getByRole('button',{name,exact:true}).click()
  const admin=await login(token)
  const project='owned-project-1'
  await admin.getByLabel('Locked bucket').fill('review-retention')
  await admin.getByLabel('Policy monitoring project').fill('policy-control')
  await admin.getByLabel('Health monitoring project').fill('health-control')
  await button(admin,'Verify and pin destination')
  await admin.getByText('Checkpoint verified',{exact:true}).waitFor()
  await button(admin,'Checklists')
  await admin.getByLabel('Checklist name').fill('Service sign-off')
  await admin.getByLabel(/Review steps/).fill('Confirm private route\nInspect health evidence')
  await button(admin,'Save checklist')
  await admin.getByText('Checklist saved.').waitFor()
  await button(admin,'Ticket sync')
  await admin.getByLabel('ServiceNow instance URL').fill('https://isolated.service-now.com')
  await admin.getByLabel('OAuth access token').fill(randomBytes(32).toString('hex'))
  await button(admin,'Test and connect ServiceNow')
  await admin.getByText('Connection tested and saved.').waitFor()
  await admin.getByLabel('Replacement OAuth token').fill(randomBytes(32).toString('hex'))
  await button(admin,'Test and rotate')
  await admin.getByText('Replacement token verified.').waitFor()
  await button(admin,'New boundary')
  const choose=(label,v)=>admin.getByRole('combobox',{name:label,exact:true}).selectOption(v)
  await choose('Discovery account','discovery')
  await button(admin,'Find projects')
  await choose('Project',project)
  await button(admin,'Discover resources')
  await choose('Virtual machine','1001')
  await choose('Network and interface','nic0')
  await choose('Global firewall policy','2001')
  await choose('Restrict public ingress','100')
  const field=(label,v)=>admin.getByLabel(label).fill(v)
  await field('Approved private CIDR','10.20.10.0/24')
  await field('Recovery CIDR','10.20.11.0/24')
  await field('Authorization reference','ticket-001')
  const date=(mins)=>new Date(Date.now()+(mins-new Date().getTimezoneOffset())*60000).toISOString().slice(0,16)
  await field('Start · local time',date(-2))
  await field('End · max 1 hour',date(20))
  await choose('Requesting operator','ops')
  await choose('Security approver','reviewer')
  await choose('Additional owner approval','owner')
  for(const [label,id] of [['Firewall writer','pilot-writer'],['Policy reader','pilot-policy'],['Health reader','pilot-health'],['Delegating account','source']])
    await field(label+' email',id+'@'+project+'.iam.gserviceaccount.com')
  await field('Delegation key',privateKey.export({type:'pkcs8',format:'pem'}))
  await button(admin,'Run read-only validation')
  await button(admin,'Register this boundary')
  await admin.getByText('Registered',{exact:true}).waitFor()
  await admin.getByText('Registered',{exact:true}).click()
  await choose('Required checklist',{label:'Service sign-off'})
  await admin.getByLabel('Policy change reason').fill('Require service sign-off for this boundary')
  await button(admin,'Require checklist')
  await admin.getByText('Review policy · version 1').waitFor()
  const ops=await login(identities.ops)
  await ops.locator('summary').first().click()
  await expect(ops.getByLabel('Approval checklist')).toBeDisabled()
  await expect(ops.getByLabel('Approval checklist').locator('option:checked')).toHaveText('Service sign-off')
  await button(ops,'Request change')
  await ops.getByText('observing',{exact:true}).waitFor()
  await button(ops,'Verify policy and health')
  await ops.getByText(/Public ingress · primary/).waitFor()
  for(const name of ['reviewer','owner']){
    const p=await login(identities[name])
    await p.getByLabel(/Type owned-project/).fill(project)
    await p.getByLabel('Confirm private route').check()
    await expect(p.getByRole('button',{name:'Approve revision'})).toBeDisabled()
    await p.getByLabel('Inspect health evidence').check()
    await button(p,'Approve revision')
    await p.getByText(name+' · Approved',{exact:true}).waitFor()
  }
  await button(ops,'Refresh')
  await ops.getByLabel(/Type owned-project/).fill(project)
  await button(ops,'Execute live restriction')
  await ops.getByText('verifying',{exact:true}).waitFor()
  await button(ops,'Verify policy and health')
  await ops.getByText('rollback available',{exact:true}).waitFor()
  await ops.getByLabel(/Type owned-project/).fill(project)
  await button(ops,'Apply private fallback')
  await ops.getByText('rollback verifying',{exact:true}).waitFor()
  await button(ops,'Verify policy and health')
  await ops.getByText('rolled back',{exact:true}).waitFor()
  await button(admin,'Refresh')
  await button(admin,'Sync ticket-001')
  await admin.getByText(/Ticket state -5 · rolled_back/).waitFor()
  await button(admin,'Outcomes')
  await admin.getByText('1 verified rollback').waitFor()
  await admin.getByText('1 evidence-backed approval').waitFor()
  await button(admin,'Outcomes')
  await button(admin,'Emergency stop')
  await field('Stop reason','End test')
  await field('Confirm global stop','STOP')
  await button(admin,'Stop all dispatch')
  await admin.getByText(/Global emergency stop is active/).waitFor()
  await button(admin,'Global journal')
  await expect(admin.getByText(/ · snapshot$/)).toHaveCount(2)
  await button(admin,'Global journal')
  const reviewer=await login(identities.reviewer)
  for(const scope of ['scope-1','REARM']){
    await admin.getByText(scope==='REARM'?'Recover after stop':'Retire or replace a boundary',{exact:true}).click()
    if(scope!=='REARM')await choose('Boundary to retire',scope)
    await choose('Independent reviewer','reviewer')
    await field('Change ticket and reason','CHG-012 change credentials')
    await button(admin,'Request independent review')
    await admin.getByText('CHG-012 change credentials',{exact:true}).waitFor()
    await button(reviewer,'Refresh')
    await reviewer.getByLabel('Confirm review target').fill(scope)
    await button(reviewer,'Approve request')
    await reviewer.getByLabel('Confirm review target').waitFor({state:'hidden'})
    await button(admin,'Refresh')
    await admin.getByText('CHG-012 change credentials',{exact:true}).waitFor({state:'hidden'})
  }
  await admin.getByText('scope-1 · Retired',{exact:true}).waitFor()
  await expect(admin.getByText(/Global emergency stop is active/)).toHaveCount(0)
  console.log('PASS separate sessions, dry run, two approvals, simulated Compute change, private rollback, verified status, stop and snapshots')
} finally {
  await browser?.close()
  if(server.exitCode===null){const stopped=once(server,'exit');server.stdin.end('\n');await stopped}
  rmSync(dir,{recursive:true,force:true,maxRetries:4})
}
