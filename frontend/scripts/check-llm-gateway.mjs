/** Run after building frontend. Temporary local database and loopback-only model endpoint. */
import { chromium } from 'playwright'
import { spawn } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync, existsSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { once } from 'node:events'
import assert from 'node:assert/strict'

const admin = randomBytes(32).toString('hex')
const credential = randomBytes(32).toString('hex')
const dir = mkdtempSync(join(tmpdir(), 'emberwatch-llm-'))
const python = process.env.TEST_PYTHON || (process.platform === 'win32' ? '.venv/Scripts/python.exe' : '.venv/bin/python')
const server = spawn(python, ['-u', '-c', `
import asyncio, json, os, socket, ssl, sys, threading, uvicorn
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
sys.path.insert(0, "tests")
from tls_mailbox import mailbox
directory=Path(os.environ["CYBER_DATA_DIR"])
listener,cert=mailbox(directory,[])
listener.stop()
os.environ["SSL_CERT_FILE"]=cert
class Receiver(BaseHTTPRequestHandler):
    def log_message(self,*args):
        pass

    def do_POST(self):
        if self.path != "/v1/chat/completions" or self.headers.get('Authorization') != "Bearer " + os.environ["TEST_API_KEY"]:
            self.send_error(403)
            return
        data=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if data["messages"][-1]["content"] == "Reply with OK.":
            text="OK"
        elif data["model"] == "unavailable":
            self.send_error(503)
            return
        else:
            text=json.dumps(dict(assessment="Investigate service context",uncertainty="No compromise confirmed",
                next_check="Validate private route",citations=["detection"]))
        self.send_response(200)
        self.send_header("Content-Type","application/json")
        self.end_headers()
        self.wfile.write(json.dumps({"choices":[{"message":{"content":text}}]}).encode())

model=ThreadingHTTPServer(("127.0.0.1",0), Receiver)
tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain(cert,directory/"test.key")
model.socket=tls.wrap_socket(model.socket,server_side=True)
threading.Thread(target=model.serve_forever,daemon=True).start()
sock=socket.socket()
sock.bind(("127.0.0.1",0))
sock.listen(32)
origin="http://127.0.0.1:"+str(sock.getsockname()[1])
os.environ["AEGIS_ORIGIN"]=origin
from app.main import app as backend
from app import connection_http, llm
from app.events import bus
from app.db import init_db, session_scope, Asset, Alert, utcnow

def only_test_server(host,port):
    if (host,port) != model.server_address:
        raise AssertionError("Unexpected destination")
    return host

connection_http.resolve=only_test_server
@asynccontextmanager
async def isolated(app):
    init_db()
    bus.bind_loop(asyncio.get_running_loop())
    with session_scope() as db:
        db.add(Asset(id="test-host",hostname="Review host",category="cloud",asset_type="Compute Engine VM",
                     environment="it",known=True,software={"cloud_keys":["gcp:project:zone:instance"]}))
        db.flush()
        db.add(Alert(id="scope-visible",title="Review incident",status="new",asset_id="test-host",
                     rule="scope",severity="high",confidence=0.9,tactic="Discovery",technique="T1018",
                     ts=utcnow(),source="Google Security Command Center"))
    yield

app=FastAPI(lifespan=isolated)
dist=Path(os.environ["TEST_UI_DIST"])
app.mount("/assets",StaticFiles(directory=dist/"assets"))
@app.get("/")
@app.get("/settings")
@app.get("/threats")
def index():
    return FileResponse(dist/"index.html")
app.mount("/",backend)
server=uvicorn.Server(uvicorn.Config(app,log_level="error",access_log=False,timeout_graceful_shutdown=3))
def command():
    for line in sys.stdin:
        if line.strip()=="fallback":
            _,status=llm.generate_text("Probe fallback","Testing",managed_only=True)
            print("FALLBACK "+status.get("model","failed"))
        else:
            break
    server.should_exit=True
threading.Thread(target=command,daemon=True).start()
print(origin,model.server_port)
with asyncio.Runner(loop_factory=asyncio.SelectorEventLoop) as runner:
    runner.run(server.serve(sockets=[sock]))
model.shutdown()
`], {
  cwd: fileURLToPath(new URL('../../backend/',import.meta.url)), windowsHide:true,
  env: {...process.env, TEST_API_KEY:credential, EMBER_ADMIN_EMAIL:'', AEGIS_USERS:'{}', AEGIS_ADMIN_TOKEN:admin,
    TEST_UI_DIST:process.env.TEST_UI_DIST || '../frontend/dist', AEGIS_ENV:'production', CYBER_DATA_DIR:dir,
    DATABASE_URL:'sqlite:///'+join(dir,'test.db').replaceAll('\\','/'), SANDBOX_RUNTIME:join(dir,'runtime'),
    DATA_SOURCE:'live', DEFENCE_SANDBOX:'0', ENABLE_LEGACY_HOST_WRITES:'0', GCP_DISCOVERY:'0', LLM_MODE:'offline',
    AEGIS_INTEGRATION_KEY:randomBytes(32).toString('base64url')+'='},
})
server.stderr.pipe(process.stderr)
function read(pattern) {
  return new Promise((resolve,reject) => {
    let output=''
    const timer=setTimeout(()=>reject(Error('Gateway timeout')),30000)
    server.stdout.on('data',chunk=>{
      output+=chunk
      const result=output.match(pattern)
      if(result){clearTimeout(timer);resolve(result)}
    })
    server.once('error',reject)
    server.once('exit',()=>{clearTimeout(timer);reject(Error('Test API exited'))})
  })
}
let browser
try {
  const [,origin,port]=await read(/^(http:\/\/127\.0\.0\.1:\d+) (\d+)\r?$/m)
  browser=await chromium.launch()
  const page=await browser.newPage()
  page.setDefaultTimeout(10000)
  await page.goto(origin+'/settings')
  await page.getByLabel('Workspace access token').fill(admin)
  await page.getByRole('button',{name:'Sign in',exact:true}).click()
  const section=page.locator('#settings-Providers')
  async function route(name,model){
    const group=section.getByRole('group',{name,exact:true})
    await group.getByRole('combobox').selectOption('compatible')
    await group.getByLabel('Model identifier').fill(model)
    await group.getByLabel('HTTPS base URL').fill('https://127.0.0.1:'+port+'/v1')
    await group.getByLabel(/API key/).fill(credential)
    await group.getByLabel('Processing region').fill('local')
    await group.getByLabel('Retention in days').fill('0')
    await group.getByLabel(/I approve this/).check()
    await group.getByLabel('Retention in days').fill('1')
    assert.ok(!await group.getByLabel(/I approve this/).isChecked())
    await group.getByLabel(/I approve this/).check()
  }
  await route('Primary','unavailable')
  await section.getByRole('button',{name:'Add fallback'}).click()
  await route('Fallback 1','available')
  await section.getByRole('button',{name:'Test connection'}).click()
  await section.getByText('All routes passed the connection check.').waitFor()
  const save=page.waitForResponse(r=>r.url().endsWith('/llm/activate'))
  await section.getByRole('button',{name:'Verify & activate'}).click()
  const activated=await save
  assert.equal(activated.status(),200)
  assert.ok(!(await activated.text()).includes(credential))
  await page.reload()
  await section.getByRole('button',{name:'Move up Fallback 1'}).waitFor()
  assert.equal(await section.getByLabel(/API key/).first().inputValue(),'')
  assert.equal(await section.getByLabel('Processing region').first().inputValue(),'local')
  assert.equal(await section.getByLabel('Retention in days').first().inputValue(),'1')
  assert.ok(await section.getByRole('button',{name:'Test connection'}).isDisabled())
  const status=read(/^FALLBACK (\w+)\r?$/m)
  server.stdin.write('fallback\n')
  assert.equal((await status)[1],'available')
  console.log('PASS model settings, local HTTPS authentication, reload, secret redaction and fallback')
  if(existsSync(new URL('./check-soc-workbench.mjs',import.meta.url))){
    const {runWorkbench}=await import('./check-soc-workbench.mjs')
    await runWorkbench(page,origin)
  }
} finally {
  await browser?.close()
  if(server.pid && server.exitCode===null){const ended=once(server,'exit');server.stdin.end('stop\n');await ended}
  rmSync(dir,{recursive:true,force:true,maxRetries:4})
}
