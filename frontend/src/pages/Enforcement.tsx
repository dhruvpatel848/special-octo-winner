import {useEffect, useState} from 'react'
import {CaseOperations, type Checklist} from './CaseOperations'
import {ShieldCheck, RefreshCw, OctagonX, History, ChevronRight} from 'lucide-react'
import {api, useApi} from '@/lib/api'
import {useSession} from '@/lib/session'
import {Button} from '@/components/ui/button'
import {Card, CardBody, CardHeader} from '@/components/ui/card'
import {Input, Select} from '@/components/ui/input'
import {ErrorState, Spinner} from '@/components/ui/misc'

const base='/api/enforcement'
const gcp='/api/integrations/gcp'
const post=(path:string,json:object)=>api(base+path,{method:'POST',json})
const grid='grid gap-3 md:grid-cols-2 xl:grid-cols-3 [&_label]:grid [&_label]:gap-1.5 [&_label]:text-sm [&_label]:text-ink-200 [&_select]:w-full [&_select]:min-w-0'
const muted='text-sm text-ink-300'
type Choice={name:string,role:string}

function Plan({review:r}:{review:any}){
  const {firewall:f,window}=r.integration
  return <div className="grid gap-3 rounded-xl bg-black/25 p-4 text-sm break-words md:grid-cols-2 xl:grid-cols-3">
    <div><div className={muted}>Target</div>{r.scope.project} / {f.instance} / {f.nic}<br/>{f.zone} · {f.network}</div>
    <div><div className={muted}>Ingress · TCP {f.port}</div>{f.policy} · priority {f.priority}<br/>0.0.0.0/0 → {f.primary_cidr}</div>
    <div><div className={muted}>Private recovery</div>{f.fallback_cidr}<br/>Public access stays closed</div>
    <div><div className={muted}>Change window · local time</div>{window.map((t:number)=><div key={t}>{new Date(t*1000).toLocaleString()}</div>)}</div>
    <div><div className={muted}>Operator · approval</div>{r.members.operator} → {[r.members.security,r.members.owner].filter(Boolean).join(' + ')}</div>
    <div><div className={muted}>Baseline revision</div>{r.scope.policy_revision}<br/>{r.scope.authority_ref} {r.alert}</div>
    <details className="col-span-full"><summary className="cursor-pointer">Review identities and all pinned rules</summary>
      <pre className="mt-2 max-h-72 overflow-auto whitespace-pre-wrap break-all text-xs">{JSON.stringify(r,null,2)}</pre></details>
  </div>
}

function Enroll({choices,done}:{choices:Choice[],done:()=>void}){
  const accounts=useApi(gcp,['settings'])
  const [fields,set]=useState<Record<string,string>>({})
  const [projects,projectList]=useState<any[]>([])
  const [data,resources]=useState<any>()
  const [preview,review]=useState<any>()
  const [busy,wait]=useState(false)
  const [error,fail]=useState('')
  const params=new URLSearchParams(location.search)
  const account=accounts.data?.accounts.find((a:any)=>a.id===fields.account)
  const vm=data?.instances.find((v:any)=>v.id===fields.instance)
  const network=vm?.interfaces.find((n:any)=>n.name===fields.nic)?.network
  const policy=data?.policies.find((p:any)=>p.id===fields.policy)
  function field(key:string,value:string){
    review(null);fail('')
    const next={...fields,[key]:value}
    const order=['account','project','instance','nic','policy','priority']
    if(order.includes(key))for(const k of order.slice(order.indexOf(key)+1))delete next[k]
    if(key==='account')projectList([])
    if(key==='account'||key==='project')resources(null)
    if(key==='policy')next.scope=data?.policies.find((p:any)=>p.id===value)?.description.match(/^aegis-live:(.+):ready$/)?.[1]??''
    set(next)
  }
  function choose(key:string,label:string,items:any[],optional=false){
    return <label>{label}<Select required={!optional} value={fields[key]??''} onChange={e=>field(key,e.target.value)}>
      <option value="">{optional?'Single approval':'Select…'}</option>
      {items.map(([value,text])=><option key={value} value={value}>{text}</option>)}</Select></label>
  }
  function input(k:string,label:string,type='text'){
    return <label>{label}<Input required autoComplete="off" type={type} value={fields[k]??''} onChange={e=>field(k,e.target.value)}/></label>
  }
  async function run(step:string){
    wait(true);fail('')
    try{
      if(step==='projects'||step==='resources'){
        const url=gcp+'/'+account.id+'/'+step+'?revision='+account.revision+(step==='resources'?'&project='+encodeURIComponent(fields.project):'')
        const result=await api(url,{method:'POST'})
        if(step==='projects')projectList(result.projects)
        else resources(result)
        return
      }
      const {project,instance,policy,nic,priority,primary,fallback,scope,ticket,start,end,operator,security,owner,writer,reader,health,source,key}=fields
      const boundary={account:account.id,revision:account.revision,project,instance,policy,nic,priority:Number(priority),
        primary,fallback,scope,ticket,start:Date.parse(start)/1000,end:Date.parse(end)/1000,operator,
        approvers:[security,owner].filter(Boolean),accounts:{writer,policy:reader,health},source,key,alert:params.get('alert')??''}
      if(step==='preview')review(await post('/preview',boundary))
      else {await post('/register',{boundary,digest:preview.digest});set({});review(null);done()}
    }catch(e){fail((e as Error).message)}finally{wait(false)}
  }
  const person=(role:string)=>choices.filter(c=>c.role===role).map(c=>[c.name,c.name])
  return <form autoComplete="off" className="rounded-xl border border-ink-700 p-4" onSubmit={e=>{e.preventDefault();void run('preview')}}>
    <fieldset disabled={busy} className="space-y-4">
      <h3 className="font-semibold">1 · Select a synced sandbox VM</h3>
      {params.has('alert')&&<p className={muted}>Investigation {params.get('alert')} · Only the linked asset can be enrolled.</p>}
      {accounts.error&&<ErrorState message={accounts.error} onRetry={accounts.reload}/>}
      <div className={grid}>
        {choose('account','Discovery account',accounts.data?.accounts.map((a:any)=>[a.id,a.email])??[])}
        <Button type="button" className="self-end" variant="outline" disabled={!account} onClick={()=>run('projects')}>Find projects</Button>
        {projects.length>0&&choose('project','Project',projects.map(p=>[p.id,p.id]))}
        {fields.project&&<Button type="button" variant="outline" className="self-end" onClick={()=>run('resources')}>Discover resources</Button>}
      </div>
      {!account&&<p className={muted}>Connect a read-only account in Google Cloud and sync Compute inventory first.</p>}
      {data&&<>
        <div className={grid}>
          {choose('instance','Virtual machine',data.instances.filter((v:any)=>v.asset_id&&(!params.has('asset')||v.asset_id===params.get('asset'))).map((v:any)=>[v.id,v.name+' · '+v.zone]))}
          {choose('nic','Network and interface',vm?.interfaces.map((n:any)=>[n.name,n.network+' · '+n.name])??[])}
          {choose('policy','Global firewall policy',data.policies.filter((p:any)=>p.networks.length===1&&p.networks[0]===network).map((p:any)=>[p.id,p.name]))}
          {choose('priority','Restrict public ingress',policy?.rules.filter((r:any)=>r.action==='allow'&&r.direction==='INGRESS'&&r.match?.srcIpRanges?.includes('0.0.0.0/0')).map((r:any)=>[r.priority,'Priority '+r.priority+' · '+r.match.layer4Configs?.[0]?.ports?.join(', ')])??[])}
          {input('primary','Approved private CIDR')}{input('fallback','Recovery CIDR')}
        </div>
        <p className={muted}>Only an existing public TCP rule on a dedicated VM account is eligible. The project needs the emberwatch-sandbox=true label. Never open public access to qualify.</p>
        <h3 className="font-semibold">2 · Limit the change</h3>
        <div className={grid}>
          {input('scope','Scope from policy marker')}{input('ticket','Authorization reference')}
          {input('start','Start · local time','datetime-local')}{input('end','End · max 1 hour','datetime-local')}
          {choose('operator','Requesting operator',person('operator'))}
          {choose('security','Security approver',person('approver'))}
          {choose('owner','Additional owner approval',person('approver').filter(([n])=>n!==fields.security),true)}
        </div>
        <h3 className="font-semibold">3 · Separate service identities</h3>
        <p className={muted}>Use independent policy and health publishers in Cloud Monitoring. The delegation key must be separate from discovery and have no direct write permission.</p>
        <div className={grid}>
          {input('writer','Firewall writer email','email')}{input('reader','Policy reader email','email')}{input('health','Health reader email','email')}
          {input('source','Delegating account email','email')}
          <label className="md:col-span-2">Delegation key · PKCS8 PEM<textarea required autoComplete="off" spellCheck={false} className="h-20 rounded-lg border border-ink-700 bg-ink-900 p-2 text-xs [-webkit-text-security:disc]" value={fields.key??''} onChange={e=>field('key',e.target.value)}/></label>
        </div>
        <Button disabled={!vm?.asset_id||!fields.priority||!account}>Run read-only validation</Button>
        {preview&&<><Plan review={preview.review}/><p className={muted}>Validation checks the baseline and target. The operator still needs independent evidence and approval to execute.</p>
          <Button type="button" onClick={()=>run('register')}>Register this boundary</Button></>}
      </>}
    </fieldset>
    {busy&&<Spinner/>}{error&&<p role="alert" className="text-warn">{error}</p>}
  </form>
}


function Audit({scope}:{scope:string}){
  const [cursor,set]=useState<number>()
  const events=useApi(base+'/audit?scope='+encodeURIComponent(scope)+(cursor?'&before='+cursor:''))
  if(events.error)return <ErrorState message={events.error} onRetry={events.reload}/>
  if(!events.data)return <Spinner/>
  return <section className="space-y-2 rounded-lg bg-black/20 p-3 text-xs">
    <p className="break-all">Verified journal head · {events.data.head||'No events'}</p>
    {events.data.events.map((row:any)=><details key={row.seq}>
      <summary className="cursor-pointer py-1">#{row.seq} · {new Date(row.recorded*1000).toLocaleString()} · {row.actor} · {row.event.replaceAll('_',' ')}</summary>
      <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-all">{JSON.stringify(row.data,null,2)}</pre>
    </details>)}
    {events.data.before&&<Button variant="ghost" onClick={()=>set(events.data.before)}>Older events</Button>}
    {cursor&&<Button variant="ghost" onClick={()=>set(undefined)}>Latest</Button>}
  </section>
}

function ReviewPolicy({item,templates,refresh}:{item:any,templates:Checklist[],refresh:()=>void}){
  const {policy,review}=item
  const [selection,select]=useState<string>(policy.template_id)
  const [reason,setReason]=useState('')
  const [busy,wait]=useState(false)
  const [error,fail]=useState('')
  async function save(){
    wait(true);fail('')
    try{
      await post('/review-policy',{scope:review.scope.id,version:policy.version,template_id:selection,reason})
      refresh()
    }catch(e){fail((e as Error).message)}finally{wait(false)}
  }
  const selected=templates.find(t=>t.id===selection)
  return <fieldset disabled={busy} className="space-y-3 rounded-lg bg-ink-800 p-4">
    <h4 className="font-medium">Review policy · version {policy.version}</h4>
    <p className={muted}>Applies to the next request. Every assigned reviewer must confirm the required steps. Standard approval rules always apply.</p>
    <div className="grid gap-3 text-sm md:grid-cols-2">
      <label className="grid gap-1">Required checklist
        <Select value={selection} onChange={e=>select(e.target.value)}>
          <option value="">Operator chooses optional steps</option>
          {templates.map(t=><option key={t.id} value={t.id}>{t.name}</option>)}
        </Select>
      </label>
      <label>Policy change reason<Input value={reason} maxLength={240} onChange={e=>setReason(e.target.value)}/></label>
    </div>
    {selected&&<ol className="list-inside list-decimal text-sm text-ink-200">{selected.steps.map(step=><li key={step}>{step}</li>)}</ol>}
    {selection!==policy.template_id&&<Button variant={selection?'secondary':'danger'} disabled={reason.trim().length<8} onClick={save}>
      {selection?'Require checklist':'Remove requirement'}
    </Button>}
    {error&&<p role="alert" className="text-warn">{error}</p>}
  </fieldset>
}

function BoundaryRow({canManage,templates,item,refresh,frozen,live}:{canManage:boolean,templates:Checklist[],item:any,refresh:()=>void,frozen:boolean,live:boolean}){
  const {role,principal}=useSession()
  const {review:r,case:c,stopped}=item
  const [audit,show]=useState(false)
  const [confirm,type]=useState('')
  const [reason,explain]=useState('')
  const [busy,wait]=useState(false)
  const [error,fail]=useState('')
  const [optional,setTemplate]=useState('')
  const required=item.policy.template_id
  const template=required||optional
  const [checks,setChecks]=useState<string[]>([])
  useEffect(()=>{setChecks([]);type('');explain('')},[c?.id,c?.proofs.policy_read?.revision])
  const checklist:Checklist|undefined=c?.checklist
  const steps=checklist?.steps??[]
  const s=c?.status
  const revision=c?.proofs.policy_read?.revision
  const seat=principal===r.members.security?'security':'owner'
  const operator=role==='operator'
  const active=!stopped&&!frozen&&(!operator||live||!c||s==='cancelled')
  const reviewing=['observing','authorized'].includes(s)
  const retry=operator&&active&&['applying','rolling_back'].includes(s)&&c?.dispatch_grant!==c?.grant?.id
  async function act(action:string){
    fail('');wait(true)
    try{
      await post('/step',{scope:r.scope.id,action,confirm,reason,
        ...(action==='request'?{policy_version:item.policy.version}:{}),
        template_id:action==='request'?template:'',
        attested:action==='approve'?steps.filter(step=>checks.includes(step)):[],
        revision:revision??'',case_id:c?.id??''})
      type('');explain('')
    }catch(e){fail((e as Error).message)}finally{wait(false);refresh()}
  }
  const needsConfirm=active&&((role==='approver'&&reviewing&&revision&&!c?.approvals[seat])||(operator&&['authorized','rollback_available'].includes(s)))
  return <details className="rounded-xl border border-ink-700 p-4" open={!!c&&!['verified','rolled_back','cancelled'].includes(s)}>
    <summary className="cursor-pointer break-words font-medium">{r.scope.project} / {r.scope.service} · {r.scope.id}
      <span className="ml-3 text-sm text-accent">{stopped?'Stopped · ':''}{s?.replaceAll('_',' ')??'Registered'}</span>
    </summary>
    <div className="mt-4 space-y-4">
      <Plan review={r}/>
      {canManage&&active&&(!c||s==='cancelled')&&<ReviewPolicy key={item.policy.version} item={item} templates={templates} refresh={refresh}/>}
      {c&&<>
        <p className={muted}>Case {c.id} · Challenge {c.challenge} · Operation {c.effect_operation??'baseline'}</p>
        <div className="grid gap-3 sm:grid-cols-3">
          {['policy_read','health_read'].map(k=>{
            const proof=c.proofs[k]
            return <div key={k} className="rounded-lg bg-ink-800 p-3 text-sm"><b>{k==='policy_read'?'Effective policy':'Service health'}</b>
              <p>{!proof?'Awaiting evidence':k==='policy_read'?(proof.public_admin?'Public ingress':'Private ingress')+' · '+proof.private_route:(proof.private_healthy?'Healthy':'Unhealthy')+' · fallback '+(proof.fallback_ready?'ready':'unavailable')}</p>
              {proof&&<small>{new Date(proof.observed_at*1000).toLocaleString()} · {proof.revision}</small>}</div>})}
          <div className="rounded-lg bg-ink-800 p-3 text-sm"><b>Approval record</b>{['security','owner'].filter(k=>r.members[k]).map(k=><p key={k}>{r.members[k]} · {c.approvals[k]?'Approved':'Pending'}</p>)}</div>
        </div>
        {c.hold_reason&&<p role="alert" className="text-warn">{c.hold_reason}</p>}
        {['verifying','rollback_verifying'].includes(s)&&<p className={muted}>Collect fresh samples at least 30 seconds after the change, then verify both sources.</p>}
      </>}
      <fieldset disabled={busy} className="space-y-3">
        {operator&&active&&(!c||s==='cancelled')&&templates.length>0&&<>
          <label className="grid gap-1 text-sm">Approval checklist
            <Select disabled={!!required} value={template} onChange={e=>setTemplate(e.target.value)}>
              <option value="">Standard approval only</option>
              {templates.map(t=><option key={t.id} value={t.id}>{t.name}</option>)}
            </Select>
          </label>
          {required&&<p className={muted}>Required by review policy · version {item.policy.version}</p>}
          <ol className="list-inside list-decimal text-sm text-ink-300">{templates.find(t=>t.id===template)?.steps.map(step=><li key={step}>{step}</li>)}</ol>
        </>}
        {checklist&&<div className="space-y-2 rounded-xl bg-ink-800 p-4">
          <h4 className="font-medium">{checklist.name}</h4>
          {steps.map(step=><label key={step} className="flex items-start gap-2 break-all text-sm">
            {needsConfirm&&!operator?<input type="checkbox" className="mt-1 accent-orange-500" checked={checks.includes(step)}
              onChange={e=>setChecks(e.target.checked?[...checks,step]:checks.filter(s=>s!==step))}/>:<span>•</span>}{step}
          </label>)}
        </div>}
        {needsConfirm&&<label className="grid gap-1 text-sm">Type {r.scope.project} to confirm this revision and its private recovery plan<Input value={confirm} onChange={e=>type(e.target.value)}/></label>}
        <div className="flex flex-wrap gap-2">
          {operator&&active&&(!c||s==='cancelled')&&<Button onClick={()=>act('request')}>Request change</Button>}
          {operator&&(reviewing||['verifying','rollback_verifying','rollback_available'].includes(s))&&<Button variant="secondary" onClick={()=>act('verify')}>Verify policy and health</Button>}
          {needsConfirm&&<Button variant={operator?'danger':'default'} disabled={confirm!==r.scope.project||(!operator&&steps.some(step=>!checks.includes(step)))} onClick={()=>act(!operator?'approve':s==='authorized'?'execute':'recover')}>{!operator?'Approve revision':s==='authorized'?'Execute live restriction':'Apply private fallback'}</Button>}
          {retry&&<><Input aria-label="Confirm project for dispatch retry" placeholder={r.scope.project} value={confirm} onChange={e=>type(e.target.value)}/><Button variant="danger" disabled={confirm!==r.scope.project} onClick={()=>act('retry')}>Retry live dispatch</Button></>}
          {operator&&['applying','rolling_back'].includes(s)&&c?.dispatch_grant===c?.grant?.id&&<Button onClick={()=>act('reconcile')}>Reconcile by readback</Button>}
          {live&&role==='admin'&&frozen&&c?.dispatch_grant&&<Button variant="danger" onClick={()=>act('fence')}>Retry provider fence</Button>}
          <Button variant="ghost" onClick={()=>show(!audit)}><History/>Audit and snapshots</Button>
        </div>
        {role==='approver'&&reviewing&&active&&<div className="flex gap-2"><Input aria-label="Rejection reason" placeholder="Reason for rejecting this change" maxLength={240} value={reason} onChange={e=>explain(e.target.value)}/><Button variant="danger" disabled={!reason.trim()} onClick={()=>act('reject')}>Reject</Button></div>}
      </fieldset>
      {busy&&<Spinner/>}{error&&<p role="alert" className="text-warn">{error}</p>}
      {audit&&<Audit key={s+JSON.stringify(c?.approvals)} scope={r.scope.id}/>}
    </div>
  </details>
}

function Archive({state,reload}:{state:any,reload:()=>void}){
  const [fields,set]=useState({bucket:'',policy_project:'',health_project:'',days:90})
  const [error,fail]=useState('')
  const [busy,wait]=useState(false)
  async function verify(){
    wait(true);fail('')
    try{await post(state?'/archive/check':'/archive',state?{}:fields)}
    catch(e){fail((e as Error).message)}finally{wait(false);reload()}
  }
  return <section className="rounded-xl border border-ink-700 p-4 space-y-3">
    <h3 className="font-semibold">Independent evidence</h3>
    {state?<div className={grid}>
      <div><b>{state.failed?'Archive check failed':state.pending?'Archive syncing':'Checkpoint verified'}</b>
        <p className={muted}>{state.bucket} · {state.days} days minimum</p></div>
      <div>Journal through #{state.synced} · {state.pending} pending<p className={muted}>{state.checked?new Date(state.checked*1000).toLocaleString():'Awaiting readback'}</p></div>
      <div className={muted}>Policy · {state.policy_project}<br/>Health · {state.health_project}</div>
      {state.scan&&<div className={muted}>Historical readback · {state.scan.completed
        ?'through #'+state.scan.through+' on '+new Date(state.scan.completed*1000).toLocaleString()
        :'first pass pending'}{state.scan.target>0&&<p>Current pass · {state.scan.cursor} of {state.scan.target}</p>}</div>}
    </div>:<>
      <p className={muted}>Use a dedicated private Cloud Storage bucket with retention already locked. The attached workload identity needs bucket read and object create/read. Pinning is permanent for this workspace and copies the full journal. Keep each publisher in its own project.</p>
      <div className={grid}>
        {([['bucket','Locked bucket'],['policy_project','Policy monitoring project'],['health_project','Health monitoring project'],['days','Minimum retention days']] as const).map(([k,label])=>
          <label key={k}>{label}<Input type={k==='days'?'number':'text'} value={fields[k]} onChange={e=>set({...fields,[k]:k==='days'?Number(e.target.value):e.target.value.trim()})}/></label>)}
      </div>
    </>}
    <Button variant="secondary" disabled={busy} onClick={verify}>{busy?'Checking…':state?'Verify archive now':'Verify and pin destination'}</Button>
    {error&&<p role="alert" className="text-warn">{error}</p>}
  </section>
}

function Lifecycle({data,admin,reload}:{data:any,admin:boolean,reload:()=>void}){
  const [scope,target]=useState('')
  const [reviewer,assign]=useState('')
  const [reason,write]=useState('')
  const [confirm,type]=useState('')
  const [message,tell]=useState('')
  const [busy,wait]=useState(false)
  const active=data.scopes.filter((i:any)=>!i.review.retired)
  const recovery=data.frozen&&!active.length
  async function send(id?:string,approve=false){
    wait(true);tell('')
    try{
      await post(id?'/lifecycle/decide':'/lifecycle',id?{id,approve,confirm}:{scope:recovery?'':scope,reviewer,reason})
      tell(id?'Decision recorded':'Review requested')
      target('');assign('');write('');type('')
    }catch(e){tell((e as Error).message)}finally{wait(false);reload()}
  }
  return <div className="space-y-3">
    {admin&&(active.length>0||recovery)&&<details key={String(recovery)} className="rounded-xl border border-ink-700 p-4">
      <summary className="cursor-pointer font-semibold">{recovery?'Recover after stop':'Retire or replace a boundary'}</summary>
      <p className={muted+' my-3'}>{recovery?'Reopen enrollment only. Old scopes and approvals stay disabled. Select an unrestricted local approver.':'Retirement removes the stored delegation key from the active record. Revoke it in Google Cloud, then enroll a new scope with new credentials and approvals.'}</p>
      <div className={grid}>
        {!recovery&&<label>Boundary to retire<Select value={scope} onChange={e=>target(e.target.value)}><option value="">Select boundary</option>{active.map((i:any)=><option key={i.review.scope.id}>{i.review.scope.id}</option>)}</Select></label>}
        <label>Independent reviewer<Select aria-label="Independent reviewer" value={reviewer} onChange={e=>assign(e.target.value)}><option value="">Select reviewer</option>{data.choices.filter((c:Choice)=>c.role==='approver'&&(!recovery||!c.name.startsWith('oidc:'))).map((c:Choice)=><option key={c.name}>{c.name}</option>)}</Select></label>
        <label>Change ticket and reason<Input value={reason} maxLength={240} onChange={e=>write(e.target.value)}/></label>
      </div>
      <Button className="mt-3" disabled={busy||(!scope&&!recovery)||!reviewer||reason.trim().length<8} onClick={()=>send()}>Request independent review</Button>
    </details>}
    {data.pending.map((item:any)=><div key={item.id} className="rounded-xl border border-ink-700 p-4 space-y-2">
      <strong>{item.scope?'Retire '+item.scope:'Reopen enrollment only'}</strong>
      <p>{item.reason}</p><p className={muted}>{item.requester} → {item.reviewer} · Expires {new Date(item.expires*1000).toLocaleTimeString()}</p>
      {!admin&&<><Input aria-label="Confirm review target" placeholder={'Type '+(item.scope||'REARM')} value={confirm} onChange={e=>type(e.target.value)}/>
        <Button disabled={busy||confirm!==(item.scope||'REARM')} onClick={()=>send(item.id,true)}>Approve request</Button>
        <Button variant="ghost" disabled={busy||confirm!==(item.scope||'REARM')} onClick={()=>send(item.id)}>Reject request</Button></>}
    </div>)}
    {message&&<p role="status">{message}</p>}
  </div>
}

export function Enforcement(){
  const {role}=useSession()
  const {data,error,reload}=useApi(base)
  const [editing,edit]=useState(false)
  const [control,open]=useState(false)
  const [audit,show]=useState(false)
  const [confirm,type]=useState('')
  const [reason,explain]=useState('')
  const [message,tell]=useState('')
  const [busy,wait]=useState(false)
  const admin=role==='admin'
  useEffect(()=>{
    if(location.hash==='#settings-Enforcement')document.getElementById('settings-Enforcement')?.scrollIntoView()
    const timer=setInterval(()=>{if(!document.hidden)void reload()},20000)
    return ()=>clearInterval(timer)
  },[reload])
  async function stop(){
    wait(true)
    try{
      const result=await post('/stop',{confirm,reason})
      tell(result.unconfirmed.length?'Local stop saved. Provider fence unconfirmed for '+result.unconfirmed.join(', '):'Dispatch frozen. Check previously dispatched cases for accepted changes.')
      open(false);type('');explain('')
    }catch(e){tell((e as Error).message)}finally{wait(false);void reload()}
  }
  return <Card><CardHeader icon={<ShieldCheck/>} title="GCP Live Enforcement" subtitle="Dedicated sandbox firewall policies" actions={<Button variant="ghost" onClick={reload}><RefreshCw/>Refresh</Button>}/>
    <CardBody className="space-y-4">
      {error&&<ErrorState message={error} onRetry={reload}/>}
      {admin&&<div className="flex flex-wrap items-center gap-2">
        <Button disabled={data?.frozen||!data?.archive||data.archive.failed} onClick={()=>edit(!editing)}><ChevronRight/>{editing?'Close setup':'New boundary'}</Button>
        <Button variant="ghost" onClick={()=>show(!audit)}>Global journal</Button>
        <Button className="ml-auto" variant="danger" onClick={()=>open(!control)}><OctagonX/>Emergency stop</Button>
      </div>}
      {control&&<div className="space-y-2 rounded-xl border border-crit/40 p-4">
        <p>Freeze every console boundary and cancel pending requests. Existing scopes stay stopped. Already accepted writes need independent review.</p>
        <Input placeholder="Reason for stop" aria-label="Stop reason" value={reason} maxLength={240} onChange={e=>explain(e.target.value)}/>
        <Input placeholder="Type STOP" aria-label="Confirm global stop" value={confirm} onChange={e=>type(e.target.value)}/>
        <Button variant="danger" disabled={busy||confirm!=='STOP'||!reason.trim()} onClick={stop}>Stop all dispatch</Button>
      </div>}
      {message&&<p role="status">{message}</p>}
      {admin&&data?.can_manage&&<CaseOperations data={data} reload={reload}/>}
      {admin&&data&&<Archive state={data.archive} reload={reload}/>}
      {audit&&<Audit scope=""/>}
      {data?.frozen&&<p role="alert" className="text-warn">Global emergency stop is active. New requests and execution are blocked.</p>}
      {editing&&data&&!data.frozen&&<Enroll choices={data.choices} done={()=>{edit(false);void reload()}}/>}
      {data&&!data.scopes.length&&<p className={muted}>No assigned boundaries. No GCP changes are enabled for this account.</p>}
      {data&&!data.live&&<p className="text-amber-200">Live dispatch disabled by deployment. Reviews cannot change Google Cloud.</p>}
      {data&&<Lifecycle data={data} admin={admin} reload={()=>void reload()}/>}
      {data?.scopes.map((item:any)=>item.review.retired?<p key={item.review.scope.id} className={muted}>{item.review.scope.id} · Retired</p>:<BoundaryRow canManage={data.can_manage} templates={data.templates} key={item.review.scope.id} item={item} live={data.live} frozen={data.frozen} refresh={()=>void reload()}/>)}
    </CardBody>
  </Card>
}
