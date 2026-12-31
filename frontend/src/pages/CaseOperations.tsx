import {useState} from 'react'
import {ChartNoAxesCombined, ClipboardCheck, RefreshCw, Ticket} from 'lucide-react'
import {api, useApi} from '@/lib/api'
import {Button} from '@/components/ui/button'
import {Input} from '@/components/ui/input'
import {ErrorState, Spinner} from '@/components/ui/misc'

export type Checklist = {id:string,name:string,steps:string[]}
type Outcome = {id:string,scope:string,status:string,opened_at:number,decision_seconds:number|null,recovery_seconds:number|null,handoffs:number}
type Report = {total:number,decisions:number,verified:number,rolled_back:number,rejected:number,held:number,
  median_decision_seconds:number|null,median_recovery_seconds:number|null,median_handoffs:number|null,cases:Outcome[]}
type TicketState = {configured:boolean,url:string,field:string,items:{
  scope:string,case_id:string,ticket:string,status:string,external_state:string,synced_at:number
}[]}
const base='/api/enforcement/'
const hint='text-sm text-ink-300'
const panel='space-y-3 rounded-xl border border-ink-700 p-4'

function duration(seconds:number|null){
  if(seconds===null)return '—'
  if(seconds<60)return seconds.toLocaleString(undefined,{maximumFractionDigits:2})+'s'
  const mins=Math.floor(seconds/60)
  return mins<60?mins+'m '+Math.floor(seconds%60)+'s':Math.floor(mins/60)+'h '+mins%60+'m'
}

function Outcomes(){
  const {data,error,reload}=useApi<Report>(base+'outcomes')
  if(error)return <ErrorState message={error} onRetry={reload}/>
  if(!data)return <Spinner/>
  return <section className={panel}>
    <div className="flex flex-wrap items-center justify-between gap-2">
      <h3 className="font-medium">Change outcomes · {data.total} cases</h3>
      <Button size="sm" variant="ghost" onClick={reload}><RefreshCw/>Refresh outcomes</Button>
    </div>
    <div className="grid gap-3 md:grid-cols-3">
      {[
        ['Time to approval',duration(data.median_decision_seconds),data.decisions+' evidence-backed approval'+(data.decisions===1?'':'s')],
        ['Analyst handoffs',data.median_handoffs??'—','Changes of actor in the journal'],
        ['Time to recovery',duration(data.median_recovery_seconds),data.rolled_back+' verified rollback'+(data.rolled_back===1?'':'s')]
      ].map(([title,value,detail])=><div key={title} className="rounded-xl bg-ink-800 p-4">
        <div className={hint}>{title} · median</div><div className="my-2 text-2xl font-semibold tabular-nums">{value}</div>
        <div className={hint}>{detail}</div>
      </div>)}
    </div>
    <p className={hint}>{data.verified} verified changes · {data.rejected} rejected · {data.held} held</p>
    {!data.total?<p>No cases have been requested.</p>:<>
      <div className="overflow-x-auto">
        <table className="w-full whitespace-nowrap text-left text-sm tabular-nums [&_td]:py-3 [&_td]:pr-5 [&_th]:pr-5">
          <caption className="sr-only">Latest 50 change requests</caption>
          <thead className={hint}><tr>{['Boundary / case','Opened','Status','Approval','Handoffs','Recovery'].map(label=><th key={label}>{label}</th>)}</tr></thead>
          <tbody>{data.cases.map(row=><tr key={row.id} className="border-t border-ink-700">
            <td>{row.scope}<div className={hint}>{row.id}</div></td><td>{new Date(row.opened_at*1000).toLocaleString()}</td>
            <td className="text-accent">{row.status.replaceAll('_',' ')}</td><td>{duration(row.decision_seconds)}</td>
            <td>{row.handoffs}</td><td>{duration(row.recovery_seconds)}</td>
          </tr>)}</tbody>
        </table>
      </div>
      <p className={hint}>Latest 50 cases. Medians use all eligible records. Approval starts at request. Recovery starts when rollback becomes available. A dash means no measurement.</p>
    </>}
  </section>
}

function useAction(){
  const [busy,setBusy]=useState(false)
  const [error,fail]=useState('')
  const [message,tell]=useState('')
  async function send(path:string,json:object,success:string,done:()=>void){
    setBusy(true);fail('');tell('')
    try{
      await api(base+path,{method:'POST',json})
      tell(success);done()
    }catch(e){fail((e as Error).message)}finally{setBusy(false)}
  }
  return {busy,send,feedback:error?<p role="alert" className="text-warn">{error}</p>:<p role="status">{message}</p>}
}

function Templates({templates,reload}:{templates:Checklist[],reload:()=>void}){
  const [name,setName]=useState('')
  const [lines,setLines]=useState('')
  const steps=lines.split('\n').map(s=>s.trim()).filter(Boolean)
  const {busy,send,feedback}=useAction()
  return <fieldset className={panel} disabled={busy}>
    <h3 className="font-medium">Reusable review steps</h3>
    <p className={hint}>Operators can attach a checklist to a request. Each approver confirms every step independently. Retiring a checklist preserves existing requests.</p>
    <label className="block text-sm">Checklist name<Input maxLength={64} value={name} onChange={e=>setName(e.target.value)}/></label>
    <label className="block text-sm">Review steps, one per line
      <textarea className="block w-full rounded-lg border border-ink-600 bg-ink-800 p-3" rows={4} value={lines} onChange={e=>setLines(e.target.value)}/>
    </label>
    <p className={hint}>{steps.length} of 12 steps · Up to 160 characters each</p>
    <Button disabled={!name.trim()||!steps.length||steps.length>12||steps.some(s=>s.length>160)}
      onClick={()=>send('templates',{name:name.trim(),steps},'Checklist saved.',()=>{setName('');setLines('');reload()})}>Save checklist</Button>
    {feedback}
    {templates.map(t=><div key={t.id} className="flex items-start justify-between gap-3 border-t border-ink-700 pt-3">
      <div className="min-w-0 break-words">{t.name}<ol className="list-inside list-decimal text-sm text-ink-300">{t.steps.map(s=><li key={s}>{s}</li>)}</ol></div>
      <Button size="sm" variant="secondary" onClick={()=>send('templates/'+encodeURIComponent(t.id)+'/retire',{},'Checklist retired.',reload)}>Retire checklist</Button>
    </div>)}
  </fieldset>
}

function Tickets({scopes}:{scopes:any[]}){
  const {data,error,reload}=useApi<TicketState>(base+'tickets')
  const [url,setUrl]=useState('')
  const [field,setField]=useState('u_emberwatch_status')
  const [token,setToken]=useState('')
  const {busy,send,feedback}=useAction()
  if(error)return <ErrorState message={error} onRetry={reload}/>
  if(!data)return <Spinner/>
  return <fieldset className={panel} disabled={busy}>
    <h3 className="font-medium">ServiceNow change requests</h3>
    <p className={hint}>Use the change number as the boundary’s authorization reference. Sync writes the case summary to a dedicated field and reads back the ticket state. Only Emberwatch reviewers can authorize changes.</p>
    {data.configured?<div className="flex flex-wrap items-center justify-between gap-2">
      <span className="break-all">{data.url} · {data.field}</span>
      <label className="text-sm">Replacement OAuth token<Input type="password" autoComplete="new-password" value={token} onChange={e=>setToken(e.target.value)}/></label>
      <Button disabled={!token} onClick={()=>{void send('tickets/config',{url:data.url,field:data.field,token},'Replacement token verified.',reload);setToken('')}}>Test and rotate</Button>
      <Button variant="secondary" onClick={()=>send('tickets/disconnect',{},'Disconnected.',()=>{setToken('');reload()})}>Disconnect ServiceNow</Button>
    </div>:<>
      <div className="grid gap-3 text-sm xl:grid-cols-3">
        <label>ServiceNow instance URL<Input type="url" value={url} onChange={e=>setUrl(e.target.value)}/></label>
        <label>Case summary field<Input value={field} onChange={e=>setField(e.target.value)}/></label>
        <label>OAuth access token<Input type="password" autoComplete="new-password" value={token} onChange={e=>setToken(e.target.value)}/></label>
      </div>
      <Button disabled={!url||!field||!token} onClick={()=>{void send('tickets/config',{url,field,token},'Connection tested and saved.',reload);setToken('')}}>Test and connect ServiceNow</Button>
    </>}
    {feedback}
    {data.configured&&scopes.filter(i=>i.case&&!i.review.retired).map(({review:r,case:c})=>{
      const item=data.items.find(i=>i.scope===r.scope.id&&i.case_id===c.id)
      return <div key={c.id} className="flex flex-wrap items-center justify-between gap-3 border-t border-ink-700 pt-3">
        <div className="break-all">{r.scope.id} · {r.scope.authority_ref} · {c.status.replaceAll('_',' ')}
          <p className={hint}>{item?'Ticket state '+item.external_state+' · '+item.status+' sent '+new Date(item.synced_at*1000).toLocaleString():'No confirmed sync'}</p>
        </div>
        <Button variant="secondary" onClick={()=>send('tickets/sync',{scope:r.scope.id,case_id:c.id,url:data.url,field:data.field},'Ticket update verified.',reload)}>Sync {r.scope.authority_ref}</Button>
      </div>
    })}
  </fieldset>
}

const sources = {existing:'Current workflow',falcon:'Falcon',cortex:'Cortex',manual:'Manual review'}
type Pilot = {choices:{id:string,title:string,status:string,decided:string}[],unmatched:number,
  groups:{source:keyof typeof sources,count:number,baseline:number,measured:number,change_pct:number,
    complete_before:number,complete_after:number}[]}

function PilotComparison(){
  const {data,error,reload}=useApi<Pilot>(base+'pilot')
  const {busy,send,feedback}=useAction()
  const field="block w-full rounded-lg bg-ink-800 p-2 text-sm"
  if(error)return <ErrorState message={error} onRetry={reload}/>
  if(!data)return <Spinner/>
  return <section className={panel}>
    <div className="flex items-center justify-between"><h3>Matched asset reviews</h3>
      <Button variant="ghost" size="sm" onClick={reload}>Refresh comparisons</Button></div>
    <p className={hint}>Compare submission to decision, including waiting time. Baselines and evidence completeness are administrator assessments. Emberwatch times are measured. Only matched reviews count.</p>
    {data.groups.map(g=><div key={g.source} className="rounded-xl bg-ink-800 p-4">
      <b>{sources[g.source]} · {g.count} matched</b>
      <p>Median time {duration(g.baseline)} → {duration(g.measured)} · {Math.abs(g.change_pct)}% {g.change_pct<0?'longer':g.change_pct>0?'shorter':'change'}</p>
      <p className={hint}>Complete evidence {g.complete_before}/{g.count} → {g.complete_after}/{g.count}</p>
    </div>)}
    {feedback}
    {data.unmatched===0?<p>No unmatched decisions. Complete a review in Approvals to add a comparison.</p>:
      <form onSubmit={e=>{
        e.preventDefault()
        const form=e.currentTarget
        const values=new FormData(form)
        void send('pilot',{review_id:values.get('review'),source:values.get('source'),seconds:Number(values.get('seconds')),
          complete_before:values.get('before')==='yes',complete_after:values.get('after')==='yes'},
          'Comparison recorded.',()=>{form.reset();reload()})
      }}>
        <fieldset disabled={busy} className="grid gap-3 md:grid-cols-2">
          <label className="md:col-span-2">Asset decision · {data.unmatched} unmatched (latest 100)
            <select required name="review" className={field}><option value="">Select a decision</option>
              {data.choices.map(v=><option key={v.id} value={v.id}>{v.title} · {v.status} · {new Date(v.decided).toLocaleString()} · {v.id}</option>)}</select></label>
          <label>Baseline workflow<select name="source" required className={field}>
            <option value="">Choose workflow</option>{Object.entries(sources).map(([k,v])=><option key={k} value={k}>{v}</option>)}</select></label>
          <label>Baseline seconds<Input type="number" min={1} max={2592000} name="seconds" required/></label>
          {(['before','after'] as const).map(k=><label key={k}>Complete evidence in {k==='before'?'baseline':'Emberwatch'}?
            <select required name={k} className={field}><option value="">Assess evidence</option>
              <option value="yes">Yes</option><option value="no">No</option></select></label>)}
          <label className={hint}><input type="checkbox" required/> Equivalent case and timing rules. This entry is final.</label>
          <Button type="submit">Record comparison</Button>
        </fieldset>
      </form>}
  </section>
}

export function CaseOperations({data,reload}:{data:{templates:Checklist[],scopes:any[]},reload:()=>void}){
  const [view,select]=useState('')
  return <div className="space-y-3">
    <div className="flex flex-wrap gap-2">
      {([['Outcomes',ChartNoAxesCombined],['Pilot comparison',ChartNoAxesCombined],['Checklists',ClipboardCheck],['Ticket sync',Ticket]] as const).map(([label,Icon])=>
        <Button key={label} size="sm" variant={view===label?'default':'secondary'} aria-pressed={view===label}
          onClick={()=>select(view===label?'':label)}><Icon/>{label}</Button>)}
    </div>
    {view==='Outcomes'&&<Outcomes/>}
    {view==='Pilot comparison'&&<PilotComparison/>}
    {view==='Checklists'&&<Templates templates={data.templates} reload={reload}/>}
    {view==='Ticket sync'&&<Tickets scopes={data.scopes}/>}
  </div>
}
