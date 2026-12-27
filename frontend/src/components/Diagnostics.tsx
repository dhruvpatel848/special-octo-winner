import { useState } from 'react'
import { Link } from 'react-router-dom'
import { Activity, ArrowUpRight, ChevronRight, Cloud, Layers, ShieldAlert, ListChecks } from 'lucide-react'
import { fmtDateTime } from '@/lib/utils'
import './diagnostics.css'

type Source = {name:string;provider:string;state:string;observed:string|null;counts:Record<string,number>}
type Row = {id:string;kind:string;severity:string;entity:string;status:string;title:string}
const levels=['critical','high','medium','low','informational','unknown']
const colors=['#ff5069','#fe4a23','#ffc05d','#47d4ac','#9981ff','#818188']
const number=(n:number)=>n.toLocaleString()
const panel='min-w-0 rounded-2xl bg-white/[0.05] p-5'
const title='text-lg font-semibold tracking-tight'

type Collection = {
  name:string; state:string; observed:string|null; attempted?:string|null
  next_run?:string|null; interval?:number; failures?:number; failed_since?:string|null; count:number
}
function CollectionHealth({rows}:{rows:Collection[]}) {
  const attention = (r:Collection) => ['Interrupted','Overdue','Stale','Failed'].includes(r.state)
  const issues = rows.filter(attention).length
  const paused = rows.filter(r=>r.state==='Paused').length
  return <details className="min-w-0 rounded-2xl bg-white/[0.05] px-5">
    <summary className="cursor-pointer py-4 font-semibold">Collection health
      <span className={'ml-3 text-sm font-normal '+(issues?'text-amber-300':'text-ink-300')}>
        {rows.length ? (issues ? issues+' need attention · ' : '') + rows.filter(r=>r.state==='Synced').length+' of '+rows.length+' synced' + (paused?' · '+paused+' paused':'') : 'No sources connected'}
      </span>
    </summary>
    <p className="pb-3 text-sm text-ink-300">Last successful collection by source. Missing observations do not confirm recovery.</p>
    <ul className="max-h-80 overflow-y-auto">
      {[...rows].sort((a,b)=>Number(attention(b))-Number(attention(a))).map((r,i)=>
        <li key={i} className="grid gap-1 border-t border-white/10 py-3 text-sm md:grid-cols-3">
          <strong className="break-words">{r.name}</strong>
          <span className={attention(r)?'text-amber-300':r.state==='Synced'?'text-emerald-300':'text-ink-300'}>{r.state}
            {r.interval ? ' · Every '+r.interval+' min' : ''}
          </span>
          <span>{r.observed ? fmtDateTime(r.observed)+' · '+number(r.count)+(r.interval?' records':' samples') : 'No successful collection'}</span>
          {attention(r) && <span className="text-ink-300 md:col-span-3">
            {r.failed_since && r.failures ? r.failures+' failed since '+fmtDateTime(r.failed_since)+'. ' : ''}
            {r.state==='Failed' && r.next_run ? 'Next retry '+fmtDateTime(r.next_run)+'. ' : ''}
            {r.interval ? 'Check the scheduler and test this connection in Settings.' : 'Check monitor permissions and host availability.'}
          </span>}
        </li>)}
    </ul>
  </details>
}

export function DiagnosticOverview({data:d,select,access,endpoint}:{data:any;select:(id:string)=>void;access:()=>void;endpoint:()=>void}){
  const [filter,setFilter]=useState('Open')
  const k=d.kpis
  const count=k.active_incidents
  const rows:Row[]=filter==='Recent'?(d.recent_investigations??[]):d.investigation_table
  const trends:{window:string;higher:number;lower:number}[]=d.trends
  const peak=Math.max(1,...trends.map(t=>t.higher+t.lower))
  const sources:Source[]=d.cloud_access
  const metrics=[
    {icon:ShieldAlert,label:'Open exposures',value:d.open_exposure_count,to:'/vulnerabilities'},
    {icon:Layers,label:'Unmanaged assets',value:k.unassigned_shadow,to:'/assets'},
    {icon:ListChecks,label:'Pending approvals',value:k.pending_approvals,to:'/approvals'},
  ]
  let offset=0
  return <div className="diagnosis grid gap-4">
    <CollectionHealth rows={d.collection_health??[]}/>
    <div className="diag-ribbon grid grid-cols-2 rounded-2xl bg-white/[0.05] lg:grid-cols-4">
      {metrics.map(m=><Link key={m.to} to={m.to}><m.icon/><span>{m.label}<strong>{number(m.value)}</strong></span><ArrowUpRight/></Link>)}
      <button onClick={endpoint}><Activity/><span>Telemetry events<strong>{number(k.telemetry_events)}</strong></span><ArrowUpRight/></button>
    </div>
    <div className="grid gap-4 xl:grid-cols-[minmax(340px,2fr)_3fr]">
      <section className={panel}>
        <h2 className={title}>Active findings</h2>
        <div className="mt-5 flex flex-wrap items-center justify-evenly gap-6">
          <div className="relative w-[45%] min-w-36 max-w-52">
            <svg viewBox="0 0 120 120" className="-rotate-90" fill="none" strokeWidth={10} aria-hidden>
              <circle cx="60" cy="60" r="52" stroke="#ffffff0c"/>
              {levels.map((level,i)=>{
                const pct=count?100*d.by_severity[level]/count:0
                const start=offset
                offset+=pct
                return pct>0&&<circle key={level} cx="60" cy="60" r="52" pathLength={100} stroke={colors[i]} strokeDasharray={Math.max(pct*.9,pct-.8)+' 100'} strokeDashoffset={-start}/>
              })}
            </svg>
            <div className="absolute inset-0 grid place-content-center text-center"><strong className="text-3xl">{number(count)}</strong><span className="text-xs text-ink-300">Open records</span></div>
          </div>
          <dl className="grid min-w-36 flex-1 gap-3">{levels.map((l,i)=><div className="flex items-center gap-2" key={l}><i className="size-2 rounded-full" style={{background:colors[i]}}/><dt className="flex-1 capitalize text-ink-200">{l}</dt><dd>{d.by_severity[l]}</dd></div>)}</dl>
        </div>
      </section>
      <section className={panel}>
        <div className="flex flex-wrap items-center justify-between gap-2"><h2 className={title}>Alert activity</h2><Link to="/threats" className="text-ink-300 hover:text-white">Last hour ↗</Link></div>
        <p className="mt-2 text-xs text-ink-300"><span className="text-[#ff7652]">●</span> High &amp; critical　<span className="text-[#a58aff]">●</span> Other alerts</p>
        {trends.length?<div className="diag-bars">{trends.map(t=><div key={t.window} title={t.higher+' high or critical, '+t.lower+' other alerts'}>
          <b>{t.higher+t.lower}</b><i style={{height:145*t.higher/peak}}/><i style={{height:145*t.lower/peak}}/><small>{t.window}</small>
        </div>)}</div>:<p className="grid h-48 place-content-center text-ink-300">No alerts recorded in the last hour.</p>}
      </section>
    </div>
    <div className="grid gap-4 xl:grid-cols-[3fr_minmax(320px,2fr)]">
      <section className={panel} data-testid="priority-exposures">
        <header className="mb-2 flex flex-wrap items-center justify-between gap-3"><h2 className={title}>Investigation queue</h2>
          <div className="flex gap-1">{['Open','Recent'].map(v=><button key={v} aria-pressed={filter===v} className="rounded-lg px-3 py-2 text-ink-300 aria-pressed:bg-white/10 aria-pressed:text-white" onClick={()=>setFilter(v)}>{v}</button>)}</div>
        </header>
        <p className="mb-2 text-xs text-ink-300">{filter==='Open'?'Open alerts and exposures by severity':'Latest alerts, including closed investigations'}</p>
        {rows.slice(0,6).map(r=><Link className="diag-line" key={r.kind+r.id} to={(r.kind==='finding'?'/vulnerabilities':'/threats')+'?id='+encodeURIComponent(r.id)}>
          <span className="min-w-0 flex-1"><strong className="block font-medium">{r.title}</strong><small>{r.entity} · {r.status}</small></span><span className={'severity capitalize '+r.severity}>{r.severity}</span><ChevronRight size={16}/>
        </Link>)}
        {!rows.length&&<p className="py-6 text-ink-300">No matching records in the latest investigation snapshot.</p>}
      </section>
      <aside className="grid content-start gap-4">
        <button className={panel+' text-left hover:bg-white/10'} onClick={access}>
          <span className="flex items-center gap-2"><Cloud size={19} className="text-accent"/><b className="flex-1">Cloud access</b><ArrowUpRight size={16}/></span>
          <span className="mt-2 block text-ink-300">{sources.length?sources.filter(s=>s.state==='Synced').length+' of '+sources.length+' log sources synced':'Connect audit and firewall logs'}</span>
        </button>
        <section className={panel}><h2 className={title}>Asset risk</h2>
          {d.top_entities.slice(0,5).map((a:{id:string;hostname:string;risk_score:number})=><button key={a.id} className="diag-line w-full text-left" onClick={()=>select(a.id)}><span className="min-w-0 flex-1 truncate">{a.hostname}</span><meter min="0" max="100" value={a.risk_score} aria-label="Risk score"/>{a.risk_score}<ChevronRight size={16}/></button>)}
          {!d.top_entities.length&&<p className="mt-4 text-ink-300">No risk scores available.</p>}
        </section>
        <Link to="/agents" className={panel+' flex flex-wrap justify-between gap-2 hover:bg-white/10'}>Telemetry parsed <strong>{k.telemetry_events?Math.round(d.adaptive.telemetry_parse_coverage)+'%':'—'} · {d.adaptive.unparsed_events} unparsed ↗</strong></Link>
      </aside>
    </div>
  </div>
}

export function AccessReview({sources}:{sources:Source[]}){
  return <div className="diagnosis grid gap-4">
    <header className={panel+' flex flex-wrap items-center justify-between gap-4'}>
      <div><h2 className={title}>Recorded access decisions</h2><p className="mt-2 max-w-3xl text-ink-300">One hour ending at each sync. Past API calls and firewall decisions cannot establish current permissions or end-to-end reachability. Missing records leave access unknown.</p></div>
      <Link className="rounded-lg bg-white/10 px-4 py-3 hover:bg-white/15" to="/settings">Manage connections ↗</Link>
    </header>
    {!sources.length&&<div className={panel}>No access logs connected. Add AWS CloudWatch Logs, Azure Monitor Logs or Google Cloud Logging in Settings.</div>}
    {sources.map(s=><article key={s.name} className={panel}>
      <header className="flex flex-wrap items-center justify-between gap-2"><h3 className={title}>{s.name} <small className="font-normal text-ink-300"> · {s.provider}</small></h3><span>{s.state} · {s.observed?fmtDateTime(s.observed):'Awaiting first snapshot'}</span></header>
      <div className="my-4 grid grid-cols-2 gap-3 lg:grid-cols-4">
        {[['iam_success','API successes'],['iam_denied','Access denials'],['network_allowed','Network allows'],['network_denied','Network denies']].map(([key,label])=><div key={key} className="rounded-xl bg-white/5 p-4"><span className="text-ink-200">{label}</span><strong className="mt-2 block text-2xl">{s.counts[key]??'—'}</strong></div>)}
      </div>
      <p className="text-ink-300">{s.observed?(s.counts.unclassified??0)+' unclassified · ':''}A dash means no matching evidence.</p>
      <details className="mt-3"><summary className="cursor-pointer text-ink-100">How are these outcomes counted?</summary>
        <p className="mt-2 max-w-3xl leading-relaxed text-ink-300">{s.provider==='AWS CloudWatch Logs'?
          'API counts use CloudTrail API calls without recorded errors and explicit access denials. Network counts use ACCEPT and REJECT entries in default version 2 VPC Flow Logs. Each connection reads one log group.':
          s.provider==='Azure Monitor Logs'?
          'API counts use successful Azure Activity operations with an authorization action and Forbidden responses. Network counts use Azure Firewall network rules that recorded Allow or Deny. Only available tables contribute.':
          'API counts use Cloud Audit Logs with granted checks and successful status, or a permission-denied status. Network counts use firewall logs with ALLOWED or DENIED dispositions.'}</p>
      </details>
    </article>)}
  </div>
}
