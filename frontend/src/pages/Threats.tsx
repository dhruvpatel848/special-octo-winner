import { useSearchParams } from 'react-router-dom'
import { ChevronRight, CircleCheck, Fingerprint, History, Inbox, Monitor, Radar, RefreshCw, Search, X, Ban, Lightbulb, ShieldAlert, ShieldCheck, Undo2 } from 'lucide-react'
import * as React from 'react'
import { AssetDrawer } from '@/components/AssetDrawer'
import { SocWorkbench } from '@/components/SocWorkbench'
import { ExecBadge, JsonView, SeverityBadge, StatusBadge } from '@/components/domain'
import { InsightBlock } from '@/components/mission/Widgets'
import { Badge } from '@/components/ui/badge'
import { Card, CardBody, CardHeader } from '@/components/ui/card'
import { Input, Select } from '@/components/ui/input'
import { Empty, Stat } from '@/components/ui/misc'
import { Sheet } from '@/components/ui/sheet'
import { useApi } from '@/lib/api'
import { useMission } from '@/lib/mission'
import { fmtDateTime, titleCase } from '@/lib/utils'

import './threats.css'

type Detection = {
  id:string; title:string; ts:string; severity:string; confidence:number; status:string
  affected_assets?:{id:string;name:string}[]; rule:string; asset_name?:string|null; asset_id:string|null; technique:string; tactic:string; source:string
  evidence:Record<string, unknown>
}

const open = (a:Detection) => ['new','triaged','correlated','open'].includes(a.status)
const urgent = (a:Detection) => ['critical','high'].includes(a.severity)
const groups = [
  {label:'All alerts', icon:Radar, match:()=>true},
  {label:'Open', icon:Inbox, match:open},
  {label:'High risk · open', icon:ShieldAlert, match:(a:Detection)=>open(a)&&urgent(a)},
  {label:'Closed', icon:CircleCheck, match:(a:Detection)=>a.status==='closed'},
]
const sourceLabel = (s:string) => ['siem','edr','soar'].includes(s) ? s.toUpperCase() : titleCase(s)
const hour = 3600000
const slot = (a:Detection) => Math.floor(Date.parse(a.ts)/hour)
const timeLabel = (n:number) => fmtDateTime(new Date(n*hour).toISOString())
const pageSize = 30

function Confidence({item}:{item:Detection}) {
  if(item.evidence?.confidence_reported===false || !Number.isFinite(item.confidence)) return <>Unreported</>
  const n=Math.round(item.confidence*100)
  return <span className="det-score"><span><i style={{width:n+'%'}}/></span>{n}%</span>
}

function Evidence({value}:{value:unknown}) {
  if(value===null || value===undefined) return <>Not reported</>
  if(typeof value!=='object') return <>{String(value)}</>
  if(!Object.keys(value).length) return <>None</>
  if(Array.isArray(value)) return <ul>{value.map((entry,i)=><li key={i}><Evidence value={entry}/></li>)}</ul>
  return <dl>{Object.entries(value).map(([key,entry])=><div key={key}>
    <dt>{titleCase(key)}</dt><dd><Evidence value={entry}/></dd>
  </div>)}</dl>
}

type Revision = {revision:number; received:string; observation:{
  fields:{title:string;severity:string}; reported:string|null; provider:string; evidence:unknown
}}
function ObservationHistory({id}:{id:string}){
  const [pages,setPages]=React.useState<number[]>([])
  const {data,error,reload}=useApi<Revision[]>('/api/alerts/'+encodeURIComponent(id)+'/observations'+
    (pages.length?'?before='+pages[pages.length-1]:''),['alert'])
  return <>
    <h3><History size={18}/>Source revisions</h3>
    {error ? <button onClick={()=>void reload()}>Unable to load revisions · Retry</button> :
      !data ? 'Loading revisions…' : data.map(({revision,received,observation:o})=>
      <details key={revision} className="mb-2 rounded-xl bg-white/5 p-3">
        <summary className="cursor-pointer">#{revision} · {titleCase(o.fields.severity)} · Received {fmtDateTime(received)}</summary>
        <div className="det-evidence"><Evidence value={o}/></div>
      </details>)}
    {pages.length>0 && <button onClick={()=>setPages(pages.slice(0,-1))}>Newer revisions</button>}
    {data && data.length>0 && data[data.length-1].revision>1 &&
      <button className="ml-3" onClick={()=>setPages([...pages,data[data.length-1].revision])}>Older revisions</button>}
  </>
}

function Details({item,alerts,inspect,select}:{item:Detection;alerts:Detection[];inspect:(asset:string)=>void;select:(id:string)=>void}){
  const related=alerts.filter(a=>a.id!==item.id && a.asset_id===item.asset_id && a.rule===item.rule && a.source===item.source && item.asset_id)
  const [limit,setLimit]=React.useState(5)
  const panel=React.useRef<HTMLDivElement>(null)
  React.useEffect(()=>{panel.current?.parentElement?.scrollTo(0,0)},[item.id])
  return <div className="det-detail" ref={panel}>
    <div className="flex flex-wrap items-center gap-2"><SeverityBadge value={item.severity}/><StatusBadge value={item.status}/><span className="text-ink-300">{sourceLabel(item.source)}</span></div>
    <h2>{item.title}</h2>
    {item.source==='detection_engine' && typeof item.evidence?.unconfirmed_since==='string' &&
      <p className="text-amber-300">Unconfirmed since {new Date(item.evidence.unconfirmed_since).toLocaleString()}. The host stopped reporting this finding. Verify resolution before closing.</p>}
    <time dateTime={item.ts}>{new Date(item.ts).toLocaleString()}</time>
    {item.affected_assets?.length ? item.affected_assets.map(asset=><button key={asset.id} className="det-asset" onClick={()=>inspect(asset.id)}>
      <Monitor size={21}/><span><small>Affected cloud asset</small>{asset.name}</span><ChevronRight size={18}/>
    </button>) : item.asset_id ? <button className="det-asset" onClick={()=>inspect(item.asset_id!)}>
      <Monitor size={21}/><span><small>Affected asset</small>{item.asset_name || item.asset_id}</span><ChevronRight size={18}/>
    </button> : item.evidence?.asset_match ? <p className="text-warn">{String(item.evidence.asset_match)} · Check the resource ID and inventory connection.</p> : null}
    <dl className="det-facts">
      <div><dt>Detection rule</dt><dd>{item.rule}</dd></div>
      <div><dt>Confidence</dt><dd><Confidence item={item}/></dd></div>
      <div><dt>ATT&CK tactic</dt><dd>{item.tactic || 'Unmapped'}</dd></div>
      <div><dt>Technique</dt><dd>{item.technique || 'Unmapped'}</dd></div>
    </dl>
    <SocWorkbench alertId={item.id}/>
    <h3><Fingerprint size={18}/>Observed evidence</h3>
    <div className="det-evidence"><Evidence value={item.evidence}/></div>
    {item.id.startsWith("EXT-") && !!item.evidence?.observation && <ObservationHistory key={item.id} id={item.id}/>}
    {related.length>0 && <>
      <h3><History size={18}/>Same rule on this asset <span>{related.length}</span></h3>
      {related.slice(0,limit).map(a=><button key={a.id} className="det-history" onClick={()=>select(a.id)}>
        <span>{fmtDateTime(a.ts)}<small>{a.id}</small></span><StatusBadge value={a.status}/><ChevronRight size={16}/>
      </button>)}
      {related.length>limit && <button className="text-info py-3" onClick={()=>setLimit(n=>n+10)}>Show older alerts</button>}
    </>}
    <details className="mt-6"><summary className="cursor-pointer text-ink-300 pb-3">Original alert JSON</summary><JsonView data={item}/></details>
  </div>
}

export default function Threats() {
  const { mission } = useMission()
  const [params,setParams] = useSearchParams()
  const { data: alerts, error, reload, loading } = useApi<Detection[]>('/api/alerts', ['asset', 'alert', 'detection', 'evidence', 'reset', 'mission', 'hello'], 500)
  const [sev, setSev] = React.useState('')
  const [st, setSt] = React.useState('')
  const [src, setSrc] = React.useState('')
  const [q, setQ] = React.useState(params.get('q') ?? '')
  const [asset, setAsset] = React.useState<string | null>(null)
  const [group, setGroup]=React.useState(0)
  const [bucket,setBucket]=React.useState<number|null>(null)
  const [limit,setLimit]=React.useState(pageSize)
  const [sort,setSort]=React.useState('Newest')
  const all=alerts??[]
  const alert=all.find(a=>a.id===params.get('id'))
  function select(id:string|null){
    const next=new URLSearchParams(params)
    if(id) next.set('id',id)
    else next.delete('id')
    setParams(next,{replace:true,preventScrollReset:true})
  }
  function clear(index=0){
    setGroup(index);setSev('');setSt('');setSrc('');setQ('');setBucket(null);setLimit(pageSize)
    if(params.has('q'))setParams({},{replace:true})
  }
  const needle=q.trim().toLowerCase()
  const matches=all.filter(a=>groups[group].match(a) && (!sev||a.severity===sev) && (!st||a.status===st) &&
    (!src||a.source===src) && (!needle || [a.title,a.id,a.source,sourceLabel(a.source),a.rule,a.asset_id,a.asset_name,a.affected_assets?.map(x=>x.name).join(" "),a.tactic,a.technique,JSON.stringify(a.evidence)].join(' ').toLowerCase().includes(needle)))
  const rows=matches.filter(a=>bucket===null || slot(a)===bucket)
  const rank:Record<string,number>={critical:0,high:1,medium:2,low:3,info:4}
  if(sort==='Severity')rows.sort((a,b)=>(rank[a.severity]??5)-(rank[b.severity]??5))
  if(sort==='Oldest')rows.reverse()
  const end=matches.length?slot(matches[0]):0
  const bars=Array.from({length:24},(_,i)=>({start:end-23+i,total:0,priority:0}))
  for(const a of matches){
    const b=bars[slot(a)-end+23]
    if(b){ b.total++; if(urgent(a))b.priority++ }
  }
  const peak=Math.max(1,...bars.map(b=>b.total))
  const options=(key:'severity'|'source'|'status')=>[...new Set(all.map(a=>a[key]))].sort().map(value=><option key={value} value={value}>{key==='source'?sourceLabel(value):titleCase(value)}</option>)
  const th = mission?.state?.threats
  const cont = mission?.state?.containment
  const pol = mission?.state?.policy
  return (
    <div className="det-page space-y-4">
      {error && <button role="alert" onClick={reload}>{error} · Retry</button>}
      <div className="det-top"><h1>Threat Detection <span>&amp; Containment</span></h1>
        <button onClick={reload}><RefreshCw size={15}/>Refresh</button>
      </div>
      <div className="det-overview">
        <div className="det-groups">
          {groups.map(({label,icon:Icon,match},i)=><button key={label} aria-pressed={group===i} onClick={()=>clear(i)}>
            <span><Icon size={17}/>{label}</span>
            <strong>{alerts?all.filter(match).length.toLocaleString():'—'}</strong>
          </button>)}
        </div>
        <section className="det-chart">
          <div><b>Hourly activity</b><span><i/>High &amp; critical</span></div>
          {matches.length?<><div className="det-bars">{bars.map(({start,total,priority})=>{
            const label=timeLabel(start)+' · '+total+' alerts · '+priority+' high or critical'
            return <button key={start} aria-label={label} title={label} disabled={!total} aria-pressed={start===bucket} onClick={()=>setBucket(start===bucket?null:start)}>
              <span style={{height:total*100/peak+'%'}}><i style={{height:total?priority*100/total+'%':0}}/></span>
            </button>
          })}</div>
          <div><time>{timeLabel(end-23)}</time><time>{fmtDateTime(matches[0].ts)}</time></div></>:<p>{loading?'Loading activity…':'No matching activity'}</p>}
        </section>
      </div>
      {th && <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Stat label="Correlated findings" value={th?.findings?.length ?? 0} sub={th ? (th.incident ? `confidence ${Math.round(th.incident.confidence * 100)}% · ${th.incident.independent_sources} sources` : `${th.rule_hits} rule hits`) : 'no mission yet'} />
        <Stat label="Compromised hosts" value={th?.compromised_hosts?.length ?? 0} tone="text-crit" sub={th?.compromised_hosts?.join(', ') || '—'} />
        <Stat label="Attacker infrastructure" value={th?.attacker_ips?.length ?? 0} sub={th?.attacker_ips?.join(', ') || '—'} />
        <Stat label="Containment" value={cont ? (cont.verified ? 'Verified' : 'Incomplete') : '—'} tone={cont?.verified ? 'text-ok' : cont ? 'text-crit' : 'text-ink-100'}
          sub={cont ? `${cont.results.filter((r: any) => r.executed).length} actions executed` : 'not started'} />
      </div>}

      {th && (
        <div className="grid gap-4 xl:grid-cols-2">
          <Card>
            <CardHeader title="Correlated threat findings" subtitle="Per-asset evidence fusion (noisy-OR confidence)" icon={<ShieldAlert />} />
            <CardBody className="space-y-2">
              <InsightBlock insight={th.insight} />
              {th.findings.map((f: any) => f.rule ? (
                <button key={f.key} onClick={() => setAsset(f.asset_id)} className="w-full cursor-pointer rounded-lg border border-ink-750 bg-ink-900/50 p-3 text-left hover:border-ink-600">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge value={f.severity} /><span className="font-medium text-ink-100">{f.title}</span>
                    <span className="ml-auto font-mono text-xs text-ink-300">conf {f.confidence.toFixed(2)}</span>
                  </div>
                  <div className="mt-1.5 flex flex-wrap gap-1">
                    {[f.rule, f.technique, f.source].map((r: string) => <span key={r} className="rounded border border-ink-600 px-1.5 py-0.5 font-mono text-[10px] text-ink-300">{r}</span>)}
                  </div>
                  <div className="mt-1 truncate text-[11px] text-ink-400">{Object.entries(f.evidence ?? {}).filter(([, v]) => v !== null && typeof v !== 'object').slice(0, 4).map(([k, v]) => `${k}: ${v}`).join(' · ')}</div>
                </button>
              ) : (
                <button key={f.id} onClick={() => setAsset(f.asset_id)} className="w-full cursor-pointer rounded-lg border border-ink-750 bg-ink-900/50 p-3 text-left hover:border-ink-600">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge value={f.severity} /><span className="font-medium text-ink-100">{f.hostname}</span>
                    <Badge tone={f.role === 'compromised' ? 'crit' : f.role === 'ot_targeted' ? 'warn' : 'high'}>{f.role}</Badge>
                    <span className="ml-auto font-mono text-xs text-ink-300">conf {f.confidence.toFixed(2)}</span>
                  </div>
                  <div className="mt-1.5 flex flex-wrap gap-1">{f.rules.map((r: string) => <span key={r} className="rounded border border-ink-600 px-1.5 py-0.5 font-mono text-[10px] text-ink-300">{r}</span>)}</div>
                  <div className="mt-1 text-[11px] text-ink-400">sources: {f.sources.join(', ')}{f.kev_exposed ? ' · KEV exposed' : ''}</div>
                </button>
              ))}
            </CardBody>
          </Card>
          <Card>
            <CardHeader title="Containment decisions & execution" subtitle="Least-disruptive actions, policy decisions and independent verification" icon={<ShieldCheck />} />
            <CardBody className="space-y-3">
              {pol?.actions?.length ? pol.actions.map((a: any, i: number) => {
                const res = cont?.results?.find((r: any) => r.action === `${a.type}:${a.target ?? a.asset_id}`)
                return (
                  <div key={i} className="rounded-lg border border-ink-750 bg-ink-900/50 p-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-[13px] text-ink-100">{a.type}</span><span className="max-w-[340px] truncate text-ink-300" title={a.target ?? a.asset_id}>{a.target ?? a.asset_id}</span>
                      <Badge tone={a.decision === 'allow' ? 'ok' : a.decision === 'require_approval' ? 'warn' : a.decision === 'recommend_only' ? 'info' : 'crit'}>{a.decision.replace('_', ' ')}</Badge>
                      {a.policies.map((p: string) => <Badge key={p}>{p}</Badge>)}
                      {res && <span className="ml-auto flex items-center gap-2"><ExecBadge value={res.execution ?? 'system'} />{res.executed ? <StatusBadge value={res.verified || res.status === 'verified' ? 'completed' : 'failed'} /> : <StatusBadge value="rejected" />}</span>}
                    </div>
                    {a.reasons?.length > 0 && <p className="mt-1 text-xs text-ink-400">{a.reasons.join('; ')}</p>}
                    {res?.result && <details className="mt-1"><summary className="cursor-pointer text-xs text-accent">Execution result</summary><JsonView data={res.result} maxHeight="max-h-48" /></details>}
                    {res?.verification && <details className="mt-1"><summary className="cursor-pointer text-xs text-accent">Independent connectivity checks</summary><JsonView data={res.verification} maxHeight="max-h-48" /></details>}
                  </div>
                )
              }) : <Empty title="No containment plan yet" />}
              {cont?.recommendations?.map((r: any, i: number) => (
                <div key={i} className="flex gap-2 rounded-lg border border-info/30 bg-info/5 p-3 text-[13px]">
                  <Lightbulb className="mt-0.5 size-4 shrink-0 text-info" />
                  <div><div className="text-ink-100">{r.action ? `Recommendation · ${r.action}` : 'Recommendation'} ({r.policies.join(', ')})</div><div className="font-mono text-xs text-ink-300">{r.recommendation}</div></div>
                </div>
              ))}
              {cont?.denied?.map((d: any, i: number) => (
                <div key={i} className="flex gap-2 rounded-lg border border-crit/30 bg-crit/5 p-3 text-[13px]">
                  <Ban className="mt-0.5 size-4 shrink-0 text-crit" />
                  <div><div className="text-ink-100">Refused: <span className="font-mono">{d.action}</span></div><div className="text-xs text-ink-300">{d.reasons.join('; ')}</div></div>
                </div>
              ))}
              {cont?.rollback_plan?.length > 0 && (
                <div className="rounded-lg border border-ink-750 p-3">
                  <div className="mb-1 flex items-center gap-1.5 text-xs uppercase tracking-wider text-ink-400"><Undo2 className="size-3.5" />Rollback plan</div>
                  {cont.rollback_plan.map((r: any, i: number) => <div key={i} className="text-xs text-ink-300"><span className="font-mono text-ink-200">{r.action}</span> → {r.rollback}</div>)}
                </div>
              )}
              {cont?.insight && <InsightBlock insight={cont.insight} />}
            </CardBody>
          </Card>
        </div>
      )}

      <section className="det-list">
        <header><h2>Alert queue <span aria-live="polite">{rows.length}</span></h2>
          {bucket!==null && <button onClick={()=>setBucket(null)}>{timeLabel(bucket)} <X size={15}/></button>}
          {!!(q||sev||st||src||group||bucket!==null)&&<button onClick={()=>clear()}>Clear filters</button>}
        </header>
        <div className="det-filters" onChange={()=>{setBucket(null);setLimit(pageSize)}}>
          <label><Search size={16}/><Input aria-label="Search alerts" placeholder="Search alerts, assets or evidence" value={q} onChange={e=>setQ(e.target.value)}/></label>
          <Select aria-label="Severity" value={sev} onChange={e=>setSev(e.target.value)}><option value="">All severities</option>{options('severity')}</Select>
          <Select aria-label="Status" value={st} onChange={e=>{setSt(e.target.value);setGroup(0)}}><option value="">All statuses</option>{options('status')}</Select>
          <Select aria-label="Source" value={src} onChange={e=>setSrc(e.target.value)}><option value="">All sources</option>{options('source')}</Select>
          <Select aria-label="Sort alerts" value={sort} onChange={e=>setSort(e.target.value)}>{['Newest','Severity','Oldest'].map(s=><option key={s}>{s}</option>)}</Select>
        </div>
        <div className="det-row det-labels"><span>Severity</span><span>Detection</span><span>Asset</span><span>Confidence</span><span>Status</span><span>Detected</span></div>
        {rows.slice(0,limit).map(a=><button key={a.id} className="det-row" onClick={()=>select(a.id)}>
          <span><SeverityBadge value={a.severity}/></span>
          <span className="det-title">{a.title}<small>{[a.rule,a.technique,sourceLabel(a.source)].filter(Boolean).join(' · ')}</small></span>
          <span>{a.asset_name || a.asset_id || String(a.evidence?.asset_match || 'Unassigned')}{(a.affected_assets?.length??0)>1?' +'+(a.affected_assets!.length-1):''}</span>
          <span><Confidence item={a}/></span>
          <span><StatusBadge value={a.status}/></span>
          <time dateTime={a.ts}>{fmtDateTime(a.ts)}</time>
          <ChevronRight size={16}/>
        </button>)}
        {!rows.length && <Empty title={loading?'Loading alerts…':error?'Alerts unavailable':all.length?'No alerts match the current filters':'No alerts recorded'}/>}
        {rows.length>limit && <button className="w-full py-4 text-info" onClick={()=>setLimit(n=>n+pageSize)}>Show more alerts · {rows.length-limit} remaining</button>}
      </section>
      <Sheet open={!!alert} width="max-w-[540px] det-sheet" onOpenChange={shown=>!shown&&select(null)} title="Alert investigation" subtitle={alert?.id}>
        {alert && <Details key={alert.id} item={alert} alerts={all} inspect={setAsset} select={select}/>}
      </Sheet>
      <AssetDrawer assetId={asset} onClose={()=>setAsset(null)}/>
    </div>
  )
}

