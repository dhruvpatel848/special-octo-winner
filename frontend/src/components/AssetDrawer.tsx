import { CloudEvidence } from './CloudEvidence'
import { Link } from 'react-router-dom'
import { FixReview, ReviewTrail, useFixHistory } from './FixReview'
import { useLayoutEffect, useRef, useState } from 'react'
import { ArrowLeft, ArrowUpRight, ChevronRight, RefreshCw, Search, ShieldCheck } from 'lucide-react'
import { Sheet } from '@/components/ui/sheet'
import { Skeleton } from '@/components/ui/misc'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { CategoryIcon, ExecBadge, JsonView, SeverityBadge, StatusBadge } from '@/components/domain'
import { useApi } from '@/lib/api'
import { fmtDateTime, titleCase } from '@/lib/utils'
import { Timeline, routeKey, type Paths } from './PathTimeline'
import type { NetworkData } from './DependencyView'
import './asset-drawer.css'

type Props = {assetId:string|null;onClose:()=>void;graph?:NetworkData|null;paths?:Paths|null}
type Finding = {
  id:string;cve:string;title:string;software:string;installed_version:string;fixed_version:string
  status:string;cvss:number|null;known_exploited:boolean;closed_evidence:unknown
}
type Asset = {
  id:string;hostname:string;category:string;asset_type:string;environment:string;zone:string;criticality:string
  status:string;managed:boolean;owner:string;ip:string;mac:string;os:string;vendor:string;model:string;firmware:string
  first_seen:string;last_seen:string;classification_confidence:number;discovery_sources:string[]
  software?:{risk_score?:number;governance_gaps?:string[];classification_tier?:string}
  vulnerabilities:Finding[]
  dependencies:{id:string;source:string;target:string;relation:string;criticality:string;discovered:boolean}[]
  alerts:{evidence?:{cloud_finding?:string};id:string;title:string;severity:string;status:string}[]
  telemetry:{id:string;source:string;event_type:string;payload:unknown}[]
  evidence:{id:string;execution:string;stage:string;title:string}[]
}

export function AssetDrawer(props:Props){
  return props.assetId ? <Investigation key={props.assetId} {...props} assetId={props.assetId}/> : null
}

function Investigation({assetId,onClose,graph,paths}:Props & {assetId:string}){
  const [history,setHistory]=useState([{id:assetId,tab:'actions',selected:'',query:''}])
  const current=history[history.length-1]
  const {id}=current
  const top=useRef<HTMLDivElement>(null)
  useLayoutEffect(()=>{
    if(top.current?.parentElement)top.current.parentElement.scrollTop=0
  },[id])
  const asset=useApi<Asset>('/api/assets/'+encodeURIComponent(id),['asset','graph','alert','evidence','reset'],1200)
  const network=useApi<NetworkData>(graph?null:'/api/graph',['graph','reset'],2000)
  const analysis=useApi<Paths>(paths?null:'/api/attack-paths',['graph','reset','evidence'],2000)
  const a=asset.data?.id===id?asset.data:null
  const navigate=(next?:string,tab='actions',selected='',query='')=>{
    setHistory(stack=>next?[...stack.slice(0,-1),{id,tab,selected,query},{id:next,tab:'actions',selected:'',query:''}]:stack.slice(0,-1))
  }
  return <Sheet open onOpenChange={open=>{if(!open)onClose()}} width="max-w-[720px] asset-sheet"
    title={<span className="flex items-center gap-3 text-xl">{a && <CategoryIcon category={a.category} className="text-accent"/>}{a?.hostname||id}</span>}
    subtitle={a?[a.asset_type,a.ip,a.zone].filter(Boolean).join(' · '):'Asset details'}>
    <div key={id} className="asset-inspector" ref={top}>
      {history.length>1 && <button className="asset-back" onClick={()=>navigate()}><ArrowLeft size={16}/> Back to previous asset</button>}
      {asset.error && <Retry label="Asset details" reload={asset.reload}/>}
      {!graph && network.error && <Retry label="Network labels" reload={network.reload}/>}
      {!paths && analysis.error && <Retry label="Path analysis" reload={analysis.reload}/>}
      {a ? <Inspector initial={current} asset={a} graph={graph??network.data} paths={paths??(analysis.error?null:analysis.data)}
        failed={!!analysis.error} navigate={navigate}/> : !asset.error && <Skeleton className="h-40"/>}
    </div>
  </Sheet>
}

function Retry({label,reload}:{label:string;reload:()=>void}){
  return <div role="alert" className="asset-line">{label} could not refresh. <button onClick={reload}><RefreshCw size={15}/>Retry</button></div>
}

function Inspector({asset:a,graph,paths,failed,navigate,initial}:{asset:Asset;graph?:NetworkData|null;paths?:Paths|null;failed:boolean;initial:{tab:string;selected:string;query:string};navigate:(id:string,tab:string,selected:string,query:string)=>void}){
  const reviews=useFixHistory(a.id)
  const [tab,setTab]=useState(initial.tab)
  const [query,setQuery]=useState(initial.query)
  const [selected,setSelected]=useState(initial.selected)
  const [finding,setFinding]=useState('')
  const [limit,setLimit]=useState(20)
  const nodes=new Map(graph?.nodes.map(n=>[n.id,n]))
  const score=a.software?.risk_score??nodes.get(a.id)?.software?.risk_score
  const routes=paths?.paths.filter(p=>p.nodes.includes(a.id)).sort((x,y)=>y.risk_score-x.risk_score)??[]
  const route=routes.find(p=>routeKey(p)===selected)??routes[0]
  const weak=paths?.weak_links.find(w=>w.asset_id===a.id)
  const findings=[...a.vulnerabilities].sort((x,y)=>Number(y.status==='open')-Number(x.status==='open') || (y.cvss??-1)-(x.cvss??-1))
  const open=findings.filter(v=>v.status==='open')
  const actions=new Map<string,{source:string;tab:string;key:string}[]>()
  function add(text:string,source:string,tab:string,key:string){
    if(!text?.trim())return
    const title=text.trim()
    if(!actions.has(title))actions.set(title,[])
    actions.get(title)!.push({source,tab,key})
  }
  for(const v of open)add(v.fixed_version,v.cve||v.title,'findings',v.id)
  for(const p of routes){
    const sameFix=open.find(v=>v.fixed_version && p.recommended_break===a.hostname+': '+v.fixed_version)
    add(sameFix?.fixed_version||p.recommended_break,p.id,'paths',routeKey(p))
  }
  if(weak?.remediation && !actions.has(weak.remediation.trim()))add(weak.remediation,'Priority asset','',weak.asset_id)
  const cloud=nodes.get(a.id)?.cloud
  const cloudCount=graph?.cloud_paths?.filter(p=>p.nodes.includes(a.id)).length??0
  const links=[...a.dependencies,...(graph?.edges??[]).filter(e=>e.cloud&&(e.source===a.id||e.target===a.id)).map(e=>({...e,criticality:e.detail,discovered:true}))]
  const connections=links.map(d=>{
    const outgoing=d.source===a.id
    const other=outgoing?d.target:d.source
    const node=nodes.get(other)
    return {...d,other,outgoing,name:node?.hostname||other,ip:node?.ip}
  }).filter(d=>[d.name,d.ip,d.other,d.relation.replaceAll('_',' ')].join(' ').toLowerCase().includes(query.trim().toLowerCase()))
  const pending=failed?'Path analysis unavailable.':'Loading predicted paths…'
  return <>
    <details className="risk-details"><summary className="asset-risk">
      <div className="asset-meter">
        <svg viewBox="0 0 100 100" aria-hidden><circle cx="50" cy="50" r="44"/>
          {score!=null && <circle cx="50" cy="50" r="44" pathLength="100" strokeDasharray={score+' 100'}/>}
        </svg>
        <strong>{score??'—'}</strong><small>{score==null?'Unscored':'out of 100'}</small>
      </div>
      <div><h3>Asset risk <StatusBadge value={a.status}/></h3>
        <p>Business impact · {titleCase(a.criticality)} · {a.managed?'Managed':'Unmanaged'}</p>
        <p>{open.length} open {open.length===1?'finding':'findings'} · {a.alerts.length} recorded {a.alerts.length===1?'alert':'alerts'}</p>
      </div>
      <ChevronRight className="ml-auto" size={17}/>
    </summary>
    <p>Asset risk reflects business impact, asset status, exposure, governance gaps and reported vulnerabilities at classification time. Path scores estimate risk along a specific route.</p>
    {a.software?.classification_tier && <p>Classification · {titleCase(a.software.classification_tier)}</p>}
    </details>
    {!!a.software?.governance_gaps?.length && <p className="asset-gaps">Governance gaps · {a.software.governance_gaps.map(titleCase).join(' · ')}</p>}
    {a.alerts.some(x=>x.evidence?.cloud_finding)&&<details open className="rounded-xl bg-ink-800 p-3">
      <summary className="cursor-pointer font-semibold">Cloud alerts</summary>
      <div className="max-h-56 overflow-auto">{a.alerts.filter(x=>x.evidence?.cloud_finding).map(x=>
        <Link key={x.id} to={'/threats?id='+encodeURIComponent(x.id)} className="asset-line hover:text-accent">
          <SeverityBadge value={x.severity}/>{x.title}<ArrowUpRight size={16}/>
        </Link>)}</div>
    </details>}
    <Tabs value={tab} onValueChange={value=>{setTab(value);setFinding('')}}>
      <TabsList aria-label="Asset investigation" className="asset-tabs">
        <TabsTrigger value="actions">Actions <span>{actions.size}</span></TabsTrigger>
        <TabsTrigger value="findings">Vulnerabilities <span>{findings.length}</span></TabsTrigger>
        <TabsTrigger value="links">Connections <span>{links.length}</span></TabsTrigger>
        <TabsTrigger value="paths">Attack paths <span>{paths?routes.length+cloudCount:'—'}</span></TabsTrigger>
      </TabsList>
      <TabsContent value="actions">
        <h3><ShieldCheck size={19}/> Recommended actions</h3>
        {[...actions].map(([text,sources])=><div key={text} className="asset-block">
          <strong>{text}</strong>
          <div className="asset-sources">{sources.map(s=>s.tab?<button key={s.key} onClick={()=>{
            if(s.tab==='findings')setFinding(s.key)
            else setSelected(s.key)
            setTab(s.tab)
          }}>{s.tab==='paths'?'Path ':'Finding '}{s.source}<ChevronRight size={15}/></button>:<small key={s.key}>Priority asset · Leverage score {weak?.leverage_score}/100</small>)}</div>
          <FixReview key={sources[0].key} asset={a.id} expected={text} source={sources[0].tab==='paths'?'path':sources[0].tab?'finding':'priority'}
            refId={sources[0].tab==='paths'?sources[0].source:sources[0].key} history={reviews.data??[]} reload={reviews.reload}/>
        </div>)}
        {!paths && <p>{pending}</p>}
        {!actions.size && paths && <p>No recommended actions returned for this asset.</p>}
        {open.some(v=>!v.fixed_version) && <p>Some open findings have no recorded fix.</p>}
      </TabsContent>
      <TabsContent value="findings">
        <h3>Vulnerabilities and exposure</h3>
        {finding && <button className="asset-back" onClick={()=>setFinding('')}>Show all findings</button>}
        {findings.filter(v=>!finding||finding===v.id).map(v=><details key={v.id} className="asset-block" open={v.id===finding}>
          <summary><span>{v.title}<small>{v.cve||v.id} · CVSS {v.cvss??'unavailable'}</small></span><StatusBadge value={v.status}/><ChevronRight size={16}/></summary>
          <p>{[v.software,v.installed_version].filter(Boolean).join(' · ')}</p>
          {v.known_exploited && <p>Known exploited vulnerability</p>}
          <p>Fix · {v.fixed_version||'No fix recorded'}</p>
          {!!v.closed_evidence && <JsonView data={v.closed_evidence}/>}
        </details>)}
        {!findings.length && <p>No vulnerabilities reported for this asset.</p>}
        {finding && !findings.some(v=>v.id===finding) && <p>This finding is no longer listed.</p>}
      </TabsContent>
      <TabsContent value="links">
        {cloud&&<div className="max-h-52 overflow-auto rounded-xl bg-ink-800 p-3 [overflow-wrap:anywhere]">
          <h3>Cloud evidence</h3>
          <small>{cloud.source} · {fmtDateTime(cloud.observed)}</small>
          {cloud.exposure.map(d=><p key={d} className="text-warn">{d}</p>)}
          {cloud.grants.map(d=><p key={d}>{d}</p>)}
          {!!cloud.unresolved&&<p>{cloud.unresolved} unresolved references</p>}
        </div>}
        <h3>Direct connections</h3>
        <label className="asset-search"><Search size={17}/><input type="search" aria-label="Search connections" placeholder="Search name, IP or relationship" value={query} onChange={e=>{setQuery(e.target.value);setLimit(20)}}/></label>
        {connections.slice(0,limit).map(d=><button className="asset-connection" key={d.id} onClick={()=>navigate(d.other,tab,selected,query)} disabled={d.other===a.id}>
          <span>{d.name}<small>{d.outgoing?'Outgoing':'Incoming'} · {d.relation.replaceAll('_',' ')} · {d.discovered?'Discovered':'CMDB'}{d.criticality?' · '+d.criticality:''}</small></span>
          <ArrowUpRight size={18}/>
        </button>)}
        {limit<connections.length && <button className="asset-back" onClick={()=>setLimit(limit+20)}>Show more connections</button>}
        {!connections.length && <p>{query?'No matching connections.':'No connections recorded.'}</p>}
      </TabsContent>
      <TabsContent value="paths">
        {graph&&<CloudEvidence pathsOnly data={graph} asset={a.id} onSelect={id=>navigate(id,tab,selected,query)}/>}
        <h3>Predicted attack paths</h3>
        {!paths?<p>{pending}</p>:!route?<p>This asset does not appear in the current ranked paths.</p>:<>
          <div className="asset-sources">{routes.map(p=><button aria-pressed={route===p} key={routeKey(p)} onClick={()=>setSelected(routeKey(p))}>
            {p.id} · {p.entry_id===a.id?'Entry':p.target_id===a.id?'Target':'Intermediate'} · Risk {p.risk_score}
          </button>)}</div>
          <div className="explorer"><Timeline key={routeKey(route)} current={a.id} route={route} onSelect={next=>navigate(next,tab,routeKey(route),query)}/></div>
        </>}
      </TabsContent>
    </Tabs>
    {reviews.error && <Retry label="Approval history" reload={reviews.reload}/>}
    <ReviewTrail rows={reviews.data??[]}/>
    <Records a={a}/>
  </>
}

function Records({a}:{a:Asset}){
  const [alertLimit,setAlertLimit]=useState(20)
  const fields={
    'Asset ID':a.id,Environment:a.environment,Owner:a.owner||'Unassigned','IP address':a.ip,MAC:a.mac,
    'Operating system':a.os,'Vendor / model':[a.vendor,a.model].filter(Boolean).join(' · '),Firmware:a.firmware,
    'First seen':fmtDateTime(a.first_seen),'Last seen':fmtDateTime(a.last_seen),Sources:a.discovery_sources?.join(', '),
    Confidence:a.classification_confidence!=null?Math.round(a.classification_confidence*100)+'%':null
  }
  return <div className="asset-records">
    <details><summary>Asset profile <ChevronRight size={17}/></summary>
      {Object.entries(fields).map(([key,value])=>value?<div key={key} className="asset-line"><span>{key}</span>{value}</div>:null)}
      <details><summary>Software and classification</summary><JsonView data={a.software}/></details>
    </details>
    <details><summary>Alerts ({a.alerts.length})<ChevronRight size={17}/></summary>
      {a.alerts.slice(0,alertLimit).map(x=><div className="asset-line" key={x.id}><SeverityBadge value={x.severity}/>{x.title}<StatusBadge value={x.status}/></div>)}
      {alertLimit<a.alerts.length && <button className="asset-back" onClick={()=>setAlertLimit(alertLimit+20)}>Show more alerts</button>}
      {!a.alerts.length && <p>No recorded alerts.</p>}
    </details>
    <details><summary>Recent telemetry ({a.telemetry.length})<ChevronRight size={17}/></summary>
      {a.telemetry.map(t=><details key={t.id}><summary>{t.source} · {t.event_type}</summary><JsonView data={t.payload}/></details>)}
      {!a.telemetry.length && <p>No telemetry attributed to this asset.</p>}
    </details>
    <details><summary>Recent evidence ({a.evidence.length})<ChevronRight size={17}/></summary>
      {a.evidence.map(e=><div key={e.id} className="asset-line"><ExecBadge value={e.execution}/>{e.stage} · {e.title} · {e.id}</div>)}
      {!a.evidence.length && <p>No evidence recorded.</p>}
    </details>
    <details><summary>Raw record <ChevronRight size={17}/></summary><JsonView data={a}/></details>
  </div>
}
