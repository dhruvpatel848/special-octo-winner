import { useMemo, useState } from 'react'
import { ArrowRight, ArrowUpRight, ChevronDown, ChevronRight, Layers, Network, Search } from 'lucide-react'
import { describe, label, type NetworkData } from './DependencyView'
import { EnterpriseGraph, GraphLegend } from './EnterpriseGraph'
import { Timeline, routeKey, type Paths, type Route } from './PathTimeline'
import { fmtMoney } from '@/lib/utils'
import './graph-explorers.css'

type Asset = NetworkData['nodes'][number]
type Service = { id:string; name:string; assets:string[]; tier:string; status:string; rto_minutes:number; revenue_per_hour:number }
type SelectAsset = { onSelect:(id:string)=>void }
type Flow = { id:string; source:string; target?:string; relation:string; pairs:{from:Asset; to?:Asset}[] }

function flows(data:NetworkData, service:Service|undefined, search:string) {
  const nodes=new Map(data.nodes.map(n=>[n.id,n]))
  const scope=new Set(service?.assets)
  const linked=new Set<string>()
  const groups=new Map<string,Flow>()
  const term=search.trim().toLowerCase()
  function add(from:Asset, relation:string, to?:Asset){
    if(service && !scope.has(from.id) && !(to && scope.has(to.id))) return
    const matches=(n:Asset)=>[n.hostname,n.ip,n.id,n.asset_type,n.category,n.software?.port,describe(n.category)[0]].join(' ').toLowerCase().includes(term)
    if(term && !relation.toLowerCase().includes(term) && !matches(from) && !(to && matches(to))) return
    const id=JSON.stringify([from.category,relation,to?.category])
    if(!groups.has(id))groups.set(id,{id,source:from.category,target:to?.category,relation,pairs:[]})
    groups.get(id)!.pairs.push({from,to})
  }
  for(const edge of data.edges){
    const from=nodes.get(edge.source),to=nodes.get(edge.target)
    if(!from || !to)continue
    linked.add(from.id)
    linked.add(to.id)
    add(from,edge.relation.replaceAll('_',' '),to)
  }
  for(const n of data.nodes)if(!linked.has(n.id))add(n,'No links')
  return [...groups.values()].sort((a,b)=>b.pairs.length-a.pairs.length)
}

function Endpoint({kind,count}:{kind:string;count:number}){
  const [name,Icon]=describe(kind)
  return <span className="flow-end"><i><Icon size={21}/></i><span>{name}<small>{count} {count===1?'asset':'assets'}</small></span></span>
}

function FlowRow({flow,onSelect}:SelectAsset & {flow:Flow}){
  const [limit,setLimit]=useState(12)
  const count=(key:'from'|'to')=>new Set(flow.pairs.map(p=>p[key]?.id)).size
  const asset=(n:Asset)=><button onClick={()=>onSelect(n.id)}>{label(n)} {n.cloud_alerts?<strong className="text-warn">{n.cloud_alerts} cloud alerts</strong>:null} <ArrowUpRight size={15}/></button>
  return <details className="flow-row">
    <summary>
      <Endpoint kind={flow.source} count={count('from')}/>
      {flow.target ? <>
        <span className="flow-line"><span>{flow.relation}</span><ArrowRight size={18}/></span>
        <Endpoint kind={flow.target} count={count('to')}/>
      </> : <span className="flow-unlinked">No recorded connections</span>}
      <span className="flow-total">{flow.pairs.length} {flow.target ? (flow.pairs.length===1?'link':'links'):'unlinked'} <ChevronDown size={18}/></span>
    </summary>
    <div className="flow-pairs">
      {flow.pairs.slice(0,limit).map(({from,to},i)=><div key={i}>
        {asset(from)}{to && <><ArrowRight size={17}/>{asset(to)}</>}
      </div>)}
      {flow.pairs.length>limit && <button onClick={()=>setLimit(limit+12)}>Show more</button>}
    </div>
  </details>
}

export function FullGraph({data,onSelect,paths}:SelectAsset & {paths?:Route[];data:NetworkData & {services?:Service[]}}){
  const [search,setSearch]=useState('')
  const [canvas,setCanvas]=useState(false)
  const [serviceId,setServiceId]=useState('')
  const service=data.services?.find(s=>s.id===serviceId)
  const groups=useMemo(()=>flows(data,service,search),[data,service,search])
  return <section className="explorer">
    <header>
      <div><h2>Environment topology</h2><p>{canvas?'Drag to pan or use the zoom controls. Select a node to inspect it.':'Expand a relationship to inspect the assets on either side.'}</p></div>
      <button className="explore-control" onClick={()=>setCanvas(!canvas)}>{canvas?<><Layers size={17}/>Grouped view</>:<><Network size={17}/>Node canvas</>}</button>
    </header>
    <div className="explore-tools">
      {!canvas && <label><Search size={18}/><input type="search" aria-label="Search relationships" placeholder="Search assets, IPs, ports or relationships" value={search} onChange={e=>setSearch(e.target.value)}/></label>}
      {!!data.services?.length && <select aria-label="Business service" value={service?.id??''} onChange={e=>setServiceId(e.target.value)}>
        <option value="">{canvas?'Highlight a service':'All services'}</option>
        {data.services.map(s=><option value={s.id} key={s.id}>{s.name}</option>)}
      </select>}
      {!canvas && <p aria-live="polite">{groups.length} {groups.length===1?'group':'groups'}</p>}
    </div>
    {service && <p className="mb-4">{service.name} · {service.tier} · {service.status} · Recovery target {service.rto_minutes} min {service.revenue_per_hour ? ' · '+fmtMoney(service.revenue_per_hour)+'/h':''}</p>}
    {canvas ? <>
      <EnterpriseGraph paths={paths} graph={data} className="h-[65vh] min-h-[540px] rounded-xl" selectedService={service?.id} onSelect={onSelect}/>
      <div className="mt-3 overflow-auto"><GraphLegend/></div>
    </> : groups.length ? groups.map(flow=><FlowRow key={flow.id} flow={flow} onSelect={onSelect}/>) :
      <p className="py-8 text-center">{data.nodes.length?'No matching assets. Try a different search or service.':'No assets reported.'}</p>}
  </section>
}

export function AttackRoutes({data,onSelect}:SelectAsset & {data:Paths}){
  const [key,setKey]=useState('')
  const [severity,setSeverity]=useState('')
  const paths=data.paths.filter(r=>!severity||severity===r.severity).sort((a,b)=>b.risk_score-a.risk_score)
  const selected=paths.find(r=>routeKey(r)===key)??paths[0]
  return <section className="explorer">
    <header><div><h2>Predicted attack paths</h2><p>{data.summary.entry_points} entry {data.summary.entry_points===1?'point':'points'} · {data.summary.crown_jewels} high-value {data.summary.crown_jewels===1?'asset':'assets'} · Ranked by risk</p></div>
      <select aria-label="Filter paths by severity" value={severity} onChange={e=>{setSeverity(e.target.value);setKey('')}}>
        <option value="">All severities</option>
        {[...new Set([...data.paths.map(r=>r.severity),severity])].filter(Boolean).map(s=><option key={s} value={s}>{s}</option>)}
      </select>
    </header>
    {selected ? <div className="route-grid">
      <div className="route-menu" aria-label="Predicted routes">
        {paths.map(r=><button key={routeKey(r)} aria-pressed={selected===r} onClick={()=>setKey(routeKey(r))}>
          <span>{r.id} · {r.hops.length} {r.hops.length===1?'step':'steps'} <b>Risk {r.risk_score}</b></span>
          <strong>{r.entry_name}</strong><span><ChevronRight size={16}/>{r.target_name}</span>
        </button>)}
      </div>
      <Timeline key={routeKey(selected)} route={selected} onSelect={onSelect}/>
    </div> : <p className="py-6">{severity?'No paths match this severity.':'No predicted paths reported.'}</p>}
    <details className="route-more"><summary>Priority assets ({data.weak_links.length})<ChevronDown size={18}/></summary>
      {data.weak_links.map(w=><button key={w.asset_id} onClick={()=>onSelect(w.asset_id)}><strong>{w.hostname} ↗</strong><p>Paths crossed · {w.paths_traversed} · Leverage score {w.leverage_score}/100</p>{w.remediation}</button>)}
      {!data.weak_links.length && <p>No priority assets reported.</p>}
    </details>
    <details className="route-more"><summary>Validation checks ({data.ci_validations.length}) · {data.summary.ci_exposed_count} exposed<ChevronDown size={18}/></summary>
      {data.ci_validations.map((v,i)=><button key={i} onClick={()=>onSelect(v.ci_id)}><strong>{v.ci_name} ↗ · {v.verdict}</strong><p>{v.check} · {v.technique}</p>{v.detail}</button>)}
      {!data.ci_validations.length && <p>No checks recorded.</p>}
    </details>
  </section>
}
