import { useState } from 'react'
import { ArrowRight, Cloud, Search } from 'lucide-react'
import { type NetworkData } from './DependencyView'
import { fmtDateTime } from '@/lib/utils'

export function CloudEvidence({data,onSelect,pathsOnly=false,asset}:{data:NetworkData;onSelect:(id:string)=>void;pathsOnly?:boolean;asset?:string}){
  const [filter,setFilter]=useState('Exposure')
  const [search,setSearch]=useState('')
  const [limit,setLimit]=useState(15)
  const nodes=new Map(data.nodes.map(n=>[n.id,n]))
  const cloud=data.nodes.filter(n=>n.cloud)
  const missing=[...new Set(cloud.filter(n=>n.cloud?.iam_missing).map(n=>n.cloud!.source))]
  const routes=(data.cloud_paths??[]).filter(p=>!asset||p.nodes.includes(asset))
  if(pathsOnly&&!routes.length)return null
  const tabs=['Exposure','IAM','Dependencies','Unresolved']
  const mode=pathsOnly?'Paths':filter
  const rows:{ids:string[];steps:string[];details:string[]}[]=[]
  if(pathsOnly){
    for(const p of routes)rows.push({ids:p.nodes,steps:p.steps,details:nodes.get(p.nodes[0])?.cloud?.exposure??[]})
  }else if(mode==='Dependencies'){
    for(const e of data.edges)if(e.cloud)rows.push({ids:[e.source,e.target],steps:[e.relation.replaceAll('_',' ')],details:e.detail?[e.detail]:[]})
  }else for(const n of cloud){
    const c=n.cloud!
    if(mode==='IAM'&&c.iam_missing)continue
    const details=mode==='Exposure'?c.exposure:mode==='IAM'?c.grants:c.unresolved?[c.unresolved+' references without a unique match']:[]
    if(details.length)rows.push({ids:[n.id],steps:[],details})
  }
  const matches=rows.filter(r=>[...r.details,...r.steps,...r.ids.flatMap(id=>[nodes.get(id)?.hostname,nodes.get(id)?.cloud?.source,nodes.get(id)?.asset_type])].join(' ').toLowerCase().includes(search.trim().toLowerCase()))
  return <section className="mb-4 space-y-3 rounded-2xl bg-ink-900 p-4 text-sm">
    <div className="flex flex-wrap items-center justify-between gap-3">
      <h2 className="flex items-center gap-2 font-semibold"><Cloud size={18} className="text-accent"/>{pathsOnly?'Potential cloud paths':'Cloud relationships'} <span className="text-ink-300">{matches.length}</span></h2>
      {!asset&&<label className="flex max-w-full items-center gap-2 rounded-lg bg-ink-800 px-3 py-2"><Search size={16}/><input className="min-w-0 bg-transparent" aria-label="Search cloud evidence" placeholder="Asset, role or rule" value={search} onChange={e=>{setSearch(e.target.value);setLimit(15)}}/></label>}
    </div>
    {!pathsOnly&&<div className="flex flex-wrap gap-2">{tabs.map(t=><button key={t} aria-pressed={filter===t} className="rounded-lg bg-ink-800 px-3 py-2 hover:text-accent aria-pressed:bg-accent/15 aria-pressed:text-accent" onClick={()=>{setFilter(t);setLimit(15)}}>{t}</button>)}</div>}
    <p className="text-xs leading-relaxed text-ink-300">{pathsOnly?'Exposure followed by observed links · up to 3 hops and 20 trails per entry. Reachability and effective permissions require verification.':'Last successful inventory · rules and grants describe configuration. Review conditions, deny rules and routing before deciding impact.'}</p>
    {!pathsOnly&&missing.length>0&&<p role="status" className="text-warn">IAM visibility unavailable for {missing.join(', ')}. Check cloudasset.assets.searchAllIamPolicies and sync again.</p>}
    {!matches.length&&<p className="py-4 text-ink-300">{!cloud.length?'Connect AWS Config, Azure Resource Graph or Cloud Asset Inventory in Settings to see cloud evidence.':'No matching evidence in the current inventory.'}</p>}
    {matches.slice(0,limit).map((r,i)=>{
      const obs=nodes.get(r.ids[0])?.cloud
      const incomplete=r.ids.some(id=>nodes.get(id)?.cloud?.iam_missing)
      const unresolved=r.ids.some(id=>nodes.get(id)?.cloud?.unresolved)
      return <article key={r.ids.join('/')+i} className="space-y-2 rounded-xl bg-ink-800/60 p-3 [overflow-wrap:anywhere]">
        {pathsOnly&&<details>
          <summary className="cursor-pointer text-sm font-semibold text-ink-200">Reachability unknown · Why?</summary>
          <div className="mt-2 space-y-1 text-xs leading-relaxed text-ink-300">
            <p>Network · Inventory describes configuration. No end-to-end network verdict was recorded.</p>
            <p>IAM · {incomplete?'At least one source lacks IAM visibility.':'A role or policy attachment alone cannot establish effective access.'}</p>
            {unresolved&&<p>Some inventory references have no unique match.</p>}
            <p>Access logs summarize historical outcomes across a source. They cannot confirm this path.</p>
          </div>
        </details>}
        <div className="flex flex-wrap items-center gap-2">{r.ids.map((id,j)=><div className="flex max-w-full flex-wrap items-center gap-2" key={id}>
          {j>0&&<span className="flex items-center gap-1 text-xs text-accent">{r.steps[j-1]}<ArrowRight size={15}/></span>}
          <button className="rounded-lg bg-ink-900 px-3 py-2 text-left font-semibold hover:text-accent" onClick={()=>onSelect(id)}>{nodes.get(id)?.hostname}<small className="block font-normal text-ink-300">{nodes.get(id)?.asset_type}</small></button>
        </div>)}</div>
        <div className="max-h-36 overflow-auto">{r.details.map(d=><p key={d} className={mode==='Exposure'||pathsOnly?'text-warn':'text-ink-100'}>{d}</p>)}</div>
        {obs&&<small className="text-ink-300">{obs.source} · {fmtDateTime(obs.observed)}</small>}
      </article>
    })}
    {matches.length>limit&&<button className="text-accent" onClick={()=>setLimit(limit+15)}>Show more</button>}
  </section>
}
