import { Fragment } from 'react'
import { ArrowDown, ArrowUpRight, ChevronDown, ShieldCheck } from 'lucide-react'
import { SeverityBadge } from './domain'
import './graph-explorers.css'

type Hop = {from:string;to:string;from_name:string;to_name:string;technique:string;label:string;relation:string;probability:number}
export type Route = {id:string;nodes:string[];target_id:string;entry_id:string;entry_name:string;target_name:string;severity:string;risk_score:number;likelihood:number;hops:Hop[];impacted_services:string[];recommended_break:string}
export type Paths = {
  paths:Route[]
  weak_links:{asset_id:string;hostname:string;paths_traversed:number;leverage_score:number;remediation:string}[]
  ci_validations:{ci_id:string;ci_name:string;check:string;verdict:string;technique:string;detail:string}[]
  summary:{entry_points:number;crown_jewels:number;ci_exposed_count:number}
}
const percent=(v:number)=>Math.round(v*100)+'%'
export const routeKey=(r:Route)=>JSON.stringify([r.entry_id,...r.hops.map(h=>[h.to,h.technique])])

export function Timeline({route,onSelect,current}:{route:Route;onSelect:(id:string)=>void;current?:string}){
  const step=(pos:number,id:string,name:string)=><button className="route-step" disabled={current===id} onClick={()=>onSelect(id)}>
    <i>{pos+1}</i><span><small>{pos===0?'Entry point':pos===route.hops.length?'Target':'Intermediate asset'}</small>{name}</span>{current===id?<small className="ml-auto text-accent">Selected</small>:<ArrowUpRight size={19}/>}
  </button>
  return <article className="route-body">
    <header><h2>{route.id} · Predicted path</h2><SeverityBadge value={route.severity}/></header>
    <p>Risk {route.risk_score}/100 · Estimated likelihood {percent(route.likelihood)}</p>
    <div className="route-steps">
      {step(0,route.entry_id,route.entry_name)}
      {route.hops.map((h,i)=><Fragment key={i}>
        <div className="route-hop"><ArrowDown size={19}/>
          <details><summary>{h.label || h.relation.replaceAll('_',' ')} <ChevronDown size={16}/></summary>
            <p>{h.technique} · {h.relation.replaceAll('_',' ')} · Estimated likelihood {percent(h.probability)}</p>
          </details>
        </div>
        {step(i+1,h.to,h.to_name)}
      </Fragment>)}
    </div>
    {!!route.impacted_services?.length && <p>Impacted services · {route.impacted_services.join(', ')}</p>}
    {route.recommended_break && <div className="route-fix"><strong><ShieldCheck size={19}/> Recommended action</strong>{route.recommended_break}</div>}
  </article>
}

