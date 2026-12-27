import { useMemo, useRef, useState } from 'react'
import { ArrowUpRight, Box, Boxes, ChevronRight, Cloud, Cpu, Crosshair, Globe2, Network, RotateCcw, Search, Server, UserRound, type LucideIcon } from 'lucide-react'
import './dependency-view.css'

type Node = {
  id:string; cloud?:{iam_missing?:boolean;grants:string[];exposure:string[];source:string;observed:string;unresolved:number}; cloud_alerts?:number; hostname:string; category:string; ip?:string; status:string
  asset_type:string; software?:{risk_score?:number; port?:number}
}
type Edge = {cloud?:boolean;id?:string;detail?:string;source:string; target:string; relation:string}
export type NetworkData = {cloud_paths?:{nodes:string[];steps:string[]}[];nodes:Node[]; edges:Edge[]}
type Group = {category:string; members:Node[]; edges:Edge[]}
const kinds:Record<string,[string,LucideIcon]>={
  remote:['Remote endpoints',Globe2],network:['Network devices',Network],
  server:['Servers',Server],process:['Processes',Cpu],service:['Services',Boxes],
  cloud:['Cloud resources',Cloud],identity:['Identities',UserRound],workload:['Workloads',Box],
}
export const describe = (kind:string):[string,LucideIcon]=>kinds[kind]??[kind,Box]
export const label=(node:Node)=>node.hostname||node.ip||node.id
const rank=(node:Node)=>node.software?.risk_score??-1

function linksFor(data:NetworkData,selected:string){
  const lookup = new Map(data.nodes.map(node=>[node.id,node]))
  const links = new Map<string,Edge[]>()
  for(const edge of data.edges){
    if(!lookup.has(edge.source)||!lookup.has(edge.target)||edge.source===edge.target)continue
    for(const key of [edge.source,edge.target]){
      if(!links.has(key))links.set(key,[])
      links.get(key)!.push(edge)
    }
  }
  const degree=(node:Node)=>links.get(node.id)?.length??0
  const center=lookup.get(selected)??data.nodes.reduce<Node|undefined>((best,node)=>
    !best||degree(node)>degree(best)?node:best,undefined)
  const groups = new Map<string,Group>()
  const members = new Set<string>()
  for(const edge of links.get(center?.id??'')??[]){
    const node=lookup.get(edge.source===center?.id?edge.target:edge.source)!
    const category=node.category
    if(!groups.has(category))groups.set(category,{category,members:[],edges:[]})
    const group=groups.get(category)!
    group.edges.push(edge)
    if(!members.has(node.id))group.members.push(node)
    members.add(node.id)
  }
  const sorted=[...groups.values()].sort((a,b)=>b.members.length-a.members.length||a.category.localeCompare(b.category))
  return {center,groups:sorted,count:members.size,degree}
}

export function DependencyView({data,onSelect}:{data:NetworkData;onSelect:(id:string)=>void}){
  const stage=useRef<HTMLDivElement>(null)
  const list=useRef<HTMLElement>(null)
  const reveal=(element:HTMLElement|null)=>{
    if(window.matchMedia('(max-width:1120px)').matches) element?.scrollIntoView({block:'start'})
  }
  const [focus,setFocus]=useState('')
  const [filter,setFilter]=useState('')
  const [query,setQuery]=useState('')
  const {center,groups,count,degree}=useMemo(()=>linksFor(data,focus),[data,focus])
  const group=groups.find(g=>g.category===filter)
  const [limit,setLimit]=useState(30)
  const pick=(id:string)=>{setFocus(id);setFilter('');setQuery('');setLimit(30)}
  const members=useMemo(()=>{
    const pool=group?group.members:data.nodes
    const term=query.toLowerCase().trim()
    return pool.filter(n=>[n.hostname,n.id,n.ip,n.category,n.asset_type,n.software?.port].join(' ').toLowerCase().includes(term))
      .sort((a,b)=>rank(b)-rank(a)||label(a).localeCompare(label(b)))
  },[data.nodes,group,query])
  if(!center)return <div className="p-10 text-center text-ink-300">No assets reported by the collector.</div>
  const Icon=describe(center.category)[1]
  const track=Math.max(400,Math.ceil(groups.length/2)*142)
  return <section className="dependencies" aria-label="Dependency explorer">
    <div ref={stage} className="network-stage">
      <header>
        <div><h2>Direct connections</h2><p>{count} linked {count===1?'asset':'assets'} · {degree(center)} {degree(center)===1?'relationship':'relationships'}</p></div>
        <button type="button" onClick={()=>pick('')} title="Focus the most connected asset"><RotateCcw size={15}/> Reset view</button>
      </header>
      <div className="network-field" style={{minHeight:track}}>
        <div className="network-hub">
          <button onClick={()=>onSelect(center.id)} title={'Inspect '+label(center)}>
            <span><Icon size={30}/></span>
            <strong>{label(center)}</strong><small>{center.cloud_alerts?center.cloud_alerts+' cloud alerts':center.ip||center.asset_type}</small>
            <em>Inspect asset <ArrowUpRight size={13}/></em>
          </button>
        </div>
        {!groups.length&&<p className="network-empty">No direct relationships. Focus another asset from the list.</p>}
        {[0,1].map(side=>{
          const items=groups.filter((_,i)=>i%2===side)
          return <div className={'network-side side-'+side} key={side}>
            {items.map((item,i)=>{
              const [name,Symbol]=describe(item.category)
              const types=[...new Set(item.edges.map(e=>(e.relation||'linked').replaceAll('_',' ')))]
              const offset=track*(.5-(i+.5)/items.length)
              const active=item===group
              return <button className="network-group" aria-pressed={active} key={item.category}
                onClick={()=>{setFilter(active?'':item.category);setQuery('');setLimit(30);reveal(list.current)}}
                title={types.join(', ')}>
                <svg className="network-link" viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden>
                  <path d={'M0 50 C50 50 50 '+(50+offset)+' 100 '+(50+offset)} vectorEffect="non-scaling-stroke"/>
                  <circle cx="0" cy="50" r="3"/>
                </svg>
                <span className="network-group-title"><Symbol size={18}/>{name}<ChevronRight size={16}/></span>
                <strong>{item.members.length}</strong>
                <small>{types[0]}{types.length>1?' +'+(types.length-1):''}</small>
              </button>
            })}
          </div>
        })}
      </div>
      <footer><span>Choose a group to filter assets</span><span><Crosshair size={15}/> Recenter on any asset</span></footer>
    </div>
    <aside ref={list} className="network-list">
      <header><h2>{group?describe(group.category)[0]:'All assets'} <small>{members.length}</small></h2>
        {group&&<button onClick={()=>{setFilter('');setQuery('')}}>Show all</button>}
      </header>
      <label><Search size={17}/><input aria-label="Search network assets" placeholder="Name, IP or port" value={query} onChange={e=>{setQuery(e.target.value);setLimit(30)}}/></label>
      <div className="network-results" key={focus+':'+filter+':'+query}>
        {members.slice(0,limit).map(node=>{
          const Glyph=describe(node.category)[1]
          return <div key={node.id} className="network-member" data-focus={node.id===center.id}>
            <button onClick={()=>onSelect(node.id)} title={'Inspect '+label(node)}><Glyph size={17}/>
              <span><strong>{label(node)}</strong><small>{node.cloud_alerts?<b className="text-warn">{node.cloud_alerts} cloud {node.cloud_alerts===1?'alert':'alerts'}</b>:node.status} · {degree(node)} {degree(node)===1?'link':'links'}</small></span>
            </button>
            <button title={'Focus '+label(node)} aria-label={'Focus '+label(node)} onClick={()=>{pick(node.id);reveal(stage.current)}}><Crosshair size={17}/></button>
          </div>
        })}
        {!members.length&&<p className="py-6 text-sm text-ink-300">No matching assets.</p>}
        {limit<members.length&&<button className="py-3 text-sm text-accent" onClick={()=>setLimit(limit+30)}>Show more assets</button>}
      </div>
    </aside>
  </section>
}
