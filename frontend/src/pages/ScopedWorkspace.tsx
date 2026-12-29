import { Enforcement } from './Enforcement'
import {ScopedReviews} from './ScopedReviews'
import {SocWorkbench} from '@/components/SocWorkbench'
import {Sheet} from '@/components/ui/sheet'
import {useEffect,useState} from 'react'
import {Download,LogOut,RefreshCw,ShieldCheck} from 'lucide-react'
import {api,useApi} from '@/lib/api'
import {useSession} from '@/lib/session'
import {Input,Select} from '@/components/ui/input'
import {Button} from '@/components/ui/button'

const endpoints={assets:'/api/assets',detections:'/api/alerts',graph:'/api/graph',reports:'/api/reports/incidents'}
const labels={assets:'Assets',detections:'Detections',graph:'Graph',reports:'Incident reports',remediation:'Remediation',approvals:'Approvals'}
type View=keyof typeof endpoints
type Node={id:string;hostname:string;asset_type:string;status:string;criticality:string;environment:string}
type Edge={source:string;target:string;relation:string}
type Incident={id:string;title:string;ts:string;assets:string[];severity:string;status:string}
const card='rounded-2xl bg-white/[0.055] p-5'

function Connections({nodes,edges}:{nodes:Node[];edges:Edge[]}){
  const [selected,focus]=useState('')
  const [page,setPage]=useState(0)
  const node=nodes.find(n=>n.id===selected)??nodes[0]
  if(!node)return <p>No visible assets.</p>
  const links=edges.filter(e=>[e.source,e.target].includes(node.id))
  const index=new Map(nodes.map(n=>[n.id,n.hostname]))
  function jump(id:string){focus(id);setPage(0)}
  return <div className={card}>
    <Select className="max-w-full" aria-label="Focus asset" value={node.id} onChange={e=>jump(e.target.value)}>
      {nodes.map(n=><option key={n.id} value={n.id}>{n.hostname} · {n.id}</option>)}
    </Select>
    <div className="my-6 grid items-center gap-5 md:grid-cols-[1fr_2fr]">
      <div className="rounded-2xl border border-accent/50 bg-accent/10 p-6 text-center">
        <strong className="break-all text-xl">{node.hostname}</strong><p>{node.asset_type} · {links.length} links</p>
      </div>
      <div className="space-y-3">
        {links.slice(page*8,page*8+8).map((edge,i)=>{
          const outgoing=edge.source===node.id
          const id=outgoing?edge.target:edge.source
          return <button key={i} className="grid w-full grid-cols-2 items-center gap-4 text-left" onClick={()=>jump(id)}>
            <span className="border-b border-white/25 py-1 text-sm text-ink-300">{outgoing?'→ ':'← '}{edge.relation.replaceAll('_',' ')}</span>
            <strong className="break-all rounded-xl bg-white/5 p-4 hover:bg-white/10">{index.get(id)}</strong>
          </button>
        })}
        {!links.length&&<p>No visible dependencies for this asset.</p>}
      </div>
    </div>
    {(links.length>8||page>0)&&<div className="flex gap-3"><Button disabled={!page} onClick={()=>setPage(page-1)}>Previous</Button><Button disabled={(page+1)*8>=links.length} onClick={()=>setPage(page+1)}>Next</Button></div>}
  </div>
}

function Records({view}:{view:View}){
  const {scope,role}=useSession()
  const [investigation,inspect]=useState<Incident|null>(null)
  const {data,error,reload}=useApi(endpoints[view])
  const [filter,setFilter]=useState('')
  const [problem,fail]=useState('')
  useEffect(()=>{const timer=setInterval(reload,30000);return ()=>clearInterval(timer)},[reload])
  const match=(row:unknown)=>JSON.stringify(row).toLowerCase().includes(filter.toLowerCase())
  async function download(){
    try{
      const rows=await api<Incident[]>(endpoints.reports,{cache:'no-store'})
      const file=new Blob([JSON.stringify(rows.filter(match),null,2)],{type:'application/json'})
      const link=document.createElement('a')
      link.href=URL.createObjectURL(file);link.download='emberwatch-incidents.json';link.click()
      setTimeout(()=>URL.revokeObjectURL(link.href),1000)
    }catch(e){fail((e as Error).message)}
  }
  if(error)return <p role="alert">{error} <button onClick={()=>location.reload()}>Reload access</button></p>
  if(!data)return <p>Loading…</p>
  const rows=view==='graph'?[]:data.filter(match)
  return <section className="space-y-5">
    <div className="flex flex-wrap items-center gap-3">
      <h1 className="mr-auto text-3xl font-semibold">{labels[view]}</h1>
      {view!=='graph'&&<Input className="max-w-xs" aria-label="Filter records" placeholder="Search visible records" value={filter} onChange={e=>setFilter(e.target.value)}/>}
      <Button variant="outline" onClick={()=>void reload()}><RefreshCw/>Refresh workspace</Button>
      {view==='reports'&&<Button disabled={!rows.length} onClick={download}><Download/>Export incidents</Button>}
    </div>
    {problem&&<p role="alert">{problem}</p>}
    {view==='graph'?<Connections nodes={data.nodes} edges={data.edges}/>:!rows.length?<p className={card}>No matching records.</p>:
      view==='assets'?<div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">{rows.map((a:Node)=>
        <article className={card} key={a.id}><p className="text-sm text-ink-300">{a.asset_type} · {a.environment}</p>
          <h2 className="my-3 break-all text-xl font-semibold">{a.hostname}</h2>
          <p>{a.status} · {a.criticality} criticality</p><small className="break-all text-ink-400">{a.id}</small></article>)}</div>:
        <div className={card}>{rows.map((a:Incident)=><article className="grid gap-2 border-b border-white/10 py-4 last:border-0 md:grid-cols-[1fr_2fr_1fr]" key={a.id}>
          <time className="text-sm text-ink-300">{new Date(a.ts).toLocaleString()}</time>
          <div className="break-words"><strong>{a.title}</strong><p className="text-sm text-ink-300">{a.assets.join(', ')} · {a.id}</p></div>
          <div><p className="capitalize">{a.severity} · {a.status}</p>
            {view==='detections' && scope?.views.includes('assets') && (role==='operator'||role==='admin') &&
              <Button size="sm" className="mt-2" onClick={()=>inspect(a)}>Investigate</Button>}
          </div>
        </article>)}</div>}
    {investigation && <Sheet open onOpenChange={open=>{if(!open)inspect(null)}} title={investigation.title} subtitle={investigation.id}>
      <SocWorkbench alertId={investigation.id}/>
    </Sheet>}
  </section>
}

export function ScopedWorkspace(){
  const {scope,signOut,principal}=useSession()
  const views=(scope?.views??[]) as (keyof typeof labels)[]
  const [current,select]=useState(views[0])
  return <main className="h-dvh overflow-auto bg-[radial-gradient(ellipse_at_top_left,#4c1d12,transparent_45%)]">
    <div className="mx-auto max-w-7xl space-y-8 p-5 md:p-10">
      <header className="flex flex-wrap items-center gap-4">
        <img width="40" src="/favicon.svg" alt="Emberwatch"/>
        <span className="mr-auto flex items-center gap-2"><ShieldCheck size={18}/>{views.some(v=>v==='remediation'||v==='approvals')?'Assigned workspace':'Read-only workspace'}</span>
        <Button variant="outline" onClick={signOut}><LogOut/>Sign out</Button>
      </header>
      <nav className="flex flex-wrap gap-2">{views.map(view=><Button key={view} variant={view===current?'default':'ghost'} aria-pressed={view===current} onClick={()=>select(view)}>{labels[view]}</Button>)}</nav>
      {current==='approvals'||current==='remediation'?<ScopedReviews key={current} action={current}/>:current?<Records key={current} view={current}/>:<p className={card}>No resources assigned. Contact your workspace administrator.</p>}
      {!principal?.startsWith('oidc:') && (current==='approvals'||current==='remediation')&&<Enforcement/>}
    </div>
  </main>
}
