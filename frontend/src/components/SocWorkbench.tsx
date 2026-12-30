import {useState} from 'react'
import {ArrowUpRight, BrainCircuit, RefreshCw, ScanSearch} from 'lucide-react'
import {api, useApi} from '@/lib/api'
import {useSession} from '@/lib/session'
import {fmtDateTime, titleCase} from '@/lib/utils'
import {Button} from '@/components/ui/button'
import {Select} from '@/components/ui/input'

const agents = {
  'soc-triage': 'Alert triage',
  'soc-threat-intelligence': 'Threat intelligence',
  'soc-cloud-response': 'Cloud response',
}
type Agent = keyof typeof agents
type Result = {
  id: string; agent: Agent; created: string; provider: string; model?: string
  assessment: string; uncertainty: string; next_check: string; citations: string[]; fallback: boolean
}
type Context = {
  warnings:string[]; previous:Result[]; outcomes:{scope:string;id:string;status:string;revision?:string}[]
  version: string; limited: boolean; review: {id: string; name: string}[]; history: Result[]
  facts: {
    detection: Record<string, string|string[]|number>
    inventory: {kind: string; criticality: string; status: string}[]
    related?: {same_rule_last_day: number}
    exposures?: {cve?: string; cvss: number; known_exploited: boolean}[]
    telemetry?: Record<string,number>
  }
}

function EvidenceSummary({facts}: {facts:Context['facts']}) {
  const {inventory, detection, telemetry, exposures, related} = facts
  return <details className="mt-4 text-[13px] text-ink-200">
    <summary className="cursor-pointer">Review evidence sent to the model</summary>
    <div className="mt-2 max-h-64 space-y-1 overflow-auto rounded-lg bg-black/20 p-3">
      {Object.entries(detection).map(([k,v])=><p key={k}>{titleCase(k)} · {Array.isArray(v)?v.join(', ')||'None':v}</p>)}
      <p className="pt-2 font-semibold">Inventory · {inventory.length}</p>
      {inventory.map((a,i)=><p key={i}>{a.kind} · {a.criticality} criticality · {a.status}</p>)}
      {related && <p>Other alerts with the same rule in 24h · {related.same_rule_last_day}</p>}
      {telemetry && <>
        <p className="pt-2 font-semibold">Telemetry · Up to 500 latest records in 24h</p>
        {Object.entries(telemetry).map(([k,n])=><p key={k}>{k.replaceAll('_',' ')} · {n}</p>)}
        {!Object.keys(telemetry).length && <p>No linked observations</p>}
      </>}
      {exposures && <>
        <p className="pt-2 font-semibold">Top open exposures · {exposures.length}</p>
        {exposures.map((v,i)=><p key={i}>{v.cve || 'No mapped CVE'} · CVSS {v.cvss}{v.known_exploited?' · Known exploitation':''}</p>)}
      </>}
    </div>
  </details>
}

function WorkbenchPanel({alertId}:{alertId:string}){
  const {data,error,reload,setData}=useApi<Context>('/api/soc/workbench?alert_id='+encodeURIComponent(alertId))
  const [agent,select]=useState<Agent>('soc-triage')
  const [pending,setPending]=useState(false)
  const [issue,fail]=useState('')
  const [index,focus]=useState(0)
  async function investigate(){
    if(!data || pending)return
    setPending(true)
    fail('')
    try {
      const result=await api<Result>('/api/soc/workbench',{method:'POST',json:{alert_id:alertId,version:data.version,agent}})
      setData({...data,history:[result,...data.history].slice(0,8)})
      focus(0)
    }catch(ex){
      fail((ex as Error).message)
      focus(0)
      await reload()
    }finally{setPending(false)}
  }
  const selected=data?.history[index]
  return <section aria-label="AI SOC Workbench" className="my-5 rounded-2xl border border-[#a68aff40] bg-gradient-to-br from-[#31243e] via-[#241f2a] to-[#1c1b1e] p-4 text-sm leading-relaxed">
    <div className="flex items-center gap-2">
      <BrainCircuit size={20} className="text-[#c5aaff]"/>
      <strong className="mr-auto text-base">AI SOC Workbench</strong>
      <Button size="icon" variant="ghost" aria-label="Refresh investigation evidence" disabled={pending}
        onClick={()=>{fail('');focus(0);void reload()}}><RefreshCw/></Button>
    </div>
    {error?<p role="alert" className="text-amber-200">{error}</p>:!data?<p>Loading evidence…</p>:<>
      <p className="mt-1 text-[13px] text-ink-300">{data.limited?'Scope-limited detection and asset summaries only.':'Uses summarized evidence without asset names or raw logs.'} Advice only. No cloud changes.</p>
      <EvidenceSummary facts={data.facts} />
      {data.warnings.map(w=><p key={w} className="mt-2 text-xs text-amber-200">{w}</p>)}
      {data.outcomes.length>0&&<section className="my-3 rounded-lg border border-white/10 p-3">
        <strong>Linked firewall changes</strong>
        {data.outcomes.map(c=><p key={c.id} className="break-all py-1">{c.scope} · {titleCase(c.status)}<br/><small>Case {c.id} {c.revision&&' · '+c.revision}</small></p>)}
        <small>Verification covers the change only. Confirm incident resolution separately.</small>
      </section>}
      {data.previous.length>0&&<details className="mt-3"><summary className="cursor-pointer">Earlier evidence · {data.previous.length} assessments</summary>
        {data.previous.map(a=><article key={a.id} className="my-2 rounded-lg bg-black/20 p-3">
          <strong>{agents[a.agent]} · {fmtDateTime(a.created)}</strong><p>{a.assessment}</p>
          <p className="text-xs text-amber-200">Evidence has changed. Reassess before acting.</p>
        </article>)}</details>}
      <div className="mt-3 flex flex-wrap items-center gap-2">
        <Select aria-label="Investigation specialist" className="min-w-0 flex-[1_1_10rem]" value={agent} disabled={pending} onChange={e=>select(e.target.value as Agent)}>
          {Object.entries(agents).map(([k,v])=><option key={k} value={k}>{v}</option>)}
        </Select>
        <Button disabled={pending} onClick={()=>void investigate()}><ScanSearch/>{pending?'Analyzing…':'Analyze evidence'}</Button>
      </div>
      {issue && <p role="alert" className="mt-3 text-amber-200">{issue}</p>}
      {selected && <div className="mt-4 space-y-3 border-t border-white/10 pt-4">
        <Select className="w-full max-w-full" aria-label="Your assessments for this evidence" value={index} onChange={e=>focus(Number(e.target.value))}>
          {data.history.map((h,i)=><option key={h.id} value={i}>{agents[h.agent]} · {fmtDateTime(h.created)}</option>)}
        </Select>
        <p className="break-words text-xs text-ink-300">{selected.provider} · {selected.model}{selected.fallback && ' · Fallback provider'}</p>
        <p>{selected.assessment}</p>
        <p><strong className="block text-[#d4c1ff]">What remains uncertain</strong>{selected.uncertainty}</p>
        <p><strong className="block text-[#d4c1ff]">Recommended check</strong>{selected.next_check}</p>
        <p className="text-xs text-ink-300">Evidence · {selected.citations.map(k=>titleCase(k)).join(' · ')}</p>
        {selected.agent==='soc-cloud-response' && data.review.map(a=>
          <a key={a.id} className="flex items-center gap-2 break-all text-[#ffad90] hover:underline"
            href={'/settings?asset='+encodeURIComponent(a.id)+'&alert='+encodeURIComponent(alertId)+'#settings-Enforcement'}>
            Review firewall scope for {a.name} <ArrowUpRight size={16}/>
          </a>)}
      </div>}
    </>}
  </section>
}

export function SocWorkbench({alertId}:{alertId:string}){
  const {role,production}=useSession()
  if(!production || (role!=='admin' && role!=='operator'))return null
  return <WorkbenchPanel key={alertId} alertId={alertId}/>
}
