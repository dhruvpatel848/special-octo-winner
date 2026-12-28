import { useState } from 'react'
import { ChevronRight, Send } from 'lucide-react'
import { api, useApi, type Approval } from '@/lib/api'
import { usePermissions } from '@/lib/session'
import { fmtDateTime } from '@/lib/utils'
import { StatusBadge } from './domain'
import { Button } from './ui/button'

export type Plan = {
  asset:string;source:string;ref:string;revision:string;target:string;hostname:string;owner?:string;ip?:string
  risk_score?:number;peer_count:number;fix:string;criticality:string
  services:{name:string;tier:string;owner:string}[]
  patch?:{id:string;reboot:boolean;window:string}
  finding?:{title:string;code:string;cvss:number;software:string;installed:string}
  path?:{names:string[];nodes:string[];risk:number;services:string[]}
}

export function Impact({plan}:{plan:Plan}){
  return <div className="space-y-2 rounded-xl bg-ink-950 p-4 text-sm text-ink-200 [overflow-wrap:anywhere]">
    <strong className="block text-base text-ink-100">Proposed fix</strong>
    <div>{plan.fix}</div>
    <div className="border-t border-ink-700 pt-3"><strong>Change target · </strong>{plan.hostname} · {plan.target}{plan.ip && ' · '+plan.ip}</div>
    {plan.target!==plan.asset && <div className="text-warn">This change targets another asset on the path.</div>}
    <div>Owner · {plan.owner||'Unassigned'} · {plan.criticality} business impact{plan.risk_score!=null && ' · Risk '+plan.risk_score+'/100'}</div>
    {plan.finding && <div>{plan.finding.title} · {plan.finding.code} · CVSS {plan.finding.cvss}<br/>{plan.finding.software} · {plan.finding.installed}</div>}
    {plan.path && <div>Path {plan.ref} · Risk {plan.path.risk}/100<br/>{plan.path.names.join(' → ')}
      {!!plan.path.services.length && <div>Services along path · {plan.path.services.join(', ')}</div>}</div>}
    <strong className="block border-t border-ink-700 pt-3">Potential impact</strong>
    <div>{plan.peer_count} directly connected {plan.peer_count===1?'asset':'assets'} · {plan.services.length} mapped {plan.services.length===1?'service':'services'}</div>
    {plan.services.map((s,i)=><div key={i}>{s.name} · {s.tier} · {s.owner}</div>)}
    <div>{plan.patch?'Patch '+plan.patch.id+' · '+(plan.patch.reboot?'Reboot required':'No reboot required')+' · Window '+plan.patch.window:'No patch window or reboot requirement recorded.'}</div>
    <div className="text-ink-300">Connections reflect the review snapshot. Actual downtime is unknown.</div>
    <div className="text-accent">Review only · Approval does not apply this fix.</div>
  </div>
}

const base='/api/fix-reviews'
export function useFixHistory(asset:string){
  const {production}=usePermissions()
  return useApi<Approval[]>(production?base+'?asset='+encodeURIComponent(asset):null,['approval'],250)
}

export function FixReview({asset,source,refId,expected,history,reload}:{
  asset:string;source:string;refId:string;expected:string;history:Approval[];reload:()=>void
}){
  const {production,admin}=usePermissions()
  const [expanded,setExpanded]=useState(false)
  const [note,setNote]=useState('')
  const [busy,setBusy]=useState(false)
  const [problem,setProblem]=useState('')
  const [sent,setSent]=useState<Approval>()
  const params=new URLSearchParams({asset,source,ref:refId})
  const {data:plan,error,reload:refresh}=useApi<Plan>(expanded?base+'/preview?'+params:null)
  if(!production)return null
  const existing=history.find(a=>a.payload.asset===asset && a.payload.source===source && a.payload.ref===refId &&
    a.payload.fix===expected && (a.status==='pending'||a.status==='approved') && (!plan||a.payload.revision===plan.revision))
  const request=existing??(sent && sent.payload.revision===plan?.revision && !history.some(a=>a.id===sent.id)?sent:undefined)
  async function submit(){
    if(!plan || plan.fix!==expected || busy)return
    setBusy(true)
    setProblem('')
    try{
      const result=await api<Approval>(base,{method:'POST',json:{asset,source,ref:refId,revision:plan.revision,note}})
      setSent(result)
      setNote('')
      reload()
    }catch(e){setProblem((e as Error).message)}
    finally{setBusy(false)}
  }
  return <div className="mt-2 border-t border-ink-700 pt-2">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <Button variant="outline" aria-expanded={expanded} onClick={()=>{setExpanded(!expanded);setProblem('')}}>
        {expanded?'Close review':'Review fix & impact'}<ChevronRight className={expanded?'rotate-90':''}/>
      </Button>
      {request && <StatusBadge value={request.status}/>}
    </div>
    {expanded && <div className="mt-3 space-y-3">
      {error || (plan && plan.fix!==expected) ? <p role="alert">{error||'Recommendation changed. Reopen the asset for current information.'} <button onClick={()=>refresh()}>Refresh</button></p> :
        !plan ? <p>Loading impact…</p> : <>
          <Impact plan={plan}/>
          {request ? <p role="status">{request.id} · {request.status} · Requested by {request.payload.requested_by}</p> :
            admin ? <>
              <label className="block text-sm">Note for the reviewer (optional)
                <textarea className="mt-2 block w-full rounded-lg border border-ink-600 bg-ink-900 p-3" maxLength={1000} value={note} disabled={busy} onChange={e=>setNote(e.target.value)}/>
              </label>
              <Button disabled={busy} onClick={submit}><Send/>{busy?'Submitting…':'Send for approval'}</Button>
              <p>A different approver or administrator must decide within 24 hours.</p>
            </> : <p>Operators need a Remediation assignment in Settings to request a fix.</p>}
        </>}
      {problem && <p role="alert">{problem} <button onClick={()=>{setProblem('');refresh();reload()}}>Refresh review</button></p>}
    </div>}
  </div>
}

export function ReviewTrail({rows}:{rows:Approval[]}){
  if(!rows.length)return null
  return <details className="mt-4 rounded-xl border border-ink-700 px-4">
    <summary>Approval history ({rows.length})<ChevronRight size={16}/></summary>
    {rows.map(row=><div className="border-t border-ink-700 py-3" key={row.id}>
      <StatusBadge value={row.status}/> {row.id}
      <p>{row.description}</p>
      <p>Submitted by {row.payload.requested_by} · {fmtDateTime(row.created_at)}</p>
      {row.payload.note && <p>{row.payload.note}</p>}
      {row.decided_by && <p>{row.status} by {row.decided_by} · {fmtDateTime(row.decided_at)} {row.comment}</p>}
      <details><summary>Reviewed impact <ChevronRight size={16}/></summary><Impact plan={row.payload as Plan}/></details>
      <AuditTrail id={row.id}/>
    </div>)}
  </details>
}

function AuditTrail({id}:{id:string}){
  const [open,setOpen]=useState(false)
  const {data,error}=useApi<{id:number;ts:string;agent:string;message:string}[]>(open?'/api/audit?kind=approval&q='+encodeURIComponent(id):null,['approval'])
  return <details onToggle={e=>setOpen(e.currentTarget.open)}><summary>Audit trail <ChevronRight size={16}/></summary>{error?<p role="alert">{error}</p>:!data?<p>Loading events…</p>:<>{data.map(e=><p key={e.id}>#{e.id} · {fmtDateTime(e.ts)} · {e.agent} · {e.message}</p>)}</>}</details>
}
