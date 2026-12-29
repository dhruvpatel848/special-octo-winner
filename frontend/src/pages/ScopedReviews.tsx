import {useEffect,useState} from 'react'
import {Check,RefreshCw,Send,X} from 'lucide-react'
import {api,useApi,type Approval,type Json} from '@/lib/api'
import {useSession} from '@/lib/session'
import {Button} from '@/components/ui/button'
import {Input} from '@/components/ui/input'

type Finding={asset:string;hostname:string;ref:string;title:string;cvss?:number;source?:'priority'|'path'}
type Queue={findings:Finding[];reviews:Approval[]}
const endpoint='/api/fix-reviews'
const panel='rounded-2xl bg-white/[0.055] p-5 space-y-4 break-words'

export function ScopedReviews({action}:{action:'approvals'|'remediation'}){
  const deciding=action==='approvals'
  const {principal}=useSession()
  const {data,error,reload}=useApi<Queue>(endpoint+'/workspace?action='+action)
  const [recommendations,setRecommendations]=useState<Finding[]>()
  async function analyze(){
    working(true);fail('')
    try{setRecommendations(await api<Finding[]>(endpoint+'/recommendations'))}
    catch(e){fail((e as Error).message)}
    finally{working(false)}
  }
  const [plan,setPlan]=useState<Json>()
  const [id,select]=useState('')
  const [query,filter]=useState('')
  const [note,edit]=useState('')
  const [busy,working]=useState(false)
  const [problem,fail]=useState('')
  useEffect(()=>{const timer=setInterval(reload,10000);return ()=>clearInterval(timer)},[reload])
  if(error)return <p role="alert">{error}</p>
  if(!data)return <p>Loading assigned reviews…</p>
  const row=data.reviews.find(r=>r.id===id)
  const detail=row?.payload??plan
  const match=(value:string)=>value.toLowerCase().includes(query.trim().toLowerCase())
  const reviews=data.reviews.filter(r=>match([r.id,r.payload.hostname,r.asset_id,r.status,r.payload.finding?.title].join(' ')))
  const findings=[...data.findings,...(recommendations??[])].filter(f=>match([f.hostname,f.asset,f.title].join(' ')))
  const existing=plan&&data.reviews.find(r=>r.payload.revision===plan.revision&&['pending','approved'].includes(r.status))
  function reset(next=''){select(next);setPlan(undefined);fail('');edit('')}
  async function preview(f:Finding){
    working(true);reset()
    try{
      setPlan(await api<Json>(endpoint+'/preview?'+new URLSearchParams({asset:f.asset,source:f.source??'finding',ref:f.ref})))
    }catch(e){fail((e as Error).message)}
    finally{working(false)}
  }
  async function send(decision?:'approved'|'rejected'){
    working(true);fail('')
    try{
      const result=await api<Approval>(decision?'/api/approvals/'+encodeURIComponent(id):endpoint,{
        method:'POST',json:decision?{decision,comment:note}:{asset:plan?.asset,ref:plan?.ref,source:plan?.source,revision:plan?.revision,note}
      })
      reset(result.id);await reload()
    }catch(e){fail((e as Error).message)}
    finally{working(false)}
  }
  return <section className="space-y-5">
    <div className="flex flex-wrap items-center gap-3">
      <h1 className="mr-auto text-3xl font-semibold">{deciding?'Approvals':'Remediation'}</h1>
      <Input className="max-w-xs" aria-label="Filter reviews" placeholder="Search asset, finding or review" value={query} onChange={e=>filter(e.target.value)}/>
      <Button variant="outline" onClick={()=>void reload()}><RefreshCw/>Refresh reviews</Button>
    </div>
    <p className="text-ink-300">Review only · Decisions are recorded in the audit log. No change is applied to the asset.</p>
    <div className="grid items-start gap-5 lg:grid-cols-[2fr_3fr]">
      <div className={((detail||problem)?"hidden lg:block ":"")+"min-w-0 space-y-5"}>
        {!deciding&&<div className={panel}>
          <h2 className="text-lg font-semibold">Available fixes · {findings.length}</h2>
          <Button disabled={busy} variant="outline" onClick={()=>void analyze()}>{recommendations?'Refresh':'Load'} path and priority fixes</Button>
          {recommendations?.length===0&&<p>No additional recommendations in your scope.</p>}
          {!findings.length&&<p>No matching fixes.</p>}
          {findings.map(f=><button key={(f.source??'finding')+f.ref} disabled={busy} className="block w-full rounded-xl bg-white/5 p-4 text-left hover:bg-white/10" onClick={()=>void preview(f)}>
            <strong>{f.title}</strong><p className="text-sm text-ink-300">{f.hostname} · {f.source?f.ref:'CVSS '+f.cvss}</p>
          </button>)}
        </div>}
        <div className={panel}>
          <h2 className="text-lg font-semibold">{deciding?'Assigned reviews':'My requests'} · {reviews.length}</h2>
          {!reviews.length&&<p>No matching reviews.</p>}
          {reviews.map(r=><button key={r.id} disabled={busy} aria-pressed={id===r.id} onClick={()=>reset(r.id)}
            className="block w-full rounded-xl bg-white/5 p-4 text-left hover:bg-white/10 aria-pressed:ring-1 aria-pressed:ring-accent">
            <span className="text-sm capitalize text-orange-300">{r.status}</span>
            <p>{r.payload.finding?.title||r.title}</p><small>{r.payload.hostname} · {r.id}</small>
          </button>)}
        </div>
      </div>
      <article className={panel+' min-w-0 lg:sticky lg:top-5'}>
        {(detail||problem)&&<Button className="lg:hidden" variant="ghost" disabled={busy} onClick={()=>reset()}>Back to list</Button>}
        {problem&&<p role="alert" className="text-orange-300">{problem}</p>}
        {!detail?<p>{busy?'Loading…':deciding?'Select a request to review the proposed fix.':'Select a finding or a previous request.'}</p>:<>
          <p className="text-ink-300">{detail.hostname} · {detail.target} · {detail.criticality} criticality</p>
          <h2 className="text-xl font-semibold">{detail.finding?.title||row?.title||'Review '+detail.source+' recommendation'}</h2>
          {detail.nodes&&<p>{detail.nodes.join(' → ')}</p>}
          <div className="rounded-xl bg-black/25 p-4">
            {detail.finding&&<p>{detail.finding.code} · CVSS {detail.finding.cvss} · {detail.finding.software} {detail.finding.installed}</p>}
            <p className="mt-2 text-orange-300">Proposed fix · {detail.fix}</p>
            {detail.reboot!=null&&<p>Restart required · {detail.reboot?'Yes':'No'}</p>}
          </div>
          {row&&<>
            <p role="status">{row.status} · Requested by {detail.requested_by}</p>
            {detail.note&&<p>Requester note · {detail.note}</p>}
            {row.status==='pending'?<p>Expires {new Date(detail.expires_at).toLocaleString()}</p>:<p>Reviewed by {row.decided_by||'—'} {row.comment}</p>}
          </>}
          {existing?<Button onClick={()=>reset(existing.id)}>View {existing.status} review</Button>:
            (plan||(deciding&&row?.status==='pending'&&detail.requested_by!==principal))&&<>
              <label className="grid gap-2">{deciding?'Decision comment':'Note for the reviewer'} (optional)
                <textarea className="rounded-lg border border-white/15 bg-black/25 p-3" maxLength={1000} value={note} disabled={busy} onChange={e=>edit(e.target.value)}/>
              </label>
              <div className="flex gap-3">{deciding?<>
                <Button disabled={busy} onClick={()=>void send('approved')}><Check/>Approve</Button>
                <Button disabled={busy} variant="outline" onClick={()=>void send('rejected')}><X/>Reject</Button>
              </>:<Button disabled={busy} onClick={()=>void send()}><Send/>Send for approval</Button>}</div>
            </>}
        </>}
      </article>
    </div>
  </section>
}
