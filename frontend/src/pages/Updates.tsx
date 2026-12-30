import {useCallback, useEffect, useRef, useState} from 'react'
import {ArrowUpCircle, CalendarClock, CheckCircle2, CircleAlert, History, PackageCheck, RefreshCw, Undo2} from 'lucide-react'
import {Badge} from '@/components/ui/badge'
import {Button} from '@/components/ui/button'
import {Card, CardBody, CardHeader} from '@/components/ui/card'
import {Input} from '@/components/ui/input'
import {ErrorState, Spinner} from '@/components/ui/misc'
import {api, ApiError} from '@/lib/api'

const endpoint = '/api/integrations/updates'
type Schedule = {enabled:boolean, hour:number, minute:number, preview:boolean}
type Job = {action:string, status:'running'|'failed'|'succeeded', at:number, message:string}
type Report = {
  online:boolean, checked_preview:boolean, current:string|null, available:string|null, rollback:string|null,
  checked:number|null, schedule:Schedule, job:Job|null, revision:number,
  history:Array<Job & {actor:string}>
}
type Change = {action:'upgrade'|'rollback', target:string, revision:number}
type Action = Change | {action:'check', preview:boolean} | ({action:'schedule'} & Schedule)
const panel = 'min-w-0 rounded-xl border border-ink-700 bg-ink-800/40 p-4 space-y-4'
const hint = 'text-[13px] text-ink-300'
const box = 'size-4 shrink-0 accent-orange-500'
const clock = (at:number) => new Date(at*1000).toLocaleString()
const digits = (n:number) => String(n).padStart(2,'0')

function ScheduleForm({schedule, disabled, send}:{schedule:Schedule, disabled:boolean, send:(request:Action)=>void}){
  const saved = digits(schedule.hour)+':'+digits(schedule.minute)
  const [time, setTime] = useState(saved)
  const [enabled, setEnabled] = useState(schedule.enabled)
  const [preview, setPreview] = useState(schedule.preview)
  const [hour,minute] = (time || saved).split(':').map(Number)
  const unchanged = enabled===schedule.enabled && preview===schedule.preview && time===saved
  return <fieldset disabled={disabled} className={panel}>
    <div className="flex flex-wrap items-center justify-between gap-2">
      <h4 className="flex items-center gap-2 font-medium"><CalendarClock className="size-4 text-accent"/>Maintenance window</h4>
      <Badge tone={schedule.enabled?'violet':'neutral'}>{schedule.enabled?'Daily at '+saved+' UTC':'Off'}</Badge>
    </div>
    <label className="flex items-center gap-2"><input type="checkbox" className={box} checked={enabled} onChange={e=>setEnabled(e.target.checked)}/>Automatic updates</label>
    <div className="flex flex-wrap items-end gap-3">
      <label className={'grid gap-1 '+hint}>Daily time (UTC)
        <Input type="time" required disabled={!enabled} value={time} onChange={e=>setTime(e.target.value)} className="[color-scheme:dark]"/>
      </label>
      <Button variant="secondary" disabled={unchanged||(enabled&&!time)} onClick={()=>send({action:'schedule',enabled,hour,minute,preview})}>Save schedule</Button>
    </div>
    <label className="flex items-center gap-2"><input type="checkbox" className={box} disabled={!enabled} checked={preview} onChange={e=>setPreview(e.target.checked)}/>Allow scheduled prereleases</label>
    <p className={hint}>The host checks for a new release at the scheduled time and installs it automatically. Allow for service downtime.</p>
  </fieldset>
}

export function Updates(){
  const [report, setReport] = useState<Report>()
  const [fault, setFault] = useState('')
  const [accessError, setAccessError] = useState('')
  const [reconnecting, setReconnecting] = useState(false)
  const [pending, setPending] = useState(false)
  const [preview, setPreview] = useState(false)
  const [confirm, setConfirm] = useState<Change>()
  const previous = useRef<Report|undefined>(undefined)
  const epoch = useRef(0)

  const accept = useCallback((next:Report)=>{
    const old = previous.current
    if(old?.online && next.online && next.current && next.current!==old.current && next.job?.status!=='running'){
      location.reload()
      return
    }
    if(!next.online || old?.revision!==next.revision) setConfirm(undefined)
    if(next.online && (!old||next.job?.status!=='running')) previous.current=next
    setAccessError('')
    setReport(next)
    setReconnecting(false)
  },[])

  const refresh = useCallback(async()=>{
    const id = ++epoch.current
    try {
      const next = await api<Report>(endpoint,{cache:'no-store',signal:AbortSignal.timeout(10000)})
      if(id!==epoch.current)return
      if(typeof next?.online!=='boolean')throw new Error('Upgrade management is unavailable.')
      accept(next)
    } catch(e) {
      if(id!==epoch.current)return
      if(e instanceof ApiError && e.status===404 && previous.current){
        location.reload()
        return
      }
      if(e instanceof ApiError && [403,409].includes(e.status)){
        setAccessError(e.message)
        setReconnecting(false)
        setReport(undefined)
        setConfirm(undefined)
        return
      }
      setReconnecting(true)
    }
  },[accept])
  const working = report?.job?.status==='running'
  useEffect(()=>{
    if(pending)return
    let active=true
    let timer:number
    async function poll(){
      await refresh()
      if(active)timer=window.setTimeout(poll,working||reconnecting?3500:30000)
    }
    void poll()
    return ()=>{active=false;window.clearTimeout(timer);epoch.current++}
  },[refresh,working,reconnecting,pending])
  useEffect(()=>{
    if(location.hash==='#settings-Updates')document.getElementById('settings-Updates')?.scrollIntoView()
  },[])

  async function send(request:Action){
    if(!report?.online||pending||working||reconnecting)return
    epoch.current++
    setPending(true)
    setFault('')
    setConfirm(undefined)
    try{
      const result=await api<Report>(endpoint,{method:'POST',json:{revision:report.revision,...request},signal:AbortSignal.timeout(30000)})
      accept(result)
    }catch(e){
      setFault(e instanceof ApiError?e.message:'The host response was interrupted. Check recent activity before retrying.')
    }finally{
      setPending(false)
    }
  }

  const job = report?.job
  const disabled = working||pending||reconnecting
  const checkedChannel = report?.checked_preview===preview
  const available = checkedChannel && report?.available!==report?.current && report?.available
  const back = confirm?.action==='rollback'
  return <Card>
    <CardHeader title="Software updates" icon={<PackageCheck/>} subtitle="Manage the Emberwatch release on this host."
      actions={report&&<Badge tone={reconnecting||!report.online?'warn':'ok'}>{reconnecting?'Reconnecting':report.online?'Host connected':'Setup required'}</Badge>}/>
    <CardBody className="space-y-4 text-sm">
      {reconnecting&&<ErrorState message="Waiting for the host. This view reconnects automatically during a restart." onRetry={refresh}/>}
      {accessError&&<ErrorState message={accessError} onRetry={refresh}/>}
      {!report&&!accessError&&!reconnecting&&<Spinner/>}
      {fault&&<p role="alert" className="text-warn">{fault}</p>}
      {report&&!report.online&&<div className={panel}>
        <h4 className="font-medium">Connect the host update service</h4>
        <p className={hint}>Ask your Linux administrator to enable upgrade management once on this installation. Release checks, scheduling and recovery become available here when the host connects.</p>
        <Button variant="secondary" onClick={refresh}><RefreshCw/>Retry connection</Button>
      </div>}
      {report?.online&&<>
        {job&&<div role={job.status==='failed'?'alert':'status'} className="flex items-start gap-3 rounded-xl bg-ink-800 px-4 py-3">
          {working?<Spinner/>:job.status==='failed'?<CircleAlert className="size-5 shrink-0 text-warn"/>:<CheckCircle2 className="size-5 shrink-0 text-ok"/>}
          <div className="min-w-0 break-words">{job.message}<p className={hint}>{clock(job.at)}</p></div>
        </div>}
        {confirm&&<div className="space-y-3 rounded-xl border border-warn/40 bg-warn/5 p-4" role="group" aria-label="Review release change">
          <h4 className="break-all font-medium">{back?'Roll back to ':'Upgrade to '}{confirm.target}?</h4>
          <p>{back?'Rollback keeps current data and pauses scheduled updates. Older releases may lack this page.':'The host will back up the data and migrate a copy. If startup fails it will attempt to restore the previous installation.'}</p>
          <p className={hint}>Ask users to finish their work. The application will be unavailable during the switch.</p>
          <div className="flex flex-wrap gap-2"><Button variant={back?'danger':'default'} disabled={disabled} onClick={()=>send(confirm)}>{back?'Confirm rollback':'Confirm upgrade'}</Button>
            <Button variant="secondary" onClick={()=>setConfirm(undefined)}>Cancel</Button></div>
        </div>}
        <div className="grid gap-3 xl:grid-cols-2">
          <fieldset disabled={disabled||!!confirm} className={panel}>
            <div className="grid gap-3 sm:grid-cols-2">
              <div><p className={hint}>Installed release</p><p className="mt-1 break-all text-base font-semibold">{report.current||'Version unrecorded'}</p></div>
              <div><p className={hint}>Available release</p><p className="mt-1 break-all text-base font-semibold text-accent">{available||(checkedChannel&&report.checked?'No newer release':'Check pending')}</p></div>
            </div>
            <div className="flex flex-wrap items-center gap-3">
              <Button variant="secondary" onClick={()=>send({action:'check',preview})}><RefreshCw/>Check for updates</Button>
              <label className="flex items-center gap-2"><input type="checkbox" className={box} checked={preview} onChange={e=>setPreview(e.target.checked)}/>Include prereleases</label>
            </div>
            <p className={hint}>{checkedChannel&&report.checked?'Last checked '+clock(report.checked):'Check the release channel before upgrading.'}</p>
            {available&&<Button onClick={()=>setConfirm({action:'upgrade',target:available,revision:report.revision})}><ArrowUpCircle/>Upgrade</Button>}
            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-ink-700 pt-3">
              <div className={'min-w-0 break-all '+hint}>{report.rollback?'Previous release · '+report.rollback:'No compatible rollback available'}</div>
              {report.rollback&&<Button variant="secondary" onClick={()=>setConfirm({action:'rollback',target:report.rollback!,revision:report.revision})}><Undo2/>Roll back</Button>}
            </div>
          </fieldset>
          <ScheduleForm key={JSON.stringify(report.schedule)} schedule={report.schedule} disabled={disabled||!!confirm} send={send}/>
        </div>
        {report.history.length>0&&<details className="group">
          <summary className="cursor-pointer text-sm text-ink-200"><History className="mx-2 inline size-4"/>Recent update activity ({report.history.length})</summary>
          <ol className="mt-3 max-h-72 divide-y divide-ink-700 overflow-y-auto">
            {report.history.map((entry,i)=><li key={i} className="flex flex-wrap items-start gap-3 py-3">
              <Badge tone={entry.status==='failed'?'warn':entry.status==='running'?'accent':'ok'}>{entry.status}</Badge>
              <div className="min-w-0 flex-1 break-words">{entry.message}<p className={hint}>{entry.action} · {entry.actor} · {clock(entry.at)}</p></div>
            </li>)}
          </ol>
        </details>}
      </>}
    </CardBody>
  </Card>
}
