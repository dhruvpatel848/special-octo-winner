import { useState } from 'react'
import { MailCheck } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card, CardBody, CardHeader } from '@/components/ui/card'
import { Input, Select } from '@/components/ui/input'
import { api, useApi } from '@/lib/api'

const endpoint='/api/integrations/smtp'
interface Relay {
  revision:number; host?:string; port?:number; sender?:string; security?:string; username?:string
  enabled:boolean; recipient:string; tested?:string
}

export function MailSettings(){
  const {data,error,reload}=useApi<Relay>(endpoint,['settings'])
  const [editing,setEditing]=useState<Relay>()
  const [notice,setNotice]=useState('')
  const [problem,setProblem]=useState('')
  const [busy,setBusy]=useState(false)
  const [confirm,setConfirm]=useState(false)
  async function change(form?:HTMLFormElement){
    const version=form?editing:data
    if(!version||busy)return
    setBusy(true);setProblem('');setNotice('')
    try {
      if(form){
        const values=Object.fromEntries(new FormData(form))
        await api(endpoint,{method:'PUT',json:{...values,port:Number(values.port),revision:version.revision}})
      }else await api(endpoint+'?revision='+version.revision,{method:'DELETE'})
      setEditing(undefined);setConfirm(false)
      setNotice(form?'Relay accepted the test email. Settings saved.':'Email disabled. Use private activation codes and saved recovery codes.')
      await reload()
    }catch(e){setProblem((e as Error).message);await reload()}
    finally{setBusy(false)}
  }
  return <Card>
    <CardHeader icon={<MailCheck/>} title="Email delivery" subtitle="Activation invitations and password recovery"
      actions={data&&!editing&&!confirm?<Button onClick={()=>{setEditing(data);setNotice('');setProblem('')}}>{data.enabled?'Edit SMTP':'Configure SMTP'}</Button>:undefined}/>
    <CardBody className="space-y-4 text-sm">
      {data&&!editing&&<div className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0 [overflow-wrap:anywhere]">
          <strong>{data.enabled?data.sender:'No mail relay connected'}</strong>
          <p className="text-ink-300">{data.enabled?[data.host+':'+data.port,data.security?.toUpperCase(),data.tested?'Tested '+new Date(data.tested).toLocaleString():'Deployment settings'].join(' · '):'Share activation codes privately. Recovery requires a saved backup code and MFA.'}</p>
        </div>
        {data.enabled&&!confirm&&<Button variant="ghost" onClick={()=>setConfirm(true)}>Disconnect</Button>}
        {confirm&&<div><p>Delete the saved relay and stop activation and recovery emails?</p>
          <Button disabled={busy} onClick={()=>change()}>Disconnect email</Button>
          <Button disabled={busy} variant="ghost" onClick={()=>setConfirm(false)}>Cancel</Button></div>}
      </div>}
      {editing&&<form className="space-y-4" onSubmit={e=>{e.preventDefault();void change(e.currentTarget)}}>
        <fieldset disabled={busy} className="grid gap-4 md:grid-cols-3">
          <label className="grid gap-2">SMTP host<Input name="host" required defaultValue={editing.host} placeholder="smtp.company.com"/></label>
          <label className="grid gap-2">Port<Input name="port" type="number" required min={1} max={65535} defaultValue={editing.port??587}/></label>
          <label className="grid gap-2">Encryption<Select name="security" defaultValue={editing.security??'starttls'}><option value="starttls">STARTTLS</option><option value="tls">Implicit TLS</option></Select></label>
          <label className="grid gap-2">Sender email<Input type="email" required name="sender" defaultValue={editing.sender}/></label>
          <label className="grid gap-2">SMTP username<Input autoComplete="off" name="username" defaultValue={editing.username}/></label>
          <label className="grid gap-2">SMTP password<Input type="password" autoComplete="new-password" name="password" placeholder={editing.username?'Leave blank to keep':'Optional for trusted relays'}/></label>
        </fieldset>
        <p className="text-ink-300">Send a test to {editing.recipient}. The relay must accept it before changes take effect.</p>
        <Button disabled={busy}>{busy?'Testing relay…':'Send test & save'}</Button>
        <Button type="button" disabled={busy} variant="ghost" onClick={()=>{setEditing(undefined);setProblem('')}}>Cancel</Button>
      </form>}
      {notice&&<p role="status" className="text-ok">{notice}</p>}
      {(error||problem)&&<p role="alert" className="text-warn">{error||problem}</p>}
    </CardBody>
  </Card>
}
