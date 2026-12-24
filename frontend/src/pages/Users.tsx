import { useSession } from '@/lib/session'
import { useState } from 'react'
import { Copy, KeyRound, RefreshCw, UserPlus, UsersRound } from 'lucide-react'
import { Card, CardBody, CardHeader } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Input, Select } from '@/components/ui/input'
import { Spinner, ErrorState } from '@/components/ui/misc'
import { api, useApi } from '@/lib/api'
import { titleCase } from '@/lib/utils'

const roles = {
  viewer: 'Read workspace data without submitting or deciding changes.',
  operator: 'Refresh observations and send fixes for independent approval.',
  approver: 'Review and decide fix requests from other users.',
}
type Role = keyof typeof roles
type Account = {principal:string; role:Role|'admin'; enabled:boolean; configured:boolean; enrolled?:boolean; revision:number}
type Change = {account:Account; action:'role'|'disable'|'enable'|'rotate'; role?:Role}
const endpoint='/api/users'
const options=Object.keys(roles).map(role=><option key={role} value={role}>{titleCase(role)}</option>)

export function Users(){
  const {passwords}=useSession()
  const {data,error,reload}=useApi<Account[]>(endpoint,['settings'])
  const [name,setName]=useState('')
  const [role,setRole]=useState<Role>('viewer')
  const [creating,setCreating]=useState(false)
  const [change,setChange]=useState<Change>()
  const [issued,setIssued]=useState<{principal:string;token:string}>()
  const [notice,setNotice]=useState('')
  const [problem,setProblem]=useState('')
  const [busy,setBusy]=useState(false)
  const [query,setQuery]=useState('')
  const locked=busy||!!issued||!!change||creating
  async function save(){
    if(busy||issued)return
    if(!change&&!/^[a-zA-Z0-9][a-zA-Z0-9_.@+-]{0,99}$/.test(name.trim())){
      setProblem('Start with a letter or digit. Use letters, digits, periods, @, underscores or hyphens.')
      return
    }
    setProblem('');setNotice('');setBusy(true)
    try{
      const url=change?endpoint+'/'+encodeURIComponent(change.account.principal):endpoint
      const json=change?{action:change.action,role:change.role,revision:change.account.revision}:{principal:name.trim(),role}
      const result=await api<Account & {token?:string;delivery?:string}>(url,{method:'POST',json})
      if(result.token)setIssued({principal:result.principal,token:result.token})
      setNotice(result.principal+(change?' updated.':' created.')+(result.delivery==='accepted'?' Activation email accepted by the relay.':''))
      if(result.delivery==='failed')setProblem('Email delivery failed. Share the activation code privately or reset enrollment to send a new invitation.')
      setName('');setRole('viewer');setCreating(false);setChange(undefined);setQuery('')
      await reload()
    }catch(e){setProblem((e as Error).message);await reload()}
    finally{setBusy(false)}
  }
  const filtered=data?.filter(u=>(u.principal+' '+u.role).toLowerCase().includes(query.trim().toLowerCase()))
  const description=change?.action==='role'?'Change role to '+titleCase(change.role!):
    change?.action==='disable'?'Disable access':change?.action==='enable'?'Enable access':passwords?'Reset enrollment':'Rotate token'
  return <Card>
    <CardHeader icon={<UsersRound/>} title="Users & roles" subtitle="Manage access and separate submission from approval."
      actions={<Button disabled={locked} onClick={()=>{setCreating(true);setNotice('');setProblem('')}}><UserPlus/>Add user</Button>}/>
    <CardBody className="space-y-4 text-sm">
      {creating && <form className="space-y-3 rounded-xl bg-ink-800 p-4" onSubmit={e=>{e.preventDefault();void save()}}>
        <div className="grid gap-4 sm:grid-cols-2">
          <label className="grid gap-2">{passwords?"Email address":"Account name"}
            <Input type={passwords?"email":"text"} autoFocus required autoComplete="off" maxLength={100} value={name} onChange={e=>setName(e.target.value)} placeholder={passwords?"name@company.com":"Name or email address"}/>
          </label>
          <label className="grid gap-2">Workspace role
            <Select value={role} onChange={e=>setRole(e.target.value as Role)}>{options}</Select>
          </label>
        </div>
        <p className="text-ink-300">{roles[role]} Account names are stored in lowercase.</p>
        <div className="flex gap-2"><Button disabled={!name.trim()||busy}>Create account</Button>
          <Button type="button" variant="ghost" disabled={busy} onClick={()=>{setCreating(false);setName('');setRole('viewer');setProblem('')}}>Cancel</Button></div>
      </form>}
      {change && <div role="group" aria-label="Confirm account change" className="space-y-3 rounded-xl bg-ink-800 p-4 [overflow-wrap:anywhere]">
        <strong>{description} · {change.account.principal}</strong>
        {change.role && <p>{roles[change.role]}</p>}
        <p className="text-ink-300">Existing sessions will end. {change.action==='disable'?'Access will be revoked.':passwords?(change.action==='role'?'Sign in again with the existing password and MFA.':'This replaces the password and authenticator. Give the new activation code only to the verified account holder.'):'A new sign-in token will replace any previous token.'}</p>
        <Button disabled={busy} onClick={save}>Confirm change</Button>
        <Button variant="ghost" disabled={busy} onClick={()=>{setChange(undefined);setProblem('')}}>Cancel</Button>
      </div>}
      {notice && <p role="status" className="text-ok">{notice}</p>}
      {issued && <div className="space-y-3 rounded-xl border border-accent/40 bg-ink-950 p-4 [overflow-wrap:anywhere]">
        <strong className="flex items-center gap-2"><KeyRound size={18}/>{passwords?'Activation code':'Sign-in token'} for {issued.principal}</strong>
        <p>Shown once. Share privately with the account holder. {passwords && 'Choose Activate account at sign-in within 24 hours to set a password and MFA.'}</p>
        <Input aria-label={passwords?"Activation code":"New sign-in token"} readOnly value={issued.token} onFocus={e=>e.currentTarget.select()} className="font-mono"/>
        <div className="flex flex-wrap gap-2">
          <Button variant="secondary" onClick={async()=>{try{await navigator.clipboard.writeText(issued.token);setNotice('Copied to clipboard.')}catch{setProblem('Select the token and copy it manually.')}}}><Copy/>Copy {passwords?'code':'token'}</Button>
          <Button onClick={()=>{setIssued(undefined);setNotice('');setProblem('')}}>Done</Button>
        </div>
      </div>}
      {problem && <p role="alert" className="text-warn">{problem}</p>}
      {error?<ErrorState message={error} onRetry={reload}/>:!data?<Spinner/>:<>
        <div className="flex items-center gap-2">
          <Input aria-label="Search users" type="search" placeholder="Search users or roles" value={query} onChange={e=>setQuery(e.target.value)}/>
          <Button variant="ghost" aria-label="Refresh users" onClick={()=>reload()}><RefreshCw/></Button>
        </div>
        <div className="max-h-96 divide-y divide-ink-700 overflow-auto">
          {filtered?.map(u=><div key={u.principal} data-account={u.principal} className="flex flex-wrap items-center gap-3 py-3">
            <div className="min-w-36 flex-1 [overflow-wrap:anywhere]">
              <strong>{u.principal}</strong>
              <p className="text-ink-300">{u.configured?'Deployment account':u.enabled?(passwords&&!u.enrolled?'Activation required':'Active'):'Disabled'}</p>
            </div>
            {u.configured?<span className="text-ink-300">{titleCase(u.role)}</span>:<>
              <Select aria-label={'Role for '+u.principal} disabled={locked||!u.enabled} className="max-w-36" value={u.role}
                onChange={e=>setChange({account:u,action:'role',role:e.target.value as Role})}>{options}</Select>
              {u.enabled && <Button size="sm" disabled={locked} variant="outline" onClick={()=>setChange({account:u,action:'rotate'})}>{passwords?'Reset enrollment':'Rotate token'}</Button>}
              <Button size="sm" disabled={locked} variant={u.enabled?'danger':'secondary'} onClick={()=>setChange({account:u,action:u.enabled?'disable':'enable'})}>{u.enabled?'Disable':'Enable'}</Button>
            </>}
          </div>)}
          {!filtered?.length && <p>No matching users.</p>}
        </div>
      </>}
    </CardBody>
  </Card>
}
