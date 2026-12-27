import {useState, type FormEvent} from 'react'
import {KeyRound, Plus, Trash2} from 'lucide-react'
import {Card,CardBody,CardHeader} from '@/components/ui/card'
import {Button} from '@/components/ui/button'
import {Input,Select} from '@/components/ui/input'
import {api,useApi} from '@/lib/api'

const endpoint='/api/integrations/oidc'
type Config={sessions:{id:string;subject:string;role:string;checked:string;expires:string}[];revision:number;enabled:boolean;issuer?:string;client_id?:string;scope?:string;claim?:string;groups?:Record<string,string>;callback:string;check_seconds:number}
export function SingleSignOn(){
  const {data,error,reload}=useApi<Config>(endpoint,['settings'])
  const [draft,edit]=useState<Config>()
  const [rows,setRows]=useState<[string,string][]>([])
  const [busy,setBusy]=useState(false)
  const [notice,setNotice]=useState('')
  const [problem,setProblem]=useState('')
  async function run(action:string, json?:unknown){
    setBusy(true);setProblem('');setNotice('')
    try{
      if(action==='disable') await api(endpoint+'?revision='+data?.revision,{method:'DELETE'})
      else await api(endpoint+'/'+action,{method:'POST',json})
      if(action!=='test'){edit(undefined);await reload()}
      setNotice(action==='test'?'Discovery, signing keys and client introspection passed. Verify group access by signing in.':action==='save'?'SSO enabled. Existing SSO sessions ended.':'SSO disabled. All SSO sessions ended.')
    }catch(e){setProblem((e as Error).message)}
    finally{setBusy(false)}
  }
  async function revoke(id:string){
    setBusy(true);setProblem('');setNotice('')
    try{
      await api(endpoint+'/sessions/'+id,{method:'DELETE'})
      setNotice('Session ended. Remove the provider group to prevent another sign-in.')
    }catch(e){setProblem((e as Error).message)}
    finally{await reload();setBusy(false)}
  }
  function submit(e:FormEvent<HTMLFormElement>){
    e.preventDefault()
    const groups=Object.fromEntries(rows.map(([g,r])=>[g.trim(),r]))
    if(Object.keys(groups).length!==rows.length || Object.hasOwn(groups,''))return setProblem('Use a distinct group for each mapping.')
    const action=((e.nativeEvent as SubmitEvent).submitter as HTMLButtonElement)?.value
    void run(action==='save'?'save':'test',{...Object.fromEntries(new FormData(e.currentTarget)),revision:draft?.revision,groups})
  }
  return <Card>
    <CardHeader title="Single sign-on" subtitle="OpenID Connect · Group-based access" icon={<KeyRound/>}
      actions={data&&!draft?<Button onClick={()=>{
        edit(data);setRows(data.groups?Object.entries(data.groups):[['','viewer']]);setProblem('');setNotice('')
      }}>{data.enabled?'Edit SSO':'Configure SSO'}</Button>:undefined}/>
    <CardBody className="space-y-4 text-sm">
      {data && <>
        <p className="break-all"><strong className={data.enabled?'text-emerald-300':'text-ink-300'}>{data.enabled?'Enabled':'Disabled'}</strong> {data.issuer}</p>
        <p className="text-ink-300">Register this redirect URI with your provider</p>
        <code className="block break-all rounded-lg bg-black/20 p-3">{data.callback}</code>
        <p>Active sessions recheck membership after {data.check_seconds} seconds. Changing settings ends every SSO session. Local accounts keep their existing sign-in.</p>
        {!draft && data.enabled && <>
          <div className="divide-y divide-white/10">{Object.entries(data.groups??{}).map(([g,r])=><div className="flex justify-between gap-3 py-2" key={g}><span className="break-all">{g}</span><strong>{r}</strong></div>)}</div>
          <div className="flex items-center justify-between"><strong>Active sessions ({data.sessions.length})</strong>
            <Button variant="ghost" onClick={()=>void reload()}>Refresh sessions</Button></div>
          {data.sessions.map(session=><div key={session.id} className="flex flex-wrap items-center justify-between gap-3 rounded-xl bg-white/5 p-3">
            <div className="min-w-0 break-all">{session.subject} · {session.role}
              <p className="text-ink-300">Verified {new Date(session.checked).toLocaleString()} · Expires {new Date(session.expires).toLocaleString()}</p>
            </div>
            <Button variant="outline" disabled={busy} onClick={()=>void revoke(session.id)}>End session</Button>
          </div>)}
          <Button variant="outline" disabled={busy} onClick={()=>{if(window.confirm('Disable SSO and end all SSO sessions?'))void run('disable')}}>Disable SSO</Button>
        </>}
      </>}
      {draft && <form className="space-y-4" onSubmit={submit} onChange={()=>{setNotice('');setProblem('')}}>
        <p className="text-ink-300">Use a confidential client with RS256, PKCE, client secret basic authentication, and same-origin discovery, token, signing key, UserInfo and introspection endpoints. Require MFA at your provider.</p>
        <div className="grid gap-4 md:grid-cols-2">
          <label>Issuer URL<Input required type="url" name="issuer" defaultValue={draft.issuer} placeholder="https://login.company.com/realms/security"/></label>
          <label>Client ID<Input required name="client_id" defaultValue={draft.client_id}/></label>
          <label>Client secret<Input required={!draft.enabled} type="password" autoComplete="new-password" name="secret" placeholder={draft.enabled?'Leave blank to retain for same client':''}/></label>
          <label>Scopes<Input required name="scope" defaultValue={draft.scope??'openid groups'}/></label>
          <label>Group claim in UserInfo<Input required name="claim" defaultValue={draft.claim??'groups'}/></label>
        </div>
        <h3 className="font-semibold">Group mappings</h3>
        <p className="text-ink-300">Names must match exactly. No matching group or multiple different roles will deny access.</p>
        {rows.map(([g,r],i)=><div key={i} className="flex items-center gap-2">
          <Input required aria-label={'Group name '+(i+1)} value={g} placeholder="Provider group name" onChange={e=>setRows(rows.map((row,j)=>j===i?[e.target.value,r]:row))}/>
          <Select aria-label={'Workspace role '+(i+1)} value={r} onChange={e=>setRows(rows.map((row,j)=>j===i?[g,e.target.value]:row))}>
            {['viewer','operator','approver','admin'].map(role=><option key={role}>{role}</option>)}
          </Select>
          <Button type="button" variant="outline" disabled={rows.length===1} aria-label={'Remove mapping '+(i+1)} onClick={()=>setRows(rows.filter((_,j)=>i!==j))}><Trash2 size={15}/></Button>
        </div>)}
        <div className="flex flex-wrap gap-2">
          <Button type="button" variant="outline" onClick={()=>setRows([...rows,['','viewer']])}><Plus size={15}/>Add group</Button>
          <Button type="submit" variant="outline" value="test" disabled={busy}>Test provider</Button>
          <Button type="submit" value="save" disabled={busy}>Verify and enable SSO</Button>
          <Button type="button" variant="outline" disabled={busy} onClick={()=>edit(undefined)}>Cancel</Button>
        </div>
      </form>}
      {(problem||error)&&<p role="alert" className="text-warn">{problem||error}</p>}
      {notice&&<p role="status" className="text-emerald-300">{notice}</p>}
    </CardBody>
  </Card>
}
