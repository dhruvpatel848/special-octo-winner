import {useState} from 'react'
import {UsersRound} from 'lucide-react'
import {Card,CardBody,CardHeader} from '@/components/ui/card'
import {Button} from '@/components/ui/button'
import {Input} from '@/components/ui/input'
import {api,useApi} from '@/lib/api'

const endpoint='/api/integrations/scim'
type Directory={
  endpoint:string;revision:number;ready:boolean;enabled:boolean;configured:boolean
  users:number;groups:number;received:string|null;total:number
  rows:{id:string;name:string;detail:string;role:string}[]
}

export function DirectorySync(){
  const [kind,select]=useState('Users')
  const [offset,page]=useState(0)
  const [search,filter]=useState('')
  const [secret,reveal]=useState('')
  const [busy,working]=useState(false)
  const [failure,fail]=useState('')
  const [notice,inform]=useState('')
  const {data,error,reload}=useApi<Directory>(endpoint+'?'+new URLSearchParams({kind,offset:String(offset),search}),['settings'])
  async function manage(action:string,question:string){
    if(!data||busy||!window.confirm(question))return
    working(true);fail('');inform('');reveal('')
    try{
      const result=await api<{token?:string;sessions_revoked:number}>(endpoint+'/'+action+'?revision='+data.revision,{method:'POST'})
      reveal(result.token??'')
      inform('Directory settings updated. SSO sessions ended · '+result.sessions_revoked)
      page(0)
      await reload()
    }catch(e){fail((e as Error).message)}
    finally{working(false)}
  }
  return <Card>
    <CardHeader title="Directory sync" subtitle="SCIM 2.0 · Automatic user and group provisioning" icon={<UsersRound/>}
      actions={<Button variant="outline" disabled={busy} onClick={()=>void reload()}>Refresh directory</Button>}/>
    <CardBody className="space-y-4 text-sm">
      {(failure||error)&&<p role="alert" className="text-warn">{failure||error}</p>}
      {notice&&<p role="status">{notice}</p>}
      {secret&&<div className="space-y-3 rounded-xl border border-amber-400/30 bg-amber-400/5 p-4">
        <strong>Save your provisioning token now</strong>
        <p>This token is shown once. Enter it as the bearer token in your identity provider.</p>
        <code data-testid="directory-token" className="block select-all break-all">{secret}</code>
        <Button variant="outline" onClick={()=>reveal('')}>Hide token</Button>
      </div>}
      {data&&<>
        <div className="flex flex-wrap items-center gap-3">
          <strong className={data.enabled&&data.ready?'text-emerald-300':'text-ink-300'}>
            {!data.configured?'Not connected':!data.ready?'SSO disabled':data.enabled?'Listening for changes':'Paused'}
          </strong>
          {data.configured&&<span className="text-ink-300">{data.users} users · {data.groups} groups · {data.received?'Last update '+new Date(data.received).toLocaleString():'Awaiting first update'}</span>}
        </div>
        <p className="text-ink-300">Set the SCIM base URL in your identity provider. Enable provisioning for users and groups there. Changes arrive automatically on the provider’s schedule.</p>
        <code className="block select-all break-all rounded-lg bg-black/20 p-3">{data.endpoint}</code>
        <p>Map user externalId to the OIDC subject (sub). Group display names must match the SSO mappings. Sign-in requires an active user and one matching role in both systems. Local accounts are separate.</p>
        {!data.ready&&<p className="text-warn">Enable single sign-on before syncing your directory.</p>}
        <div className="flex flex-wrap gap-2">
          {!data.configured?<Button disabled={busy||!data.ready} onClick={()=>manage('enable','End all SSO sessions and require directory provisioning before signing in? Local access stays available.')}>Enable SCIM</Button>:
            data.ready&&data.enabled?<><Button disabled={busy} onClick={()=>manage('rotate','Invalidate the old token immediately? Update your provider with the new token.')}>Rotate token</Button>
            <Button variant="outline" disabled={busy} onClick={()=>manage('pause','Stop directory sync, end SSO sessions and block federated sign-in until resumed?')}>Pause provisioning</Button></>:
            data.ready?<Button disabled={busy} onClick={()=>manage('resume','Resume with a new token? Verify directory changes made during the pause with your provider.')}>Resume provisioning</Button>:
            <Button variant="danger" disabled={busy} onClick={()=>manage('disconnect','Permanently remove all synced directory users, groups and the provisioning token from Emberwatch? This does not change your identity provider.')}>Disconnect directory</Button>}
        </div>
        {data.configured&&<>
          <div className="flex flex-wrap items-center gap-2">
            {['Users','Groups'].map(tab=><Button key={tab} aria-pressed={tab===kind} variant={tab===kind?'default':'outline'} onClick={()=>{select(tab);filter('');page(0)}}>{tab}</Button>)}
            <form className="flex min-w-0 gap-2" onSubmit={e=>{
              e.preventDefault()
              filter(String(new FormData(e.currentTarget).get('search')??'').trim())
              page(0)
            }}>
              <Input key={kind+search} name="search" className="min-w-0 max-w-xs" aria-label="Search directory" placeholder="Search directory" defaultValue={search}/>
              <Button type="submit" variant="outline">Search</Button>
              {search&&<Button type="button" variant="ghost" onClick={()=>{filter('');page(0)}}>Clear</Button>}
            </form>
          </div>
          <ul className="divide-y divide-white/10">
            {data.rows.map(row=><li key={row.id} className="grid gap-2 break-all py-3 md:grid-cols-3">
              <strong>{row.name}</strong><span className="text-ink-300">{row.detail}</span><span>{row.role}</span>
            </li>)}
          </ul>
          {!data.rows.length&&<p className="text-ink-300">No matching {kind.toLowerCase()}.</p>}
          {(data.total>20||offset>0)&&<div className="flex gap-2">
            <Button disabled={!offset} onClick={()=>page(offset-20)}>Previous</Button>
            <Button disabled={offset+20>=data.total} onClick={()=>page(offset+20)}>Next</Button>
          </div>}
        </>}
      </>}
    </CardBody>
  </Card>
}
