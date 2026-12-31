import {useState} from 'react'
import {api,useApi} from '@/lib/api'
import {Button} from '@/components/ui/button'
import {Input} from '@/components/ui/input'
import {ErrorState,Spinner} from '@/components/ui/misc'

const path='/api/integrations/inventory'
type Feed={id:string,name:string,kind:string,count:number,enabled:boolean,received:string|null,revision:number}
export function InventoryPublishers(){
  const {data,error,reload}=useApi<Feed[]>(path)
  const [busy,setBusy]=useState(false)
  const [message,setMessage]=useState('')
  const [token,reveal]=useState('')
  const [name,setName]=useState('')
  async function change(feed?:Feed,action='rotate'){
    if(busy || (feed&&!confirm((action==='disable'?'Disable ':'Replace the key for ')+feed.name+'? The existing key will stop working.')))return
    setBusy(true);setMessage('');reveal('')
    try{
      const result=await api<{token:string|null}>(path+(feed?'/'+feed.id+'/'+action+'?revision='+feed.revision:''),
        {method:'POST',json:feed?{}:{name:name.trim(),kind:'Generic'}})
      reveal(result.token??'');setName('');await reload()
    }catch(e){setMessage((e as Error).message)}finally{setBusy(false)}
  }
  if(error)return <ErrorState message={error} onRetry={reload}/>
  if(!data)return <Spinner/>
  return <div className="space-y-4">
    <h3 className="font-semibold">Endpoint inventory</h3>
    <p>Register one source per endpoint. Install scripts/endpoint_report.py on the managed machine with its private key file and this HTTPS workspace address.</p>
    <form className="flex flex-wrap gap-2" onSubmit={e=>{e.preventDefault();void change()}}>
      <Input aria-label="Publisher name" placeholder="Publisher name" value={name} required maxLength={56}
        onChange={e=>setName(e.target.value)} />
      <Button type="submit" disabled={busy||!name.trim()}>Register publisher</Button>
    </form>
    {message&&<p role="alert" className="text-warn">{message}</p>}
    {token&&<div className="space-y-2 rounded-xl border border-white/20 p-4">
      <p>Save this bearer key now. It is shown only once.</p>
      <Input readOnly aria-label="Publisher key" value={token} onFocus={e=>e.target.select()}/>
      <Button variant="secondary" onClick={()=>reveal('')}>Hide key</Button></div>}
    {data.map(f=><div key={f.id} className="flex flex-wrap items-center gap-3 rounded-xl bg-ink-800 p-4">
      <div className="mr-auto"><b>{f.name}</b> · {f.kind} · {f.enabled?'Enabled':'Disabled'}
      <p>{f.count} assets · {f.received?new Date(f.received).toLocaleString():'Awaiting first report'}</p></div>
      <Button disabled={busy} variant="secondary" onClick={()=>void change(f)}>{f.enabled?'Rotate key':'Reissue key'}</Button>
      {f.enabled&&<Button disabled={busy} variant="ghost" onClick={()=>void change(f,'disable')}>Disable</Button>}
    </div>)}
  </div>
}
