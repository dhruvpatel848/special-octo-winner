import {useState} from 'react'
import {ShieldCheck} from 'lucide-react'
import {api,useApi} from '@/lib/api'
import {Card,CardBody,CardHeader} from '@/components/ui/card'
import {Input,Select} from '@/components/ui/input'
import {Button} from '@/components/ui/button'

const endpoint='/api/integrations/resource-access'
const views=['assets','detections','graph','reports','remediation','approvals'] as const
type View=typeof views[number]
type Rule=Record<View,string[]>
type Catalog={targets:Record<string,string>;rules:Record<string,Rule>;revision:number;assets:{id:string;name:string}[]}
const empty:Rule={assets:[],detections:[],graph:[],reports:[],remediation:[],approvals:[]}

export function ResourceAccess(){
  const {data,error,reload}=useApi<Catalog>(endpoint,['settings','asset'])
  const [target,choose]=useState('')
  const [query,search]=useState('')
  const [draft,edit]=useState<Rule>(empty)
  const [revision,version]=useState(0)
  const [message,notify]=useState('')
  const [busy,working]=useState(false)
  const [problem,fail]=useState('')
  if(!data)return <p>{error||'Loading permissions…'}</p>
  const saved=data.rules[target]
  const keys=Array.from(new Set([...Object.keys(data.rules),...Object.keys(data.targets)]))
  const matches=data.assets.filter(a=>(a.name+' '+a.id).toLowerCase().includes(query.trim().toLowerCase()))
  const grouped=Object.keys(data.rules).some(k=>k.startsWith('group:'))
  function select(key:string){
    choose(key);edit(data?.rules[key]??empty);version(data?.revision??0);search('');fail('');notify('')
  }
  function change(view:View,ids:string[],add:boolean){
    const next=new Set(draft[view])
    for(const id of ids)if(add)next.add(id);else next.delete(id)
    edit({...draft,[view]:Array.from(next)})
  }
  async function apply(remove:boolean){
    const firstGroup=target.startsWith('group:')&&!grouped
    if(remove&&!window.confirm('Remove this restriction? This can restore workspace-wide read access. Removing the final group rule restores role-based visibility for SSO users without individual restrictions.'))return
    if(firstGroup&&!window.confirm('Start group restrictions for all SSO users? Users without a matching group rule will have no access.'))return
    working(true);fail('');notify('')
    try{
      await api(endpoint,{method:'POST',json:{target,revision,views:remove?null:draft}})
      select('');notify(remove?'Restriction removed.':'Resource permissions saved.')
      await reload()
    }catch(e){fail((e as Error).message)}
    finally{working(false)}
  }
  return <Card>
    <CardHeader icon={<ShieldCheck/>} title="Resource access" subtitle="Limit each view to selected assets" actions={<Button variant="outline" onClick={()=>{select('');void reload()}}>Reload permissions</Button>}/>
    <CardBody className="space-y-4 text-sm">
      <p className="text-ink-300">Remediation lets operators request fixes. Approvals lets approvers review them. Both require explicit asset assignments, even for accounts with unrestricted read access. Administrators retain oversight. Reviews never apply changes.</p>
      <p className="rounded-xl bg-white/5 p-3"><strong>{grouped?'Group restrictions active':'Group restrictions inactive'}</strong> · The first group rule restricts all SSO accounts. Group permissions combine. An individual rule can only narrow them. Unmatched SSO accounts receive no resources while group restrictions are active.</p>
      <label className="grid gap-2">User or group
        <Select className="w-full min-w-0" value={target} onChange={e=>select(e.target.value)}>
          <option value="">Select a user or group</option>
          {keys.map(key=><option key={key} value={key}>{data.targets[key]??key}{data.rules[key]?' · Restricted':''}</option>)}
        </Select>
      </label>
      {!keys.length&&<p>Create a workspace user or configure SSO group mappings first.</p>}
      {target&&<>
        {data.targets[target]?<>
          <Input aria-label="Filter permission assets" placeholder="Find an asset by name or ID" value={query} onChange={e=>search(e.target.value)}/>
          <div className="max-h-96 overflow-auto rounded-xl border border-white/10">
            <table className="w-full min-w-[860px] text-left">
              <thead className="sticky top-0 bg-ink-800"><tr><th className="p-3">{matches.length} assets</th>
                {views.map(view=><th key={view} className="p-2 text-center capitalize">{view} · {draft[view].length}
                  <div className="flex justify-center gap-2 text-xs font-normal text-ink-300">
                    <button onClick={()=>change(view,matches.map(a=>a.id),true)}>All shown</button>
                    <button onClick={()=>change(view,draft[view],false)}>Clear</button>
                  </div></th>)}</tr></thead>
              <tbody>{matches.map(a=><tr className="border-t border-white/5 hover:bg-white/5" key={a.id}>
                <td className="max-w-64 break-all p-3">{a.name}<small className="block text-ink-400">{a.id}</small></td>
                {views.map(view=><td key={view} className="text-center"><input type="checkbox" aria-label={view+' for '+a.name} className="size-4 cursor-pointer accent-[#fe4a23]" checked={draft[view].includes(a.id)} onChange={e=>change(view,[a.id],e.target.checked)}/></td>)}
              </tr>)}</tbody>
            </table>
          </div>
          <p className="text-ink-300">Detections and incident exports exclude shared alerts if any linked asset is hidden. Graph links require both endpoints. Review access includes the proposed change and reviewer notes. Empty columns deny access in the assigned workspace.</p>
        </>:<p>This identity is no longer available. Its rule is retained until removed.</p>}
        <div className="flex flex-wrap gap-2">
          {data.targets[target]&&<Button disabled={busy} onClick={()=>apply(false)}>Save permissions</Button>}
          {saved&&<Button disabled={busy} variant="outline" onClick={()=>apply(true)}>Remove restriction</Button>}
          <Button variant="ghost" onClick={()=>select('')}>Cancel</Button>
        </div>
      </>}
      {(error||problem)&&<p role="alert" className="text-warn">{error||problem}</p>}
      {message&&<p role="status" className="text-emerald-300">{message}</p>}
    </CardBody>
  </Card>
}
