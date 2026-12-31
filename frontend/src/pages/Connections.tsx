import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { ArrowUpRight, Blocks, Cable, CalendarClock, CheckCircle2, Cloud, Database, Fingerprint, KeyRound, Monitor, Pause, Pencil, Play, Plus, RefreshCw, Search, ShieldCheck, Trash2, Waypoints } from 'lucide-react'
import { InventoryPublishers } from './InventoryPublishers'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardBody, CardHeader } from '@/components/ui/card'
import { Input, Select } from '@/components/ui/input'
import { ErrorState, Spinner } from '@/components/ui/misc'
import { api, useApi } from '@/lib/api'

const base = '/api/integrations/connections'
const defaults = {rows:'assets',external_id:'id',hostname:'name',kind:'type',owner:'',os:'',ip:'',depends_on:'',namespace:''}
const mappingLabels = {rows:'Records path', external_id:'Stable ID', hostname:'Asset name', kind:'Asset type',
  owner:'Owner', os:'Operating system', ip:'IP address', depends_on:'Dependency IDs', namespace:'Identity namespace'}
type Mapping = typeof defaults
const mappingKeys = Object.keys(defaults) as (keyof Mapping)[]
interface Provider {
  id: string
  category: string
  label: string
  hint: string
  auth: string[]
}
interface Connection {
  mapping?:Mapping
  state: string
  failures: number
  failed_since: string | null
  reports_alerts: boolean
  google_account?: string
  id: string
  revision: number
  name: string
  provider: string
  auth: string
  username: string
  url: string
  interval: number
  enabled: boolean
  running: boolean
  error: string | null
  count: number
  last_success: string | null
  next_run: string | null
}
interface Catalog { providers: Provider[]; connections: Connection[] }
interface Edit { provider: Provider; original?: Connection }

const arm='https://management.azure.com/subscriptions/'
const compute='https://compute.googleapis.com/compute/v1/projects/'
const falconRegions=['https://api.crowdstrike.com','https://api.us-2.crowdstrike.com','https://api.eu-1.crowdstrike.com']
const awsProfile=(p:Provider)=>p.id.startsWith('aws_config_')
function defaultUrl(provider: Provider) {
  if(provider.id==='crowdstrike')return falconRegions[0]
  if(['aws_logs','azure_logs','gcp_logs','aws_assets','azure_assets','gcp_assets','aws','azure','sentinel','gcp','scc','defendercloud','securityhub','guardduty'].includes(provider.id))return ''
  return provider.auth.includes('Microsoft OAuth') ? 'https://graph.microsoft.com' : ''
}

function Editor({ catalog, edit, close }: {
  catalog: Provider[]
  edit: Edit
  close: (saved: boolean) => void
}) {
  const { original } = edit
  const [provider, setProvider] = useState(edit.provider)
  const [auth, setAuth] = useState(original?.auth ?? provider.auth[0])
  const [url, setUrl] = useState(original?.url ?? defaultUrl(provider))
  const [username, setUsername] = useState(original?.username ?? '')
  const [busy, setBusy] = useState('')
  const [failure, setFailure] = useState('')
  const [notice, setNotice] = useState('')
  const microsoft = auth === 'Microsoft OAuth'
  const mapped = provider.id==='mapped_inventory'
  const credentialLabels:Record<string,string>={'Falcon OAuth':'Client ID','AWS Signature V4':'Access key ID','Service account':'Service account email','Basic':'Username'}
  const userRequired = microsoft || !!credentialLabels[auth]
  const [scope,setScope] = useState(()=>{
    const segments=(original?.url??'').split('/')
    return {detector:segments[4]??'',region:original?.url.split('.')[1]??'',subscription:segments[4]??'',group:original?.provider==='aws_logs'?segments[3]?.replaceAll('~','/')??'':segments[6]??'',workspace:segments[original?.provider==='azure_logs'?5:10]??'',project:segments[original?.provider==='gcp_logs'||original?.provider==='scc'||original?.provider==='gcp_assets'?5:6]??''}
  })
  function scopeField(key:keyof typeof scope,label:string,hint:string){
    return <label className="grid min-w-0 gap-2">{label}
      <Input required value={scope[key]} placeholder={hint} onChange={e=>setScope({...scope,[key]:e.target.value.trim()})}/>
    </label>
  }
  const scoped=awsProfile(provider)||['aws_logs','azure_logs','gcp_logs','aws_assets','azure_assets','gcp_assets','aws','azure','sentinel','gcp','scc','defendercloud','securityhub','guardduty'].includes(provider.id)
  const endpoint=provider.id==='aws_logs'?'https://logs.'+scope.region+'.amazonaws.com/'+scope.group.replaceAll('/','~'):
    provider.id==='azure_logs'?'https://api.loganalytics.azure.com/v1/workspaces/'+scope.workspace:
    provider.id==='gcp_logs'?'https://logging.googleapis.com/v2/projects/'+scope.project:
    (provider.id==='aws_assets'||awsProfile(provider))?'https://config.'+scope.region+'.amazonaws.com':
    provider.id==='gcp_assets'?'https://cloudasset.googleapis.com/v1/projects/'+scope.project:
    provider.id==='securityhub'?'https://securityhub.'+scope.region+'.amazonaws.com':
    provider.id==='guardduty'?'https://guardduty.'+scope.region+'.amazonaws.com/detector/'+scope.detector:
    provider.id==='scc'?'https://securitycenter.googleapis.com/v2/projects/'+scope.project:
    provider.id==='aws'?'https://ec2.'+scope.region+'.amazonaws.com':
    provider.id==='gcp'?compute+scope.project:
    ['azure_assets','azure','defendercloud'].includes(provider.id)?arm+scope.subscription:
    provider.id==='sentinel'?arm+scope.subscription+'/resourceGroups/'+scope.group+'/providers/Microsoft.OperationalInsights/workspaces/'+scope.workspace:url.trim()
  const reuse = original && original.auth === auth && original.url === endpoint && (original.username || '') === username.trim()

  useEffect(() => {
    document.getElementById('settings-Connections')?.scrollIntoView({ block: 'start' })
  }, [])

  function clearFeedback() {
    setNotice('')
    setFailure('')
  }

  async function submit(form: HTMLFormElement, action: 'test' | 'save') {
    if (busy || !form.reportValidity()) return
    clearFeedback()
    const fields = new FormData(form)
    const json = {
      id: original?.id, revision: original?.revision,
      name: String(fields.get('name')).trim(), provider: provider.id, auth, url: endpoint,
      username: username.trim(), secret: fields.get('secret'), interval: Number(fields.get('interval')),
      enabled: fields.has('enabled'),
      ...(mapped ? {mapping:Object.fromEntries(mappingKeys.map(k=>[k,String(fields.get(k)??'').trim()]))} : {}),
    }
    if (!json.name) return setFailure('Enter a connection name.')
    if (!URL.canParse(json.url)) return setFailure('Enter a valid HTTPS base URL.')
    const address = new URL(json.url)
    if (address.protocol !== 'https:' || address.username || address.password || address.search || address.hash) {
      setFailure('Enter the HTTPS base URL without credentials, query parameters or fragments.')
      return
    }
    setBusy(action)
    try {
      const result = await api<{count:number}>(base+'/'+action, { method:'POST', json })
      if (action === 'save') close(true)
      else setNotice('Connection verified · ' + result.count.toLocaleString() + ' records in the test response.')
    } catch (e) { setFailure((e as Error).message) }
    finally { setBusy('') }
  }

  return <form className="rounded-xl bg-ink-950/60 p-4 sm:p-5" onChange={clearFeedback} onSubmit={e=>{
    e.preventDefault()
    void submit(e.currentTarget,'save')
  }}>
    <fieldset disabled={!!busy} className="min-w-0 space-y-5">
      <legend className="mb-4 flex items-center gap-2 text-base font-semibold">
        <Cable className="size-4 text-accent"/>{original?'Edit connection':'New connection'}
      </legend>
      <div className="grid gap-4 sm:grid-cols-2">
        <label className="grid min-w-0 gap-2">Provider
          <Select autoFocus disabled={!!original} className="min-w-0" value={provider.id} onChange={e=>{
            const next = catalog.find(p=>p.id===e.target.value)!
            setProvider(next)
            setAuth(next.auth[0])
            setUrl(defaultUrl(next))
            setScope({detector:'',region:'',subscription:'',group:'',workspace:'',project:''})
            setUsername('')
          }}>
            {[...new Set(catalog.map(p=>p.category))].map(category=>
              <optgroup key={category} label={category}>{catalog.filter(p=>p.category===category).map(p=>
                <option key={p.id} value={p.id}>{p.label}</option>)}</optgroup>)}
          </Select>
        </label>
        <label className="grid min-w-0 gap-2">Connection name
          <Input name="name" defaultValue={original?.name} required maxLength={56} autoComplete="off"/>
        </label>
        {provider.id==='aws_logs'&&scopeField('group','Log group','/aws/vpc/flow-logs')}
        {provider.id==='azure_logs'&&scopeField('workspace','Workspace ID','Log Analytics workspace GUID')}
        {provider.id==='guardduty'&&scopeField('detector','Detector ID','32-character detector ID')}
        {(awsProfile(provider)||['aws_logs','aws_assets','aws','securityhub','guardduty'].includes(provider.id))&&scopeField('region','AWS region','us-east-1')}
        {['gcp_logs','gcp_assets','gcp','scc'].includes(provider.id)&&scopeField('project','Project ID','my-project')}
        {['azure_assets','azure','sentinel','defendercloud'].includes(provider.id)&&scopeField('subscription','Subscription ID','Subscription GUID')}
        {provider.id==='sentinel'&&<>{scopeField('group','Resource group','Resource group name')}{scopeField('workspace','Workspace name','Log Analytics workspace')}</>}
        {provider.id==='crowdstrike'?<label className="grid gap-2">Falcon region
          <Select value={url} onChange={e=>setUrl(e.target.value)}>{falconRegions.map((host,i)=><option key={host} value={host}>{['US-1','US-2','EU-1'][i]}</option>)}</Select>
        </label>:!scoped&&<label className="grid min-w-0 gap-2 sm:col-span-2">API URL
          <Input type="url" required value={url} onChange={e=>setUrl(e.target.value)} aria-describedby="source-hint"
            autoComplete="off" spellCheck={false} placeholder="https://"/>
        </label>}
      </div>
      <p id="source-hint" className="-mt-3 text-[13px] leading-relaxed text-ink-300">{!mapped&&!scoped&&provider.id!=='crowdstrike'&&'Use the HTTPS base URL without credentials or query parameters. '}{provider.hint}</p>
      {mapped&&<fieldset className="space-y-3 rounded-xl border border-white/10 p-4">
        <legend className="px-2 font-semibold">Inventory field mapping</legend>
        <p className="text-ink-300">Use dotted field paths. Leave the records path blank for a root array. Map an ID and a name for each record. Clear unused optional paths.</p>
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
          {mappingKeys.map(k=><label key={k} className="grid gap-1">{mappingLabels[k]}{['external_id','hostname'].includes(k)&&' *'}
            <Input name={k} defaultValue={original?.mapping?.[k]??defaults[k]} required={k==='external_id'||k==='hostname'}
              autoComplete="off" spellCheck={false} pattern={k==='namespace'?'[a-z0-9_\\-]{0,48}':undefined}/>
          </label>)}
        </div>
        <p className="text-sm text-ink-300">Dependency IDs must list assets in this snapshot. Leave the namespace blank to isolate this source. Share it only when IDs represent the same assets across trusted sources.</p>
      </fieldset>}
      <div className={'grid gap-4 '+(userRequired?'lg:grid-cols-3':'sm:grid-cols-2')}>
        <label className="grid min-w-0 gap-2">Authentication
          <Select value={auth} onChange={e=>{setAuth(e.target.value);setUsername('')}}>
            {provider.auth.map(a=><option key={a}>{a}</option>)}
          </Select>
        </label>
        {userRequired&&<label className="grid min-w-0 gap-2">{microsoft?'Tenant ID / Client ID':credentialLabels[auth]}
          <Input required autoComplete="off" value={username} onChange={e=>setUsername(e.target.value)}
            placeholder={microsoft?'tenant-guid/client-guid':undefined}/>
        </label>}
        {auth==='Service account'?<label className="grid min-w-0 gap-2 sm:col-span-2 lg:col-span-3">PEM private key
          <textarea key={provider.id} name="secret" required={!reuse} rows={3} spellCheck={false} autoComplete="off" className="rounded-xl bg-ink-800 p-3 font-mono text-sm [-webkit-text-security:disc]" placeholder={reuse?'Leave blank to keep the saved key':'Paste only the PEM private key'}/>
        </label>:<label className="grid min-w-0 gap-2">Credential
          <Input key={provider.id+':'+auth} name="secret" type="password" required={!reuse} autoComplete="new-password"
            placeholder={reuse?'Leave blank to retain saved credential':microsoft||auth==='Falcon OAuth'?'Client secret':auth==='AWS Signature V4'?'Secret access key':auth==='Basic'?'Password':'API key or token'}/>
        </label>}
      </div>
      <p className="-mt-3 flex items-start gap-2 text-[13px] text-ink-300"><KeyRound className="mt-0.5 size-4 shrink-0"/>Use read-only credentials. Changing the URL, account or authentication method requires a new credential.</p>
      <div className="flex flex-wrap items-end gap-x-8 gap-y-2 border-t border-white/10 pt-4">
        <label className="grid gap-2">Sync interval (minutes)
          <Input type="number" name="interval" min={1} max={1440} required defaultValue={original?.interval??15}/>
        </label>
        <label className="flex min-h-10 cursor-pointer items-center gap-2">
          <input type="checkbox" className="size-4 accent-accent" name="enabled" defaultChecked={original?.enabled??true}/>Automatic sync
        </label>
      </div>
      {failure&&<p role="alert" className="text-warn">{failure}</p>}
      {notice&&<p role="status" className="flex items-center gap-2 text-ok"><CheckCircle2 className="size-4"/>{notice}</p>}
      <div className="flex flex-wrap gap-2">
        <Button type="button" variant="secondary" onClick={e=>void submit(e.currentTarget.form!,'test')}>
          <ShieldCheck/>{busy==='test'?'Testing…':'Test connection'}
        </Button>
        <Button type="submit">{busy==='save'?'Verifying and saving…':'Save connection'}</Button>
        <Button type="button" variant="ghost" onClick={()=>close(false)}>Cancel</Button>
      </div>
    </fieldset>
  </form>
}

function Status({source}: {source:Connection}) {
  if (source.running) return <Badge tone="info"><RefreshCw className="motion-safe:animate-spin"/>Syncing</Badge>
  if (!source.enabled) return <Badge><Pause/>Paused</Badge>
  if (['Stale','Interrupted','Overdue','Failed'].includes(source.state)) return <Badge tone="warn">{source.state}</Badge>
  if (source.error) return <Badge tone="warn">Needs attention</Badge>
  if (!source.last_success) return <Badge tone="violet"><CalendarClock/>Scheduled</Badge>
  return <Badge tone="ok"><CheckCircle2/>Active</Badge>
}

const date = (value:string|null) => value
  ? new Date(value).toLocaleString(undefined,{month:'short',day:'numeric',hour:'numeric',minute:'2-digit'})
  : '—'

const issues = {
  ambiguous: ['Ambiguous', 'Resolve duplicate inventory identifiers before retrying the sync.'],
  unmatched: ['No match', 'Check the inventory scope and sync inventory before refreshing alerts.'],
  removed: ['Asset removed', 'Confirm whether the resource was retired or disappeared from inventory.'],
  missing: ['No usable identifier', 'Check that the source exports a hostname or a supported cloud resource identifier.'],
}
type Issue = keyof typeof issues
interface Quality {
  counts: Record<Issue|'linked',number>
  recent: {id:string;ts:string;reason:Issue}[]
}

function AssetCoverage({source}: {source:Connection}) {
  const {data,error,loading,reload}=useApi<Quality>(
    base+'/'+encodeURIComponent(source.id)+'/quality?revision='+source.revision,['alert','asset'],1000)
  if (error) return <ErrorState message={error} onRetry={reload}/>
  if (!data) return <Spinner/>
  const total=Object.values(data.counts).reduce((a,b)=>a+b,0)
  const linked=data.counts.linked
  return <div className="mt-3 grid gap-3 rounded-xl bg-ink-800/60 p-4">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <strong>{total ? linked.toLocaleString()+' of '+total.toLocaleString()+' retained alerts linked to inventory' : 'No alerts recorded for this connection'}</strong>
      <Button size="sm" variant="ghost" disabled={loading} onClick={()=>void reload()}><RefreshCw/>Recheck links</Button>
    </div>
    {total>0&&<>
      <div className="h-1.5 overflow-hidden rounded-full bg-ink-700">
        <div className="h-full bg-ok" style={{width:(linked/total*100)+'%'}}/>
      </div>
      <p className="text-xs text-ink-300">Includes closed alerts. A link means an assigned asset still exists. Validate the match and inventory freshness before acting.</p>
      {(Object.keys(issues) as Issue[]).filter(reason=>data.counts[reason]>0).map(reason=>
        <div key={reason} className="grid gap-1 sm:grid-cols-[12rem_1fr]">
          <strong className="text-warn">{data.counts[reason].toLocaleString()} · {issues[reason][0]}</strong>
          <span>{issues[reason][1]}</span>
        </div>)}
      {data.recent.length>0&&<div className="grid gap-2 border-t border-white/10 pt-3">
        <h5 className="font-medium">Recent unlinked alerts</h5>
        {data.recent.map(row=><Link key={row.id} to={'/threats?id='+encodeURIComponent(row.id)}
          className="flex flex-wrap justify-between gap-2 text-ink-200 hover:text-accent">
          <span>{date(row.ts)} · {issues[row.reason][0]}</span>
          <span className="text-accent">Inspect {row.id.slice(0,15)}… ↗</span>
        </Link>)}
      </div>}
    </>}
  </div>
}

type Action = 'sync' | 'pause' | 'resume' | 'delete'
const resultLabels = {sync:'Sync requested',pause:'Automatic sync paused',resume:'Automatic sync resumed',delete:'Connection deleted'}

type Section = 'Marketplace' | 'API connections' | 'Agent feeds'
const needsAttention = (s:Connection)=>s.enabled && (!!s.error || ['Failed','Overdue','Stale','Interrupted'].includes(s.state))
function CatalogGrid({catalog,open}:{catalog:Catalog; open:(p:Provider)=>void}){
  const [search,setSearch]=useState('')
  const [category,setCategory]=useState('')
  const [limit,setLimit]=useState(9)
  const [selected,select]=useState('')
  const {providers,connections}=catalog
  const profiles=providers.filter(awsProfile)
  const filtered=providers.filter(p=>(!category||category===p.category)&&
    search.toLowerCase().trim().split(/\s+/).every(word=>
      [p.label,p.id,p.category,p.hint,...p.auth].join(' ').toLowerCase().includes(word)))
  const aws=filtered.filter(awsProfile)
  const cards=filtered.filter(p=>!awsProfile(p))
  if(aws.length)cards.unshift(aws.find(p=>p.id===selected)??aws[0])
  const categories=[...new Set(providers.map(p=>p.category))].sort()
  return <section aria-label="Available integrations" className="space-y-4">
    <div className="flex flex-wrap items-center justify-between gap-3">
      <label className="relative w-full sm:max-w-md">
        <Search className="absolute left-3 top-3 size-4 text-ink-300"/>
        <Input className="pl-10" type="search" aria-label="Search integrations" placeholder="Search products, services or permissions"
          value={search} onChange={e=>{setSearch(e.target.value);setLimit(9)}}/>
      </label>
      <span role="status" className="text-xs text-ink-300">{providers.length-profiles.length} connectors{profiles.length>0&&' and '+profiles.length+' AWS Config profiles'}</span>
    </div>
    <div className="flex flex-wrap gap-1" role="group" aria-label="Filter integrations">
      {['',...categories].map(c=><button key={c} aria-pressed={category===c}
        className="min-h-9 cursor-pointer rounded-lg border border-transparent px-3 text-[13px] text-ink-300 hover:bg-ink-750 aria-pressed:border-accent/30 aria-pressed:bg-accent/10 aria-pressed:text-accent"
        onClick={()=>{setCategory(c);setLimit(9)}}>{c||'All'}</button>)}
    </div>
    {!cards.length?<div className="rounded-xl bg-ink-800 p-5 text-center">No integrations found.
      <Button variant="ghost" onClick={()=>{setCategory('');setSearch('')}}>Clear filters</Button></div>:
      <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
        {cards.slice(0,limit).map(p=>{
          const grouped=awsProfile(p)
          const Icon=p.category.startsWith('Cloud')||grouped?Cloud:p.category==='SIEM'?Fingerprint:
            p.category==='EDR'||p.category==='Endpoint'?Monitor:p.category==='CMDB'?Database:Waypoints
          const linked=connections.filter(s=>s.provider===p.id)
          return <div key={grouped?'aws-config-profiles':p.id} className="flex min-w-0 flex-col gap-3 rounded-2xl border border-white/5 bg-ink-800/70 p-4 transition-colors hover:border-white/20">
            <div className="flex items-center gap-3">
              <span className="rounded-xl bg-violet/10 p-2.5 text-violet"><Icon className="size-5"/></span>
              <div><p className="text-xs text-ink-300">{p.category}</p><h4 className="text-base font-semibold">{grouped?'AWS Config by service':p.label}</h4></div>
            </div>
            {grouped?<label className="grid gap-1 text-xs text-ink-300">AWS service profile · {aws.length} available
              <Select className="w-full min-w-0" value={p.id} onChange={e=>select(e.target.value)}>
                {aws.map(item=><option key={item.id} value={item.id}>{item.label}</option>)}
              </Select></label>:<p className="text-[13px] leading-relaxed text-ink-300">{p.hint}</p>}
            <div className="mt-auto flex flex-wrap items-center justify-between gap-2 border-t border-white/10 pt-3">
              <span className="text-xs text-ink-300">{linked.length?linked.length+' configured':p.auth.join(' / ')}</span>
              <Button size="sm" variant="secondary" aria-label={'Connect '+p.label} onClick={()=>open(p)}>
                {linked.length?'Add another':'Connect'}<ArrowUpRight/></Button>
            </div>
          </div>
        })}
      </div>}
    {cards.length>limit&&<Button className="w-full" variant="ghost" onClick={()=>setLimit(limit+9)}>Show more integrations ({cards.length-limit})</Button>}
  </section>
}

export function Connections() {
  const {data, error, reload} = useApi<Catalog>(base, ['settings'])
  const [edit,setEdit] = useState<Edit>()
  const [pending,setPending] = useState<Connection>()
  const [review,setReview] = useState('')
  const [busy,setBusy] = useState('')
  const [notice,setNotice] = useState('')
  const [failure,setFailure] = useState('')
  const locked = !!busy || !!pending || !!edit
  const [section,select]=useState<Section>()
  const [filter,setFilter]=useState('')
  const [health,setHealth]=useState('all')
  const connected=data?.connections??[]
  const view=section??(connected.length?'API connections':'Marketplace')
  const attention=connected.filter(needsAttention).length
  const visible=connected.filter(c=>
    (health==='all'||(health==='paused'?!c.enabled:health==='attention'?needsAttention(c):c.enabled))&&
    [c.name,c.url,data?.providers.find(p=>p.id===c.provider)?.label].join(' ').toLowerCase().includes(filter.trim().toLowerCase()))

  useEffect(()=>{
    const refresh = ()=>{if (!document.hidden) void reload()}
    const timer = window.setInterval(refresh,10000)
    document.addEventListener('visibilitychange',refresh)
    return ()=>{
      window.clearInterval(timer)
      document.removeEventListener('visibilitychange',refresh)
    }
  },[reload])

  function reset() { setNotice(''); setFailure('') }
  function open(provider:Provider,original?:Connection) {
    reset()
    setEdit({provider,original})
  }
  async function act(source:Connection, action:Action) {
    if (busy) return
    reset()
    setBusy(source.id)
    try {
      await api(base+'/'+encodeURIComponent(source.id)+'/'+action+'?revision='+source.revision,{method:'POST'})
      setNotice(resultLabels[action]+' · '+source.name)
    } catch(e) {setFailure((e as Error).message)}
    finally { setPending(undefined); await reload(); setBusy('') }
  }

  return <Card>
    <CardHeader title="Integration marketplace" subtitle="Connect read-only sources, schedule discovery and review coverage." icon={<Blocks/>}
      actions={<>
        <Button variant="ghost" onClick={()=>{reset();void reload()}} disabled={!!busy} aria-label="Refresh connections"><RefreshCw/>Refresh</Button>
        {view!=='Agent feeds'&&<Button disabled={locked||!data?.providers.length} onClick={()=>open(data!.providers[0])}><Plus/>Add connection</Button>}
      </>}/>
    <CardBody className="space-y-4 text-sm [overflow-wrap:anywhere]">
      {error&&<ErrorState message={error} onRetry={reload}/>}
      {!data&&!error&&<Spinner/>}
      {notice&&<p role="status" className="text-ok">{notice}</p>}
      {failure&&<p role="alert" className="text-warn">{failure}</p>}
      {data&&!edit&&<div className="flex flex-wrap gap-1 border-b border-white/10 pb-3">
        {(['Marketplace','API connections','Agent feeds'] as const).map(label=>
          <Button key={label} disabled={locked} variant={view===label?'secondary':'ghost'} aria-pressed={view===label}
            onClick={()=>{reset();select(label)}}>{label}{label==='API connections'&&<Badge>{connected.length}</Badge>}</Button>)}
        {attention>0&&<Button disabled={locked} className="text-warn sm:ml-auto" variant="ghost" onClick={()=>{
          reset();select('API connections');setHealth('attention');setFilter('')
        }}>{attention} need attention</Button>}
      </div>}
      {edit&&data&&<Editor catalog={data.providers} edit={edit} close={saved=>{
        setEdit(undefined)
        if(saved){setFilter('');setHealth('all');select('API connections');setNotice('Connection saved');void reload()}
      }}/>}
      {data&&!edit&&view==='Marketplace'&&<CatalogGrid catalog={data} open={open}/>}
      {data&&!edit&&view==='Agent feeds'&&<InventoryPublishers/>}
      {data&&!edit&&view==='API connections'&&<>
        <div className="flex flex-wrap items-center gap-3">
          <Input type="search" className="sm:max-w-sm" disabled={locked} aria-label="Find connection" placeholder="Filter by name, service or URL"
            value={filter} onChange={e=>setFilter(e.target.value)}/>
          <Select disabled={locked} aria-label="Filter by sync status" value={health} onChange={e=>setHealth(e.target.value)}>
            <option value="all">All connections</option><option value="enabled">Automatic sync</option>
            <option value="attention">Needs attention</option><option value="paused">Paused</option>
          </Select>
          <span className="text-xs text-ink-300">{visible.length} of {connected.length} connections</span>
        </div>
        {!visible.length&&<p>{connected.length?'No matching connections.':'Choose a provider in Marketplace to connect your first source.'}</p>}
      </>}
      {!edit&&data&&view==='API connections'&&visible.map(source=>{
        const provider=data.providers.find(p=>p.id===source.provider)
        return <article key={source.id} data-connection={source.name} aria-busy={source.running||busy===source.id}
          className="space-y-3 border-t border-white/10 pt-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2"><strong className="text-base">{source.name}</strong><Status source={source}/></div>
              <p className="mt-1 text-ink-300">{provider?.label??source.provider} · {source.url}</p>
            </div>
            <div className="flex flex-wrap gap-1">
              <Button size="sm" variant="secondary" disabled={locked||source.running} onClick={()=>act(source,'sync')}><RefreshCw/>Sync now</Button>
              <Button size="sm" variant="ghost" disabled={locked} onClick={()=>act(source,source.enabled?'pause':'resume')}>
                {source.enabled?<><Pause/>Pause</>:<><Play/>Resume</>}
              </Button>
              {source.google_account ? <a className="self-center px-2 text-accent" href="#google-accounts">Manage in Google Cloud</a> :
                <Button size="sm" variant="ghost" disabled={locked||!provider} onClick={()=>open(provider!,source)}><Pencil/>Edit</Button>}
              <Button size="sm" variant="ghost" disabled={locked} onClick={()=>{reset();setPending(source)}}><Trash2/>Delete</Button>
            </div>
          </div>
          <dl className="grid grid-cols-2 gap-3 rounded-xl bg-ink-800/60 px-4 py-3 tabular-nums lg:grid-cols-4 [&_dt]:mb-1 [&_dt]:text-xs [&_dt]:text-ink-300">
            <div><dt>Records</dt><dd>{source.last_success?source.count.toLocaleString():'—'}</dd></div>
            <div><dt>Schedule</dt><dd>{source.enabled?'Every '+source.interval+' min':'Manual only'}</dd></div>
            <div><dt>Last successful sync</dt><dd>{source.last_success?date(source.last_success):'Never'}</dd></div>
            <div><dt>Next sync</dt><dd>{source.enabled?date(source.next_run):'—'}</dd></div>
          </dl>
          {source.error&&<p className="text-warn">{source.error}</p>}
          {source.failures>0&&<p className="text-warn">Consecutive failures · {source.failures} since {date(source.failed_since)}</p>}
          {['Stale','Interrupted','Overdue'].includes(source.state)&&
            <p className="text-warn">Check the scheduler and network access. Retry with Sync now and verify the last successful sync time.</p>}
          {source.reports_alerts&&<div>
            <Button size="sm" variant="secondary" disabled={locked} aria-expanded={review===source.id}
              onClick={()=>setReview(review===source.id?'':source.id)}>
              <Database/>{review===source.id?'Hide asset coverage':'Review asset coverage'}
            </Button>
            {review===source.id&&<AssetCoverage key={source.revision} source={source}/>}
          </div>}
          {pending?.id===source.id&&<div className="flex flex-wrap items-center gap-2 rounded-lg bg-crit/5 p-3">
            <p className="mr-auto">Delete {pending.name} and its saved credentials?</p>
            <Button disabled={!!busy} variant="danger" onClick={()=>act(pending,'delete')}>Delete connection</Button>
            <Button disabled={!!busy} variant="ghost" onClick={()=>setPending(undefined)}>Cancel</Button>
          </div>}
        </article>
      })}
    </CardBody>
  </Card>
}
