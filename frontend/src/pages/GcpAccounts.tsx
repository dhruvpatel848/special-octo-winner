import { useRef, useState } from 'react'
import { Activity, Cloud, Database, KeyRound, RefreshCw, Server, ShieldCheck, Trash2 } from 'lucide-react'
import { api, useApi } from '@/lib/api'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardBody, CardHeader } from '@/components/ui/card'
import { Input, Select } from '@/components/ui/input'
import { ErrorState, Spinner } from '@/components/ui/misc'

const base = '/api/integrations/gcp'
type Account = { id: string; revision: number; email: string; project_count: number; verified_at: string }
type Project = { id: string; number: string; name: string }
type Checks = { project_number: string; missing: Record<string, string[]> }
const services = [
  ['gcp', 'Compute Engine', 'Virtual machines', Server],
  ['gcp_assets', 'Cloud Asset Inventory', 'Resources and IAM grants', Database],
  ['gcp_logs', 'Cloud Logging', 'Audit and firewall activity', Activity],
  ['scc', 'Security Command Center', 'Global project findings', ShieldCheck],
] as const

export function GcpAccounts() {
  const {data, error, reload} = useApi<{accounts:Account[]}>(base, ['settings'])
  const [selected, setSelected] = useState('')
  const [mode, setMode] = useState<'add'|'rotate'|'delete'|''>('')
  const [projects, setProjects] = useState<Project[]>([])
  const [project, setProject] = useState('')
  const [checks, setChecks] = useState<Checks>()
  const [chosen, setChosen] = useState<string[]>([])
  const [interval, setInterval] = useState(15)
  const [notice, setNotice] = useState('')
  const [failure, setFailure] = useState('')
  const [busy, setBusy] = useState('')
  const editor = useRef<HTMLFormElement>(null)
  const accounts = data?.accounts ?? []
  const account = accounts.find(a => a.id === selected) ?? accounts[0]
  const adding = mode === 'add' || !account
  const editing = adding || mode === 'rotate'

  function clear() {
    setNotice('')
    setFailure('')
    setChecks(undefined)
    setChosen([])
  }

  function selectAccount(id: string) {
    clear()
    setSelected(id)
    setMode('')
    setProjects([])
    setProject('')
  }

  async function run(action: string) {
    if (busy) return
    setBusy(action)
    setFailure('')
    setNotice('')
    const route = (verb:string) => base+'/'+account.id+'/'+verb+'?revision='+account.revision+'&project='+encodeURIComponent(project)
    try {
      if (action === 'save' || action === 'test') {
        if (!editor.current?.reportValidity()) return
        const fields = new FormData(editor.current)
        const json = {
          email: adding ? fields.get('email') : account.email, private_key: fields.get('private_key'),
          id: adding ? undefined : account.id, revision: adding ? undefined : account.revision,
        }
        const result = await api<{account?: Account; projects: Project[]}>(base+'/'+action, {method:'POST', json})
        if (result.account) {
          editor.current?.reset()
          selectAccount(result.account.id)
          setProjects(result.projects)
          await reload()
        }
        setNotice((result.account ? 'Credential saved' : 'Credential verified') + ' · '+result.projects.length+' active projects')
      } else if (action === 'delete') {
        await api(route('delete'), {method:'POST'})
        selectAccount('')
        await reload()
        setNotice('Google Cloud credential removed.')
      } else if (action === 'projects') {
        clear()
        setProjects([])
        setProject('')
        const result = await api<{projects:Project[]}>(route('projects'), {method:'POST'})
        setProjects(result.projects)
        setNotice('Connection verified · '+result.projects.length+' active projects')
        await reload()
      } else if (action === 'permissions') {
        clear()
        const result = await api<Checks>(route('permissions'), {method:'POST'})
        setChecks(result)
        setChosen(services.map(([key])=>key).filter(key=>result.missing[key]?.length===0))
      } else if (action === 'schedule') {
        await api(route('schedule'), {method:'POST', json:{services:chosen, interval}})
        setNotice('Selected services passed API checks and are queued. Manage sync status, pause or remove feeds under API connections.')
        await reload()
      }
    } catch(e) {
      setFailure((e as Error).message)
    } finally {
      setBusy('')
    }
  }

  return <div id="google-accounts" className="scroll-mt-20">
    <Card>
      <CardHeader title="Google Cloud accounts" subtitle="Discover projects and connect read-only services across your environment." icon={<Cloud/>}
        actions={account && !mode && <Button variant="secondary" disabled={!!busy} onClick={()=>{clear();setMode('add')}}><KeyRound/>Add account</Button>}/>
      <CardBody className="space-y-4 text-sm [overflow-wrap:anywhere]">
        {error && <ErrorState message={error} onRetry={reload}/>}
        {!data&&!error&&<Spinner/>}
        {data && <fieldset className="min-w-0 space-y-4" disabled={!!busy}>
          {editing ? <form key={mode} className="space-y-3" ref={editor} onSubmit={e=>{e.preventDefault();void run('save')}}>
            <p className="text-ink-300">{adding ? 'Use a dedicated service account with project viewer access and the read permissions you need.' :
              'Rotate the key for '+account.email+'. Enabled connections will refresh automatically.'}</p>
            <div className="grid gap-3 md:grid-cols-2">
              {adding && <label className="grid gap-2">Service account email
                <Input type="email" name="email" autoComplete="off" required maxLength={160}/></label>}
              <label className="grid gap-2">Private key (PEM)
                <Input type="password" name="private_key" required maxLength={16384} autoComplete="new-password"
                  placeholder="Paste the service account private key"
                  onPaste={e=>{
                    e.preventDefault()
                    e.currentTarget.value=e.clipboardData.getData('text').replace(/\r?\n/g,'\\n')
                  }}/></label>
            </div>
            <p className="text-xs text-ink-300">Only the private_key field is needed. Credentials are encrypted at rest. Keep write identities separate.</p>
            <div className="flex flex-wrap gap-2">
              <Button type="button" variant="secondary" onClick={()=>void run('test')}>Test credential</Button>
              <Button type="submit">{adding?'Verify and save':'Verify and rotate'}</Button>
              {account&&<Button type="button" variant="ghost" onClick={()=>{clear();setMode('')}}>Cancel</Button>}
            </div>
          </form> : <>
            <div className="flex flex-wrap items-end gap-2">
              <label className="grid min-w-0 flex-1 gap-2">Discovery identity
                <Select className="w-full min-w-0" value={account.id} onChange={e=>selectAccount(e.target.value)}>
                  {accounts.map(a=><option key={a.id} value={a.id}>{a.email}</option>)}
                </Select>
              </label>
              <Button variant="secondary" onClick={()=>void run('projects')}><RefreshCw/>Test and discover</Button>
              <Button variant="ghost" onClick={()=>{clear();setMode('rotate')}}><KeyRound/>Rotate key</Button>
              <Button variant="ghost" aria-label="Remove Google account" onClick={()=>{clear();setMode('delete')}}><Trash2/></Button>
            </div>
            <p className="text-xs text-ink-300">Last verified {new Date(account.verified_at).toLocaleString()} · {account.project_count} accessible projects at that time</p>
            {mode==='delete' ? <div className="flex flex-wrap items-center gap-3">
              <span>Remove {account.email} and its stored key?</span>
              <Button variant="danger" onClick={()=>void run('delete')}>Remove account</Button>
              <Button variant="secondary" onClick={()=>setMode('')}>Cancel</Button>
            </div> : projects.length>0 && <>
              <div className="flex flex-wrap items-end gap-3">
                <label className="grid min-w-0 flex-1 gap-2">Project
                  <Select aria-label="Project" className="w-full min-w-0" value={project} onChange={e=>{clear();setProject(e.target.value)}}>
                    <option value="">Select a project</option>
                    {projects.map(p=><option key={p.id} value={p.id}>{p.name} · {p.id}</option>)}
                  </Select>
                </label>
                <Button disabled={!project} onClick={()=>void run('permissions')}><ShieldCheck/>Check IAM access</Button>
              </div>
              {checks && <div className="space-y-3">
                <div className="grid gap-2 md:grid-cols-2">
                  {services.map(([id,label,hint,Icon])=>{
                    const denied=checks.missing[id]
                    return <label key={id} className="flex items-start gap-3 rounded-xl bg-ink-800/70 p-4">
                      <input type="checkbox" className="mt-1 accent-accent" checked={chosen.includes(id)} disabled={!!denied.length}
                        onChange={e=>setChosen(s=>e.target.checked?[...s,id]:s.filter(key=>key!==id))}/>
                      <span className="min-w-0 flex-1 space-y-1">
                        <span className="flex flex-wrap items-center gap-2 font-semibold"><Icon className="size-4 text-accent"/>{label}</span>
                        <span className={'block text-xs '+(denied.length?'text-warn':'text-ink-300')}>{denied.length?'Missing '+denied.join(', '):hint}</span>
                      </span>
                    </label>
                  })}
                </div>
                <p className="text-xs text-ink-300"><Badge tone={checks.missing.console.length?'warn':'ok'}>Console discovery</Badge> {checks.missing.console.length?'Missing '+checks.missing.console.join(', '):'Read permissions granted'} · Project {checks.project_number}</p>
                <div className="flex flex-wrap items-end gap-3">
                  <label className="grid gap-2">Sync interval (minutes)
                    <Input type="number" min={1} max={1440} value={interval||''} onChange={e=>setInterval(+e.target.value)}/>
                  </label>
                  <Button disabled={!chosen.length||!Number.isInteger(interval)||interval<1||interval>1440} onClick={()=>void run('schedule')}>
                    Test and schedule {chosen.length||''} selected
                  </Button>
                </div>
                <p className="text-xs text-ink-300">Selected feeds start or resume at this interval. Unselected feeds keep their existing schedules.</p>
              </div>}
            </>}
          </>}
        </fieldset>}
        {busy&&<p role="status" className="flex items-center gap-2 text-ink-300"><Spinner/>Checking Google Cloud…</p>}
        {notice&&<p role="status" className="text-ok">{notice}</p>}
        {failure&&<p role="alert" className="text-warn">{failure}</p>}
      </CardBody>
    </Card>
  </div>
}
