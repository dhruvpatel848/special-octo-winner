import {ResourceAccess} from './ResourceAccess'
import { DirectorySync } from './DirectorySync'
import { SingleSignOn } from './SingleSignOn'
import { MailSettings } from './MailSettings'
import { Connections } from './Connections'
import { Users } from './Users'
import { Cloud, KeyRound, Server, ShieldCheck, Sparkles } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardBody, CardHeader } from '@/components/ui/card'
import { Input, Select } from '@/components/ui/input'
import { ErrorState, KV, PageHeader, Spinner } from '@/components/ui/misc'
import { api, useApi } from '@/lib/api'
import { useMission } from '@/lib/mission'
import { useSession } from '@/lib/session'

type Provider = 'claude' | 'ollama' | 'offline'
interface Profile {
  revision: number
  provider: Provider | null
  model: string
  has_key: boolean
  checked_at?: string
}
const endpoint = '/api/integrations/llm'

function ProviderForm({ initial, onSave }: { initial: Profile; onSave: () => void }) {
  const [provider, choose] = useState<Provider>(initial.provider ?? 'offline')
  const [model, edit] = useState(initial.model)
  const [credential, enter] = useState('')
  const [busy, setBusy] = useState('')
  const [message, notify] = useState('')
  const [error, fail] = useState('')
  const health = useApi<Profile>(initial.provider && initial.provider !== 'offline' ? endpoint + '/health' : null)
  const { reload } = health
  useEffect(() => {
    const timer = setInterval(() => { if (!document.hidden) void reload() }, 60000)
    return () => clearInterval(timer)
  }, [reload])
  function changed() { notify(''); fail('') }
  async function run(action: 'test' | 'activate') {
    changed()
    setBusy(action)
    try {
      await api(endpoint + '/' + action, {
        method: 'POST', json: { provider, model: model.trim(), credential, revision: initial.revision },
      })
      if (action === 'activate') {
        enter('')
        notify('Saved. New requests use this configuration.')
        onSave()
      } else notify('Model access verified. Activate to save the configuration.')
    } catch (e) { fail((e as Error).message) }
    finally { setBusy('') }
  }
  const canReuse = initial.provider === 'claude' && initial.has_key
  const invalid = provider !== 'offline' && (!model.trim() || (provider === 'claude' && !canReuse && !credential))
  return <div className="space-y-4">
    {health.error ? <ErrorState message={health.error} onRetry={reload}/> :
      health.data?.checked_at && <p className="text-xs text-ok">Active model access verified at {new Date(health.data.checked_at).toLocaleTimeString()}</p>}
    {health.data && health.data.revision !== initial.revision && <Button variant="secondary" onClick={onSave}>Load newer configuration</Button>}
    <fieldset disabled={!!busy} className="grid gap-4 text-sm">
      <label className="grid gap-2">Reasoning provider
        <Select value={provider} onChange={e => {
          const next = e.target.value as Provider
          choose(next); edit(next === initial.provider ? initial.model : ''); enter(''); changed()
        }}>
          <option value="offline">Offline reasoning</option>
          <option value="claude">Anthropic Claude</option>
          <option value="ollama">Ollama</option>
        </Select>
      </label>
      {provider !== 'offline' && <label className="grid gap-2">Model identifier
        <Input value={model} maxLength={128} onChange={e => { edit(e.target.value); changed() }} />
      </label>}
      {provider === 'claude' && <label className="grid gap-2">Anthropic API key
        <Input type="password" autoComplete="new-password" maxLength={512} value={credential}
          placeholder={canReuse ? 'Leave blank to keep the saved key' : 'Enter your key'}
          onChange={e => { enter(e.target.value); changed() }} />
      </label>}
      <p className="text-xs leading-relaxed text-ink-300">{provider === 'claude'
        ? 'After activation, advisory requests can send mission context to Anthropic. Access checks use only the key and model identifier.'
        : provider === 'ollama' ? 'Use a model installed on the Ollama server configured by your deployment. Activating removes the saved Claude key.'
          : 'Activating offline reasoning removes the saved provider credential and stops new external model requests.'}</p>
      <div className="flex flex-wrap gap-2">
        {provider !== 'offline' && <Button variant="secondary" disabled={!!invalid} onClick={() => run('test')}>{busy === 'test' ? 'Checking…' : 'Test connection'}</Button>}
        <Button disabled={!!invalid || (provider === 'offline' && initial.provider === 'offline')} onClick={() => run('activate')}>
          {busy === 'activate' ? 'Saving…' : provider === 'offline' ? 'Use offline reasoning' : 'Verify & activate'}
        </Button>
      </div>
    </fieldset>
    {message && <p role="status" className="text-sm text-ok">{message}</p>}
    {error && <ErrorState message={error} onRetry={error.includes('Reload') ? onSave : undefined}/>}
  </div>
}

export default function Settings() {
  const { passwords, role, authenticated, signIn, principal, production } = useSession()
  const { system, reloadSystem } = useMission()
  const { data, error, reload } = useApi('/api/settings', ['settings', 'reset'])
  const profile = useApi<Profile>(role === 'admin' ? endpoint : null)
  const cloud = useApi('/api/discovery/gcp', ['asset', 'settings'])
  const refresh = () => { void reload(); void profile.reload(); reloadSystem() }
  return <div className="space-y-4">
    <PageHeader title="Settings & integrations" subtitle="Manage reasoning, access and connected infrastructure." />
    {error && <ErrorState message={error} onRetry={reload}/>}
    {production && role==='admin' && <>
      <nav aria-label="Settings sections" className="flex flex-wrap gap-2 text-sm">
        {['Access',...(principal?.startsWith('oidc:')?[]:['Resources','SSO','Directory']),'Email','Connections','Providers'].filter(x=>passwords||x!=='Email').map(x=>
          <button key={x} className="rounded-xl bg-ink-800 px-4 py-2 hover:text-accent" onClick={()=>document.getElementById('settings-'+x)?.scrollIntoView({block:'start'})}>{x}</button>)}
      </nav>
      <div id="settings-Access"><Users/></div>
      {!principal?.startsWith('oidc:') && <><div id="settings-Resources"><ResourceAccess/></div><div id="settings-SSO"><SingleSignOn/></div><div id="settings-Directory"><DirectorySync/></div></>}
      {passwords&&<div id="settings-Email"><MailSettings/></div>}
      <div id="settings-Connections"><Connections/></div>
    </>}
    <div id="settings-Providers" className="grid gap-4 xl:grid-cols-2">
      <Card>
        <CardHeader icon={<Sparkles/>} title="Reasoning" subtitle="Provider output is advisory." />
        <CardBody className="space-y-4">
          <KV k="Current provider" v={data?.llm?.label ?? 'Unavailable'}/>
          {role !== 'admin' ? <div className="space-y-3">
            <p className="text-sm text-ink-300">Only administrators can manage provider credentials.</p>
            {!authenticated && <Button onClick={signIn}>Sign in</Button>}
          </div> : profile.error ? <ErrorState message={profile.error} onRetry={profile.reload}/> :
            profile.data ? <ProviderForm initial={profile.data} key={profile.data.revision} onSave={refresh}/> : <Spinner/>}
        </CardBody>
      </Card>
      <div className="grid content-start gap-4">
        <Card>
          <CardHeader title="Workspace access" icon={<KeyRound/>}/>
          <CardBody>
            <KV k="Principal" v={principal ?? 'Unauthenticated'}/>
            <KV k="Role" v={role ?? 'No assigned role'}/>
            <KV k="Source" v={system?.mode ?? 'Unavailable'}/>
            <KV k="Host writes" v={data ? (data.legacy_host_writes ? 'Enabled' : 'Disabled') : 'Unavailable'}/>
          </CardBody>
        </Card>
        <Card>
          <CardHeader title="Policy integrity" icon={<ShieldCheck/>} actions={<Button variant="secondary" asChild><Link to="/approvals">Review policies</Link></Button>}/>
          <CardBody>
            <KV k="Integrity check" v={system?.policy_integrity ? <Badge tone={system.policy_integrity.ok ? 'ok' : 'crit'}>{system.policy_integrity.ok ? 'Verified' : 'Failed'}</Badge> : 'Unavailable'}/>
            <KV k="Fingerprint" v={system?.policy_integrity?.fingerprint} mono/>
          </CardBody>
        </Card>
        <Card>
          <CardHeader title="Google Cloud discovery" icon={<Cloud/>}/>
          <CardBody>{cloud.error ? <ErrorState message={cloud.error} onRetry={cloud.reload}/> : !cloud.data ? <Spinner/> : <>
            <KV k="Discovery" v={cloud.data.enabled ? 'Enabled' : 'Disabled'}/>
            <KV k="Identity" v={cloud.data.principal ?? cloud.data.service_account ?? 'Unconfigured'}/>
            <KV k="Projects" v={cloud.data.projects?.join(', ') || 'None discovered'}/>
            {cloud.data.last_error && <p role="alert" className="text-sm text-warn">{cloud.data.last_error}</p>}
          </>}</CardBody>
        </Card>
      </div>
    </div>

    {system?.host && <Card>
      <CardHeader title="Monitored host" icon={<Server/>}/>
      <CardBody className="grid gap-x-8 lg:grid-cols-2">
        <KV k="Hostname" v={system.host.hostname} mono/>
        <KV k="OS" v={system.host.os}/>
        <KV k="Primary IP" v={system.host.primary_ip} mono/>
        <KV k="Account" v={system.host.user}/>
      </CardBody>
    </Card>}
  </div>
}
