import { Updates } from './Updates'
import { Enforcement } from './Enforcement'
import { GcpAccounts } from './GcpAccounts'
import {ResourceAccess} from './ResourceAccess'
import { DirectorySync } from './DirectorySync'
import { SingleSignOn } from './SingleSignOn'
import { MailSettings } from './MailSettings'
import { Connections } from './Connections'
import { Users } from './Users'
import { KeyRound, Server, ShieldCheck, Sparkles } from 'lucide-react'
import { Link } from 'react-router-dom'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardBody, CardHeader } from '@/components/ui/card'
import { ErrorState, KV, PageHeader, Spinner } from '@/components/ui/misc'
import { useApi } from '@/lib/api'
import { useMission } from '@/lib/mission'
import { useSession } from '@/lib/session'

import { ProviderForm, endpoint, type Profile } from './LLMGateway'

export default function Settings() {
  const { passwords, role, authenticated, signIn, principal, production, scope } = useSession()
  const { system, reloadSystem } = useMission()
  const { data, error, reload } = useApi('/api/settings', ['settings', 'reset'])
  const profile = useApi<Profile>(role === 'admin' ? endpoint : null)
  const local=production&&(role!=="admin"||!principal?.startsWith('oidc:'))
  const refresh = () => { void reload(); void profile.reload(); reloadSystem() }
  return <div className="space-y-4">
    <PageHeader title="Settings & integrations" subtitle="Manage reasoning, access and connected infrastructure." />
    {error && <ErrorState message={error} onRetry={reload}/>}
    {production && role==='admin' && <>
      <nav aria-label="Settings sections" className="flex flex-wrap gap-2 text-sm">
        {['Access',...(principal?.startsWith('oidc:')?[]:['Resources','SSO','Directory']),'Email','Connections','Google Cloud','Providers',...(local?['Enforcement']:[]),...(local&&!scope?['Updates']:[])].filter(x=>passwords||x!=='Email').map(x=>
          <button key={x} className="rounded-xl bg-ink-800 px-4 py-2 hover:text-accent" onClick={()=>document.getElementById('settings-'+x)?.scrollIntoView({block:'start'})}>{x==='Connections'?'Marketplace':x}</button>)}
      </nav>
      <div id="settings-Access"><Users/></div>
      {!principal?.startsWith('oidc:') && <><div id="settings-Resources"><ResourceAccess/></div><div id="settings-SSO"><SingleSignOn/></div><div id="settings-Directory"><DirectorySync/></div></>}
      {passwords&&<div id="settings-Email"><MailSettings/></div>}
      <div id="settings-Google Cloud"><GcpAccounts/></div>
      <div id="settings-Connections"><Connections/></div>
      {local&&!scope&&<div id="settings-Updates" className="scroll-mt-6"><Updates/></div>}
    </>}
    {local && ['operator','approver','admin'].includes(role??'') && <div id="settings-Enforcement"><Enforcement/></div>}
    <div id="settings-Providers"  className="grid gap-4 xl:grid-cols-2">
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
