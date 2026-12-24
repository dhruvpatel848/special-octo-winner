import { usePermissions } from '@/lib/session'
import { ClipboardCheck, Lock, Scale, ShieldCheck } from 'lucide-react'
import * as React from 'react'
import { ApprovalCard } from '@/components/mission/Widgets'
import { JsonView } from '@/components/domain'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardBody, CardHeader } from '@/components/ui/card'
import { Input, Select } from '@/components/ui/input'
import { Empty, PageHeader } from '@/components/ui/misc'
import { Switch } from '@/components/ui/switch'
import { api, useApi, type Approval } from '@/lib/api'
import { cn } from '@/lib/utils'

export default function Approvals() {
  const {admin,operate}=usePermissions()
  const { data: approvals } = useApi<Approval[]>('/api/approvals', ['approval', 'reset', 'mission'], 200)
  const { data: pol, reload } = useApi('/api/policies', ['reset'])
  const pending = (approvals ?? []).filter((a) => a.status === 'pending')
  const history = (approvals ?? []).filter((a) => a.status !== 'pending')
  const [err, setErr] = React.useState<string | null>(null)
  return (
    <div className="space-y-4">
      <PageHeader title="Approval & Policy Center" subtitle="Review proposed changes and policy decisions. Asset fix approvals never trigger execution." icon={<ClipboardCheck />} />
      <div className="grid gap-4 xl:grid-cols-2">
        <div className="space-y-4">
          <Card>
            <CardHeader title="Pending approvals" subtitle="Requests awaiting review" icon={<ClipboardCheck />} actions={<Badge tone={pending.length ? 'warn' : 'neutral'}>{pending.length}</Badge>} />
            <CardBody className="space-y-3">
              {pending.map((a) => <ApprovalCard key={a.id} a={a} />)}
              {!pending.length && <Empty title="No pending approvals" hint="Asset fix requests appear here for independent review." />}
            </CardBody>
          </Card>
          <Card>
            <CardHeader title="Decision history" />
            <CardBody className="space-y-2">
              {history.slice(0, 30).map((a) => <ApprovalCard key={a.id} a={a} compact />)}
              {!history.length && <p className="text-sm text-ink-400">No decisions yet.</p>}
            </CardBody>
          </Card>
        </div>
        <div className="space-y-4">
          <Card>
            <CardHeader title="Safety policies" subtitle={pol ? `fingerprint ${pol.integrity.fingerprint.slice(0, 16)}… · integrity ${pol.integrity.ok ? 'OK' : 'VIOLATED'}` : ''} icon={<ShieldCheck />}
              actions={pol && <Badge tone={pol.integrity.ok ? 'ok' : 'crit'}>{pol.integrity.ok ? 'integrity verified' : 'tampered'}</Badge>} />
            <CardBody className="space-y-2">
              {err && <p className="text-xs text-crit">{err}</p>}
              {(pol?.policies ?? []).map((p: any) => (
                <div key={p.id} className="rounded-lg border border-ink-750 bg-ink-900/50 p-3">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-xs text-accent">{p.id}</span><span className="text-[13px] font-medium text-ink-100">{p.name}</span>
                    <span className="ml-auto flex items-center gap-2">
                      {p.locked && <Lock className="size-3.5 text-ink-400" aria-label="locked" />}
                      <Switch disabled={!admin || p.locked} checked={p.enabled} aria-label={`Toggle ${p.id}`} onCheckedChange={async (v) => {
                        setErr(null)
                        try { await api(`/api/policies/${p.id}`, { method: 'POST', json: { enabled: v } }) } catch (e) { setErr((e as Error).message) }
                        reload()
                      }} />
                    </span>
                  </div>
                  <p className="mt-1 text-xs text-ink-400">{p.description}</p>
                  <div className="mt-1.5 flex gap-1"><Badge>{p.category}</Badge>{p.mandatory && <Badge tone="warn">mandatory</Badge>}{p.locked && <Badge tone="neutral">locked</Badge>}</div>
                </div>
              ))}
            </CardBody>
          </Card>
          {operate && <PolicySimulator />}
        </div>
      </div>
    </div>
  )
}

function PolicySimulator() {
  const { data: assets } = useApi<any[]>('/api/assets?include_unknown=true', ['reset'])
  const [type, setType] = React.useState('isolate')
  const [asset, setAsset] = React.useState('')
  const [conf, setConf] = React.useState(0.9)
  const [sources, setSources] = React.useState(2)
  const [perms, setPerms] = React.useState('read:telemetry')
  const [res, setRes] = React.useState<any>(null)
  const target=asset||assets?.[0]?.id
  const svcOf = (id: string) => assets?.find((a) => a.id === id)?.sandbox_service ?? null
  const run = async () => {
    setRes(await api('/api/policies/evaluate', { method: 'POST', json: { type, asset_id: type === 'activate_agent' || type === 'modify_policy' ? null : target, service: svcOf(target), confidence: conf, sources, permissions: perms.split(',').map((s) => s.trim()).filter(Boolean) } }))
  }
  const tone = res?.decision === 'allow' ? 'border-ok/40 text-ok' : res?.decision === 'deny' ? 'border-crit/40 text-crit' : 'border-warn/40 text-warn'
  return (
    <Card>
      <CardHeader title="Policy evaluation" subtitle="Evaluate a hypothetical action against the live deterministic policy engine" icon={<Scale />} />
      <CardBody className="space-y-3">
        <div className="grid grid-cols-2 gap-2">
          <label className="text-xs text-ink-400">Action<Select className="mt-1 w-full" value={type} onChange={(e) => setType(e.target.value)} data-testid="sim-action">
            {['isolate', 'shutdown', 'restart', 'revoke_sessions', 'activate_agent', 'modify_policy'].map((t) => <option key={t}>{t}</option>)}</Select></label>
          <label className="text-xs text-ink-400">Target asset<Select className="mt-1 w-full" value={target ?? ""} onChange={(e) => setAsset(e.target.value)} data-testid="sim-asset">
            {(assets ?? []).map((a) => <option key={a.id} value={a.id}>{a.id}</option>)}</Select></label>
          <label className="text-xs text-ink-400">Evidence confidence<Input type="number" step="0.05" min="0" max="1" className="mt-1" value={conf} onChange={(e) => setConf(Number(e.target.value))} /></label>
          <label className="text-xs text-ink-400">Independent sources<Input type="number" min="0" max="10" className="mt-1" value={sources} onChange={(e) => setSources(Number(e.target.value))} /></label>
          {type === 'activate_agent' && <label className="col-span-2 text-xs text-ink-400">Requested permissions (comma-separated)<Input className="mt-1" value={perms} onChange={(e) => setPerms(e.target.value)} /></label>}
        </div>
        <Button disabled={!target} onClick={run} data-testid="sim-evaluate">Evaluate</Button>
        {res && (
          <div className={cn('rounded-lg border p-3', tone)} data-testid="sim-result">
            <div className="text-sm font-semibold uppercase tracking-wide">{res.decision.replace('_', ' ')}</div>
            <div className="mt-1 text-xs text-ink-300">{res.reasons.join('; ') || 'No policy restrictions apply.'}</div>
            <div className="mt-1 flex gap-1">{res.policies.map((p: string) => <Badge key={p}>{p}</Badge>)}<Badge tone="neutral">execution: {res.execution}</Badge></div>
            <details className="mt-2"><summary className="cursor-pointer text-xs text-ink-400">Raw</summary><JsonView data={res} maxHeight="max-h-40" /></details>
          </div>
        )}
      </CardBody>
    </Card>
  )
}
