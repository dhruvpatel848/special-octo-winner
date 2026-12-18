import { FlaskConical, RotateCcw, Settings as SettingsIcon, Sparkles } from 'lucide-react'
import * as React from 'react'
import { ExecBadge, StatusBadge } from '@/components/domain'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardBody, CardHeader } from '@/components/ui/card'
import { Input, Select } from '@/components/ui/input'
import { KV, PageHeader } from '@/components/ui/misc'
import { Switch } from '@/components/ui/switch'
import { api, useApi } from '@/lib/api'
import { useMission } from '@/lib/mission'

export default function Settings() {
  const { data, reload } = useApi('/api/settings', ['settings', 'reset'])
  const { system, reloadSystem } = useMission()
  const [msg, setMsg] = React.useState<string | null>(null)
  const [busy, setBusy] = React.useState(false)
  const s = data?.settings
  const save = async (patch: Record<string, unknown>) => {
    setMsg(null)
    try {
      await api('/api/settings', { method: 'POST', json: patch })
      setMsg('Saved')
      reload()
      reloadSystem()
    } catch (e) {
      setMsg((e as Error).message)
    }
  }
  return (
    <div className="space-y-4">
      <PageHeader title="Settings" subtitle="Runtime configuration persisted in SQLite" icon={<SettingsIcon />} actions={msg && <Badge tone={msg === 'Saved' ? 'ok' : 'crit'}>{msg}</Badge>} />
      <div className="grid gap-4 xl:grid-cols-2">
        <Card>
          <CardHeader title="LLM reasoning" subtitle="Claude via configurable credentials · Ollama · deterministic offline fallback" icon={<Sparkles />} />
          <CardBody className="space-y-3">
            <KV k="Active provider" v={<Badge tone={data?.llm?.active === 'offline' ? 'neutral' : 'violet'}>{data?.llm?.label}</Badge>} />
            <KV k="Claude API key" v={data?.llm?.claude_configured ? <span className="text-ok">configured (ANTHROPIC_API_KEY)</span> : <span className="text-ink-400">not set — add ANTHROPIC_API_KEY to backend/.env</span>} />
            <KV k="Claude model" v={data?.llm?.claude_model} mono />
            <KV k="Ollama" v={data?.llm?.ollama_available ? <span className="text-ok">{data.llm.ollama_model} reachable</span> : 'not reachable'} />
            <label className="flex items-center justify-between gap-3 pt-2 text-[13px]">Provider mode
              <Select value={s?.llm_mode ?? 'auto'} onChange={(e) => save({ llm_mode: e.target.value })} data-testid="llm-mode">
                <option value="auto">auto (Claude → Ollama → offline)</option><option value="claude">claude</option><option value="ollama">ollama</option><option value="offline">offline (deterministic)</option>
              </Select>
            </label>
            <p className="text-xs text-ink-400">LLM output is advisory. Every executed action is chosen by deterministic, policy-checked code; generated agent code is statically validated and sandbox-tested before it can be activated.</p>
          </CardBody>
        </Card>
        <Card>
          <CardHeader title="Autonomy" subtitle="How much the platform does on its own" />
          <CardBody className="space-y-3">
            <label className="flex items-center justify-between gap-3 text-[13px]">
              <span>Autonomous response<span className="block text-xs text-ink-400">The host monitor launches a defense mission by itself when detections correlate</span></span>
              <Switch checked={!!s?.auto_response} onCheckedChange={(v) => save({ auto_response: v })} aria-label="Autonomous response" />
            </label>
            <label className="flex items-center justify-between gap-3 text-[13px]">Mission pacing
              <Select value={String(s?.simulation_speed ?? 1)} onChange={(e) => save({ simulation_speed: Number(e.target.value) })}>
                {[0.5, 1, 2, 4, 8].map((v) => <option key={v} value={v}>{v}×</option>)}
              </Select>
            </label>
            <label className="flex items-center justify-between gap-3 text-[13px]">
              <span>Approval autopilot<span className="block text-xs text-ink-400">Auto-approve pending approvals (including process termination) after a delay; recorded as "demo-autopilot". Leave off to keep a human in the loop.</span></span>
              <Switch checked={!!s?.demo_autopilot} onCheckedChange={(v) => save({ demo_autopilot: v })} aria-label="Demo autopilot" data-testid="autopilot" />
            </label>
            <label className="flex items-center justify-between gap-3 text-[13px]">Autopilot delay (seconds)
              <Input type="number" min={0} max={60} className="w-24" defaultValue={s?.autopilot_delay_s ?? 4} key={s?.autopilot_delay_s} onBlur={(e) => save({ autopilot_delay_s: Number(e.target.value) })} />
            </label>
            <div className="flex items-center justify-between border-t border-ink-750 pt-3 text-[13px]">
              <span>Reset environment<span className="block text-xs text-ink-400">Remove attack-lab artifacts, restore the Operations Portal to its golden baseline, wipe mission history and re-inventory this host</span></span>
              <Button variant="danger" disabled={busy} onClick={async () => { setBusy(true); try { await api('/api/demo/reset?full=true', { method: 'POST' }); setMsg('Environment reset') } finally { setBusy(false) } }}><RotateCcw />{busy ? 'Resetting…' : 'Full reset'}</Button>
            </div>
          </CardBody>
        </Card>
        {system?.mode === 'live' && (
          <Card className="xl:col-span-2">
            <CardHeader title="Live host" subtitle="The machine this platform defends" icon={<FlaskConical />} actions={<ExecBadge value="host" />} />
            <CardBody className="grid gap-x-8 lg:grid-cols-2">
              <div>
                <KV k="Hostname" v={system.host.hostname} mono />
                <KV k="OS" v={system.host.os} />
                <KV k="Primary IP" v={system.host.primary_ip} mono />
                <KV k="Running as" v={system.host.admin ? 'administrator (elevated)' : `${system.host.user} (not elevated: firewall/HKLM actions become recommendations)`} />
              </div>
              <div>
                <KV k="Policy integrity" v={system?.policy_integrity?.ok ? <span className="text-ok">verified · {system.policy_integrity.fingerprint.slice(0, 16)}</span> : <span className="text-crit">violated</span>} />
                {Object.entries(system?.counts ?? {}).map(([k, v]: any) => <KV key={k} k={k.replace(/_/g, ' ')} v={v} />)}
              </div>
            </CardBody>
          </Card>
        )}
        {system?.mode !== 'live' && <Card className="xl:col-span-2">
          <CardHeader title="Sandbox infrastructure" subtitle="Disposable project-owned services · no unrestricted Docker or arbitrary command execution is exposed to agents" icon={<FlaskConical />}
            actions={system?.sandbox && <ExecBadge value={system.sandbox.execution} />} />
          <CardBody className="grid gap-4 lg:grid-cols-[300px_1fr]">
            <div>
              <KV k="Mode" v={system?.sandbox?.mode} />
              <KV k="Policy integrity" v={system?.policy_integrity?.ok ? <span className="text-ok">verified</span> : <span className="text-crit">violated</span>} />
              <KV k="Policies" v={system?.policy_integrity?.policies} />
              {system?.sandbox?.last_error && <KV k="Fallback" v={<span className="text-warn">{system.sandbox.last_error}</span>} />}
              {Object.entries(system?.counts ?? {}).map(([k, v]: any) => <KV key={k} k={k} v={v} />)}
            </div>
            <div className="grid gap-2 md:grid-cols-2">
              {Object.entries(system?.sandbox?.services ?? {}).map(([n, sv]: any) => (
                <div key={n} className="rounded-lg border border-ink-750 bg-ink-900/50 p-3 text-xs">
                  <div className="flex items-center justify-between"><span className="font-mono text-[13px] text-ink-100">{n}</span><StatusBadge value={sv.health === 'ok' ? 'healthy' : sv.health === 'isolated' ? 'isolated' : 'degraded'} /></div>
                  <div className="mt-1 text-ink-400">{sv.label}</div>
                  <div className="mt-1 font-mono text-ink-300">{sv.url} · v{sv.version} · pid {sv.pid ?? '—'}</div>
                </div>
              ))}
            </div>
          </CardBody>
        </Card>}
      </div>
    </div>
  )
}
