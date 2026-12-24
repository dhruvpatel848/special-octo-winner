import { Gauge, Pause, Play, RotateCcw } from 'lucide-react'
import * as React from 'react'
import { Button } from '@/components/ui/button'
import { Select } from '@/components/ui/input'
import { api } from '@/lib/api'
import { useIsLive, useMission } from '@/lib/mission'

export function MissionControls() {
  const { mission, system, reload } = useMission()
  const live = useIsLive()
  const [picked, setScenario] = React.useState('success')
  const scenario = live ? 'live_response' : picked
  const [speed, setSpeed] = React.useState<number>(1)
  const [busy, setBusy] = React.useState<string | null>(null)
  const [err, setErr] = React.useState<string | null>(null)
  const scenarios = system?.scenarios ?? {}
  const active = mission && ['running', 'paused', 'awaiting_approval', 'interrupted'].includes(mission.status)

  React.useEffect(() => {
    if (mission?.speed) setSpeed(mission.speed)
  }, [mission?.id, mission?.speed])

  if (!system) return <p className="text-sm text-ink-400">Loading mission controls…</p>
  if (live && !system.legacy_host_writes) {
    return <p className="text-sm text-ink-400">Local host execution is disabled by policy.</p>
  }

  const run = async (label: string, fn: () => Promise<any>) => {
    setBusy(label)
    setErr(null)
    try {
      await fn()
      reload()
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setBusy(null)
    }
  }

  return (
    <div className="flex flex-wrap items-center gap-2">
      {!live && (
        <Select aria-label="Scenario" value={scenario} onChange={(e) => setScenario(e.target.value)} className="max-w-[220px]">
          {Object.entries(scenarios).map(([k, v]: any) => <option key={k} value={k}>{v.title}</option>)}
        </Select>
      )}
      <Button data-testid="start-demo" disabled={!!busy} onClick={() => run('start', async () => {
        await api('/api/missions', { method: 'POST', json: { scenario, speed } })
      })}>
        <Play />{busy === 'start' ? 'Starting…' : live ? 'Run defense sweep' : 'Start Demo'}
      </Button>
      {mission?.status === 'paused' || mission?.status === 'interrupted' ? (
        <Button variant="secondary" data-testid="resume" disabled={!!busy} onClick={() => run('resume', () => api(`/api/missions/${mission.id}/resume`, { method: 'POST' }))}><Play />Resume</Button>
      ) : (
        <Button variant="secondary" data-testid="pause" disabled={!!busy || mission?.status !== 'running'} onClick={() => run('pause', () => api(`/api/missions/${mission!.id}/pause`, { method: 'POST' }))}><Pause />Pause</Button>
      )}
      <Button variant="ghost" data-testid="reset" disabled={!!busy} onClick={() => run('reset', () => api('/api/demo/reset?full=true', { method: 'POST' }))}>
        <RotateCcw />{busy === 'reset' ? 'Resetting…' : live ? 'Reset environment' : 'Reset'}
      </Button>
      <label className="flex items-center gap-1.5 text-xs text-ink-400">
        <Gauge className="size-3.5" />
        <Select aria-label="Simulation speed" value={String(speed)} data-testid="speed" onChange={(e) => {
          const v = Number(e.target.value)
          setSpeed(v)
          if (active) run('speed', () => api(`/api/missions/${mission!.id}/speed`, { method: 'POST', json: { speed: v } }))
        }}>
          {[0.5, 1, 2, 4, 8].map((s) => <option key={s} value={s}>{s}×</option>)}
        </Select>
      </label>
      {err && <span className="text-xs text-crit">{err}</span>}
    </div>
  )
}
