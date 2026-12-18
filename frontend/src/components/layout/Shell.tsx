import {
  Bot, Boxes, ChevronDown, ClipboardCheck, FileSearch, FlaskConical, Gauge, LayoutDashboard,
  LifeBuoy, PanelLeftClose, PanelLeftOpen, Pause, Play, Power, RotateCcw, Settings, Share2,
  ShieldAlert, ShieldCheck, Sparkles, Wifi, WifiOff, Workflow, Wrench,
} from 'lucide-react'
import * as React from 'react'
import { NavLink, useLocation, useNavigate } from 'react-router-dom'
import { Button } from '@/components/ui/button'
import { Select } from '@/components/ui/input'
import { StatusBadge } from '@/components/domain'
import { api, useApi } from '@/lib/api'
import { useLive } from '@/lib/live'
import { useIsLive, useMission } from '@/lib/mission'
import { cn, fmtSecs } from '@/lib/utils'

type NavItem = {
  to: string
  label: string
  icon: React.ComponentType<{ className?: string }>
  primary?: boolean
  badgeKey?: 'assets' | 'vulns' | 'alerts' | 'approvals' | 'agents'
}

type NavGroup = {
  id: string
  title: string
  items: NavItem[]
}

const NAV_GROUPS: NavGroup[] = [
  {
    id: 'command',
    title: 'Command Center',
    items: [
      { to: '/', label: 'SOC Overview', icon: LayoutDashboard },
      { to: '/mission', label: 'Mission Control', icon: Workflow, primary: true },
    ],
  },
  {
    id: 'surface',
    title: 'Discovery & Attack CI',
    items: [
      { to: '/assets', label: 'Asset & Cloud CIs', icon: Boxes, badgeKey: 'assets' },
      { to: '/graph', label: 'Attack Path & Graph', icon: Share2 },
    ],
  },
  {
    id: 'defense',
    title: 'Detection & Response',
    items: [
      { to: '/threats', label: 'Threats & Containment', icon: ShieldAlert, badgeKey: 'alerts' },
      { to: '/vulnerabilities', label: 'Vulns & Hardening', icon: Wrench, badgeKey: 'vulns' },
    ],
  },
  {
    id: 'resilience',
    title: 'Recovery & Assurance',
    items: [
      { to: '/recovery', label: 'Cyber Recovery', icon: LifeBuoy },
      { to: '/restart', label: 'Restart Authorization', icon: Power },
      { to: '/assurance', label: 'Independent Assurance', icon: ShieldCheck },
    ],
  },
  {
    id: 'governance',
    title: 'Evolution & Governance',
    items: [
      { to: '/agents', label: 'Agents & Factory', icon: Bot, badgeKey: 'agents' },
      { to: '/approvals', label: 'Approvals & Policy', icon: ClipboardCheck, badgeKey: 'approvals' },
      { to: '/evidence', label: 'Evidence & Audit', icon: FileSearch },
      { to: '/settings', label: 'Settings', icon: Settings },
    ],
  },
]

function Sidebar() {
  const live = useIsLive()
  const { pathname } = useLocation()
  const { mission, system } = useMission()
  const { data: pendingList } = useApi<any[]>('/api/approvals?status=pending', ['approval', 'reset', 'mission'], 800)
  const { data: overview } = useApi<any>('/api/overview', ['asset', 'evidence', 'registry', 'reset', 'mission'], 1500)

  const [rail, setRail] = React.useState(false)
  const [collapsedGroups, setCollapsedGroups] = React.useState<Record<string, boolean>>({})

  const pending = pendingList?.length ?? 0
  const assetCount = overview?.assets?.known ?? system?.counts?.assets ?? 0
  const openVulns = overview?.vulnerabilities?.open ?? 0
  const openAlerts = (overview?.alerts?.new ?? 0) + (overview?.alerts?.correlated ?? 0)
  const activeAgents = (overview?.agents?.active ?? 0)
  const missionRunning = mission && ['running', 'awaiting_approval', 'paused'].includes(mission.status)

  const toggleGroup = (id: string) => {
    setCollapsedGroups((prev) => ({ ...prev, [id]: !prev[id] }))
  }

  const renderBadge = (item: NavItem) => {
    if (rail) return null
    if (item.primary) {
      return (
        <span
          className={cn(
            'rounded px-1.5 py-0.5 text-[9px] font-bold uppercase tracking-wider',
            missionRunning ? 'bg-ok/20 text-ok animate-pulse' : 'bg-accent/15 text-accent',
          )}
        >
          {missionRunning ? 'Active' : 'Live'}
        </span>
      )
    }
    if (item.badgeKey === 'approvals' && pending > 0) {
      return <span className="grid min-w-4 place-items-center rounded-full bg-warn px-1.5 text-[10px] font-bold text-ink-950">{pending}</span>
    }
    if (item.badgeKey === 'alerts' && openAlerts > 0) {
      return <span className="rounded-full bg-crit/20 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-crit">{openAlerts}</span>
    }
    if (item.badgeKey === 'vulns' && openVulns > 0) {
      return <span className="rounded-full bg-high/15 px-1.5 py-0.5 font-mono text-[10px] font-medium text-high">{openVulns}</span>
    }
    if (item.badgeKey === 'assets' && assetCount > 0) {
      return <span className="font-mono text-[10.5px] text-ink-400">{assetCount}</span>
    }
    if (item.badgeKey === 'agents' && activeAgents > 0) {
      return <span className="font-mono text-[10.5px] text-violet">{activeAgents}</span>
    }
    return null
  }

  return (
    <aside
      className={cn(
        'flex shrink-0 flex-col border-r border-ink-800/90 bg-[#0d101b] transition-[width] duration-200',
        rail ? 'w-16' : 'w-64',
      )}
    >
      {/* Brand Header */}
      <div className={cn('flex items-center border-b border-ink-800/80 py-3.5', rail ? 'justify-center px-2' : 'justify-between px-4')}>
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="relative grid size-8 shrink-0 place-items-center rounded-lg border border-accent/35 bg-accent/15 shadow-[0_0_16px_rgba(139,92,246,0.22)]">
            <ShieldCheck className="size-4.5 text-accent" />
            <span className="absolute -right-0.5 -top-0.5 size-2 rounded-full bg-ok shadow-[0_0_8px_#34d399]" />
          </div>
          {!rail && (
            <div className="leading-tight min-w-0">
              <div className="text-[13.5px] font-bold tracking-wide text-ink-100">AEGIS</div>
              <div className="truncate text-[9.5px] font-medium uppercase tracking-[0.16em] text-ink-400">Autonomous SOC</div>
            </div>
          )}
        </div>
        {!rail && (
          <button
            type="button"
            onClick={() => setRail(true)}
            title="Collapse sidebar"
            className="cursor-pointer rounded-md p-1 text-ink-400 hover:bg-ink-800 hover:text-ink-100"
          >
            <PanelLeftClose className="size-4" />
          </button>
        )}
      </div>

      {rail && (
        <button
          type="button"
          onClick={() => setRail(false)}
          title="Expand sidebar"
          className="mx-auto mt-2 cursor-pointer rounded-md p-1.5 text-ink-400 hover:bg-ink-800 hover:text-ink-100"
        >
          <PanelLeftOpen className="size-4" />
        </button>
      )}

      {/* Categorized Navigation */}
      <nav className="flex-1 space-y-3.5 overflow-y-auto px-2.5 py-3" aria-label="Main">
        {NAV_GROUPS.map((group) => {
          const hasActiveRoute = group.items.some((i) => (i.to === '/' ? pathname === '/' : pathname.startsWith(i.to)))
          const isCollapsed = !rail && !!collapsedGroups[group.id] && !hasActiveRoute
          return (
            <div key={group.id} className="space-y-1">
              {!rail ? (
                <button
                  type="button"
                  onClick={() => toggleGroup(group.id)}
                  className="flex w-full cursor-pointer items-center justify-between px-2 py-0.5 text-[10px] font-bold uppercase tracking-[0.12em] text-ink-400 hover:text-ink-200"
                >
                  <span>{group.title}</span>
                  <ChevronDown className={cn('size-3 text-ink-500 transition-transform', isCollapsed && '-rotate-90')} />
                </button>
              ) : (
                <div className="mx-2 border-t border-ink-800/80 pt-1" title={group.title} />
              )}

              {!isCollapsed && (
                <div className="space-y-0.5">
                  {group.items.map((n) => (
                    <NavLink
                      key={n.to}
                      to={n.to}
                      end={n.to === '/'}
                      title={rail ? `${group.title} · ${n.label}` : undefined}
                      className={({ isActive }) =>
                        cn(
                          'group relative flex items-center gap-2.5 rounded-lg py-[7px] text-[12.5px] font-medium transition-all',
                          rail ? 'justify-center px-0' : 'px-2.5',
                          isActive
                            ? 'bg-accent/15 text-ink-100 shadow-[inset_2.5px_0_0_0_#8b5cf6] border border-accent/25'
                            : 'text-ink-300 hover:bg-ink-800/70 hover:text-ink-100 border border-transparent',
                        )
                      }
                    >
                      {({ isActive }) => (
                        <>
                          <n.icon className={cn('size-4 shrink-0 transition-colors', isActive ? 'text-accent' : 'text-ink-400 group-hover:text-ink-200')} />
                          {!rail && <span className="flex-1 truncate">{n.label}</span>}
                          {renderBadge(n)}
                          {rail && n.badgeKey === 'approvals' && pending > 0 && (
                            <span className="absolute right-1.5 top-1 size-2 rounded-full bg-warn" />
                          )}
                        </>
                      )}
                    </NavLink>
                  ))}
                </div>
              )}
            </div>
          )
        })}
      </nav>

      {/* Footer Status Card */}
      {!rail && (
        <div className="border-t border-ink-800/90 bg-ink-950/60 px-3.5 py-3 text-[10.5px] leading-relaxed text-ink-400">
          {live ? (
            <div className="space-y-1">
              <div className="flex items-center justify-between">
                <span className="flex items-center gap-1.5 font-semibold text-ink-200">
                  <span className="size-1.5 rounded-full bg-ok" />Live Guard Active
                </span>
                <span className="font-mono text-[10px] text-accent">Policy-Gated</span>
              </div>
              <div className="truncate text-[10px] text-ink-500">
                Host: <span className="font-mono text-ink-300">{system?.host?.hostname}</span>
              </div>
            </div>
          ) : (
            'Synthetic enterprise · disposable sandbox.'
          )}
        </div>
      )}
    </aside>
  )
}

function useElapsed(start?: string, end?: string | null, running?: boolean) {
  const [now, setNow] = React.useState(Date.now())
  React.useEffect(() => {
    if (!running) return
    const t = window.setInterval(() => setNow(Date.now()), 500)
    return () => window.clearInterval(t)
  }, [running])
  if (!start) return 0
  const s = new Date(start).getTime()
  const e = end ? new Date(end).getTime() : now
  return Math.max(0, (e - s) / 1000)
}

export function MissionControls({ compact }: { compact?: boolean }) {
  const { mission, system, reload } = useMission()
  const live = useIsLive()
  const nav = useNavigate()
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
      {!compact && !live && (
        <Select aria-label="Scenario" value={scenario} onChange={(e) => setScenario(e.target.value)} className="max-w-[220px]">
          {Object.entries(scenarios).map(([k, v]: any) => <option key={k} value={k}>{v.title}</option>)}
        </Select>
      )}
      <Button data-testid="start-demo" disabled={!!busy} onClick={() => run('start', async () => {
        await api('/api/missions', { method: 'POST', json: { scenario, speed } })
        nav('/mission')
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

function TopBar() {
  const { mission, system } = useMission()
  const connected = useLive((s) => s.connected)
  const elapsed = useElapsed(mission?.started_at, mission?.ended_at, mission?.status === 'running' || mission?.status === 'awaiting_approval' || mission?.status === 'paused')
  const llm = system?.llm
  return (
    <header className="flex flex-wrap items-center justify-between gap-3 border-b border-ink-800 bg-ink-900/70 px-5 py-2.5 backdrop-blur">
      <div className="flex min-w-0 items-center gap-3">
        {mission ? (
          <>
            <span className="font-mono text-xs text-ink-400">{mission.id}</span>
            <StatusBadge value={mission.status} />
            <span className="hidden text-xs text-ink-400 lg:inline">{mission.summary?.trigger?.source === 'monitor' ? 'Autonomous response' : system?.scenarios?.[mission.scenario]?.title}</span>
            <span className="text-xs tabular-nums text-ink-300" title="Actual wall-clock execution time">⏱ {fmtSecs(elapsed)} actual</span>
          </>
        ) : <span className="text-xs text-ink-400">No mission yet — the host monitor is watching this machine</span>}
      </div>
      <div className="flex flex-wrap items-center gap-3">
        <MissionControls />
        <div className="flex items-center gap-1.5 border-l border-ink-700 pl-3">
          <span className={cn('inline-flex items-center gap-1 rounded-md border px-1.5 py-0.5 text-[11px]', llm?.active === 'offline' ? 'border-ink-600 text-ink-300' : 'border-violet/40 text-violet')} title={llm?.label}>
            <Sparkles className="size-3" />{llm?.active === 'offline' ? 'Offline reasoner' : llm?.label ?? '…'}
          </span>
          <span className="inline-flex items-center gap-1 rounded-md border border-ok/30 px-1.5 py-0.5 text-[11px] text-ok" title={system?.mode === 'live' ? 'Agents operate on this machine' : 'Sandbox execution mode'}>
            <FlaskConical className="size-3" />{system?.mode === 'live' ? `Live host · ${system?.host?.hostname}` : system?.sandbox?.mode === 'local' ? 'Local sandbox' : system?.sandbox?.mode ?? '…'}
          </span>
          <span className={cn('inline-flex items-center gap-1 text-[11px]', connected ? 'text-ok' : 'text-crit')} title="Live event stream">
            {connected ? <Wifi className="size-3.5" /> : <WifiOff className="size-3.5" />}
          </span>
        </div>
      </div>
    </header>
  )
}

export function Shell({ children }: { children: React.ReactNode }) {
  return (
    <div className="flex h-full">
      <Sidebar />
      <div className="flex min-w-0 flex-1 flex-col">
        <TopBar />
        <main className="bg-grid flex-1 overflow-y-auto px-6 py-5">{children}</main>
      </div>
    </div>
  )
}
