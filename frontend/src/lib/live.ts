/** Live event store fed by the backend WebSocket (/ws). */
import { useSyncExternalStore } from 'react'

export type Topic =
  | 'audit' | 'evidence' | 'tool' | 'mission' | 'asset' | 'service' | 'graph' | 'clock' | 'approval'
  | 'registry' | 'factory' | 'reset' | 'settings' | 'hello' | 'metrics' | 'emulation' | 'detection' | 'alert'

export interface MetricSample {
  t: number; cpu: number; mem: number; procs: number; established: number; listening: number; syn_sent: number
  rx_kbps: number; tx_kbps: number; disk_r_kbps: number; disk_w_kbps: number
}

export interface ToolCall {
  id: string; mission_id: string; stage: string; agent: string; tool: string; status: 'running' | 'ok' | 'error'
  execution: string; args?: Record<string, any>; result?: any; duration_ms?: number; error?: string; ts: string
}

export interface LiveState {
  connected: boolean
  versions: Record<string, number>
  audit: any[]
  tools: ToolCall[]
  stages: Record<string, { status: string; agent?: string; ts: string }>
  missionId: string | null
  clock: { sim_minute: number; phase: string; actual_elapsed_s: number } | null
  factory: any[]
  graphOps: any[]
  lastAsset: Record<string, any>
  metrics: MetricSample[]
  emulation: any[]
}

const initial = (): LiveState => ({
  connected: false, versions: {}, audit: [], tools: [], stages: {}, missionId: null, clock: null, factory: [], graphOps: [], lastAsset: {},
  metrics: [], emulation: [],
})

let state: LiveState = initial()
const listeners = new Set<() => void>()
const emit = () => listeners.forEach((l) => l())

function update(fn: (s: LiveState) => Partial<LiveState>) {
  state = { ...state, ...fn(state) }
  emit()
}

function bump(s: LiveState, topic: string) {
  return { ...s.versions, [topic]: (s.versions[topic] ?? 0) + 1 }
}

export function resetMissionView(missionId: string | null) {
  update(() => ({ audit: [], tools: [], stages: {}, clock: null, factory: [], graphOps: [], missionId }))
}

export function hydrateMission(missionId: string, events: any[]) {
  const stages: LiveState['stages'] = {}
  for (const e of events) {
    if (e.kind === 'stage' && e.stage) {
      const m = /Stage (started|completed|blocked)/.exec(e.message)
      if (m) stages[e.stage] = { status: m[1] === 'started' ? 'running' : m[1], agent: e.agent, ts: e.ts }
    }
  }
  const tools: ToolCall[] = events.filter((e) => e.kind === 'tool' && e.data?.tool).map((e) => ({
    id: `h-${e.id}`, mission_id: missionId, stage: e.stage, agent: e.agent, tool: e.data.tool,
    status: e.data.error ? 'error' : 'ok', execution: e.execution, args: e.data.args, result: e.data.result,
    duration_ms: e.data.duration_ms, error: e.data.error, ts: e.ts,
  }))
  const factory = events.filter((e) => e.kind === 'system' && e.data?.factory).map((e) => e.data)
  update((s) => {
    if (s.missionId !== missionId) {
      return { missionId, audit: events.slice(-800), stages, tools: tools.slice(-400), factory }
    }
    // Same mission: live events may be newer than this snapshot - merge, preferring live state.
    const seen = new Set(events.map((e) => e.id))
    const audit = [...events, ...s.audit.filter((e) => !seen.has(e.id))].sort((a, b) => a.id - b.id).slice(-800)
    const liveToolKeys = new Set(s.tools.map((t) => `${t.stage}:${t.tool}`))
    const mergedTools = [...tools.filter((t) => !liveToolKeys.has(`${t.stage}:${t.tool}`)), ...s.tools].slice(-400)
    return { audit, stages: { ...stages, ...s.stages }, tools: mergedTools, factory: s.factory.length ? s.factory : factory }
  })
}

function handle(msg: any) {
  const { topic, data, ts } = msg
  if (!topic) return
  update((s) => {
    const versions = bump(s, topic)
    switch (topic) {
      case 'audit': {
        if (s.missionId && data.mission_id && data.mission_id !== s.missionId) return { versions }
        return { versions, audit: [...s.audit.slice(-799), data] }
      }
      case 'tool': {
        if (s.missionId && data.mission_id !== s.missionId) return { versions }
        const idx = s.tools.findIndex((t) => t.id === data.id)
        const call = { ...(idx >= 0 ? s.tools[idx] : {}), ...data, ts } as ToolCall
        const tools = idx >= 0 ? s.tools.map((t, i) => (i === idx ? call : t)) : [...s.tools.slice(-399), call]
        return { versions, tools }
      }
      case 'mission': {
        if (data.stage) {
          if (s.missionId && data.mission_id !== s.missionId) return { versions }
          return { versions, stages: { ...s.stages, [data.stage]: { status: data.stage_status, agent: data.agent, ts } } }
        }
        return { versions }
      }
      case 'clock':
        if (s.missionId && data.mission_id !== s.missionId) return { versions }
        return { versions, clock: data }
      case 'metrics':
        return { versions: s.versions, metrics: [...s.metrics.slice(-899), data] }
      case 'emulation':
        return { versions, emulation: [...s.emulation.slice(-50), data] }
      case 'factory':
        return { versions, factory: [...s.factory.slice(-20), data] }
      case 'graph':
        return { versions, graphOps: [...s.graphOps.slice(-100), data] }
      case 'asset':
        return { versions, lastAsset: { ...s.lastAsset, [data.id]: data } }
      case 'reset':
        if (data.mission_id) {
          return { ...initial(), connected: s.connected, versions, missionId: data.mission_id, metrics: s.metrics, emulation: s.emulation }
        }
        return { ...initial(), connected: s.connected, versions, metrics: s.metrics }
      default:
        return { versions }
    }
  })
}

let ws: WebSocket | null = null
let retry = 0
let pingTimer: number | undefined

export function connectLive() {
  if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) return
  const proto = location.protocol === 'https:' ? 'wss' : 'ws'
  ws = new WebSocket(`${proto}://${location.host}/ws`)
  ws.onopen = () => {
    retry = 0
    update((s) => ({ connected: true, versions: bump(s, 'hello') }))
    window.clearInterval(pingTimer)
    pingTimer = window.setInterval(() => ws?.readyState === WebSocket.OPEN && ws.send('ping'), 20000)
  }
  ws.onmessage = (ev) => {
    try {
      handle(JSON.parse(ev.data))
    } catch {
      /* ignore malformed */
    }
  }
  ws.onclose = (event) => {
    update(() => ({ connected: false }))
    window.clearInterval(pingTimer)
    if(event.code===1008){
      window.dispatchEvent(new Event('aegis-expired'))
      return
    }
    const delay = Math.min(8000, 500 * 2 ** retry++)
    window.setTimeout(connectLive, delay)
  }
  ws.onerror = () => ws?.close()
}

const subscribe = (l: () => void) => {
  listeners.add(l)
  return () => listeners.delete(l)
}

export function useLive<T>(selector: (s: LiveState) => T): T {
  return useSyncExternalStore(subscribe, () => selector(state))
}

export function useTopicVersion(topics: Topic[]): number {
  return useSyncExternalStore(subscribe, () => topics.reduce((acc, t) => acc + (state.versions[t] ?? 0), 0))
}

export const liveStore = { get: () => state }

/** Seed the metrics ring with server-side history so charts are full on first paint. */
export async function hydrateMetrics(seconds = 300) {
  try {
    const res = await fetch(`/api/host/metrics?seconds=${seconds}`)
    if (!res.ok) return
    const hist: MetricSample[] = await res.json()
    update((s) => {
      const last = hist.length ? hist[hist.length - 1].t : 0
      return { metrics: [...hist, ...s.metrics.filter((m) => m.t > last)].slice(-900) }
    })
  } catch {
    /* ignore */
  }
}
