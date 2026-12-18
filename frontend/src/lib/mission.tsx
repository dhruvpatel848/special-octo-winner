import * as React from 'react'
import { api, useApi, type Mission } from './api'
import { hydrateMission, useLive } from './live'

interface Ctx {
  mission: Mission | null
  loading: boolean
  reload: () => void
  system: any
  reloadSystem: () => void
}

const MissionCtx = React.createContext<Ctx>({ mission: null, loading: true, reload: () => {}, system: null, reloadSystem: () => {} })

export function MissionProvider({ children }: { children: React.ReactNode }) {
  const { data, loading, reload } = useApi<Mission | null>('/api/missions/current', ['mission', 'approval', 'reset'], 500)
  const { data: system, reload: reloadSystem } = useApi('/api/system', ['settings', 'reset'], 800)
  const liveId = useLive((s) => s.missionId)
  const connected = useLive((s) => s.connected)
  const hydrated = React.useRef<string | null>(null)

  React.useEffect(() => {
    const id = data?.id
    if (!id || hydrated.current === id) return
    hydrated.current = id
    api(`/api/missions/${id}/events`).then((ev) => hydrateMission(id, ev)).catch(() => {})
  }, [data?.id])

  React.useEffect(() => {
    // a new mission started from another tab / API
    if (liveId && liveId !== data?.id) reload()
  }, [liveId, data?.id, reload])

  React.useEffect(() => {
    if (connected) {
      reload()
      reloadSystem()
    }
  }, [connected, reload, reloadSystem])

  return <MissionCtx.Provider value={{ mission: data ?? null, loading, reload, system, reloadSystem }}>{children}</MissionCtx.Provider>
}

export const useMission = () => React.useContext(MissionCtx)

export const STAGES: { id: string; label: string; agent: string; short: string }[] = [
  { id: 'orchestrator', label: 'Defense Orchestrator', agent: 'Mission planning', short: 'Plan' },
  { id: 'asset_discovery', label: 'Asset Discovery', agent: 'Agent 1 · Inventory', short: 'Discover' },
  { id: 'threat_detection', label: 'Threat Detection', agent: 'Detection & correlation', short: 'Detect' },
  { id: 'dependency_analysis', label: 'Business Dependencies', agent: 'Graph reasoning', short: 'Impact' },
  { id: 'policy_check', label: 'Policy & Authorization', agent: 'Deterministic policy engine', short: 'Policy' },
  { id: 'containment_approval', label: 'Approval Gate', agent: 'Human-in-the-loop', short: 'Approve' },
  { id: 'containment', label: 'Threat Containment', agent: 'Agent 2 · Containment', short: 'Contain' },
  { id: 'patching', label: 'Vulnerability Patching', agent: 'Agent 3 · Patching', short: 'Patch' },
  { id: 'recovery', label: 'Trusted Cyber Recovery', agent: 'Agent 4 · Recovery', short: 'Recover' },
  { id: 'restart', label: 'Authorized Restart', agent: 'Agent 5 · Restart', short: 'Restart' },
  { id: 'assurance', label: 'Independent Assurance', agent: 'Assurance engine', short: 'Assure' },
  { id: 'agent_factory', label: 'Recursive Agent Factory', agent: 'Agent 6 · Factory', short: 'Generate' },
  { id: 'agent_approval', label: 'Activation Approval', agent: 'Human-in-the-loop', short: 'Approve' },
  { id: 'agent_registration', label: 'Agent Registration', agent: 'Versioned registry', short: 'Register' },
  { id: 'improvement', label: 'Continuous Improvement', agent: 'Replay & learn', short: 'Improve' },
  { id: 'report', label: 'Mission Report', agent: 'Evidence & outcome', short: 'Report' },
]

/** Stage list for the active data source (live host missions have their own stage set). */
export function useStages() {
  const { system } = useMission()
  return (system?.stages as typeof STAGES | undefined) ?? STAGES
}

export const useIsLive = () => useMission().system?.mode === 'live'
