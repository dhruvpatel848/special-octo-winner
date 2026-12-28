import {ScopedWorkspace} from '@/pages/ScopedWorkspace'
import * as React from 'react'
import { BrowserRouter, Navigate, Route, Routes, useLocation } from 'react-router-dom'
import { SessionGate, useSession } from '@/lib/session'
import { Shell } from '@/components/layout/Shell'
import { Spinner } from '@/components/ui/misc'
import { connectLive } from '@/lib/live'
import { MissionProvider } from '@/lib/mission'
import MissionControl from '@/pages/MissionControl'

const Command = React.lazy(() => import('@/pages/Command'))
const Dashboard = React.lazy(() => import('@/pages/Dashboard'))
const Assets = React.lazy(() => import('@/pages/Assets'))
const Graph = React.lazy(() => import('@/pages/Graph'))
const Threats = React.lazy(() => import('@/pages/Threats'))
const Vulnerabilities = React.lazy(() => import('@/pages/Vulnerabilities'))
const Recovery = React.lazy(() => import('@/pages/Recovery'))
const Restart = React.lazy(() => import('@/pages/Restart'))
const Assurance = React.lazy(() => import('@/pages/Assurance'))
const Agents = React.lazy(() => import('@/pages/Agents'))
const Approvals = React.lazy(() => import('@/pages/Approvals'))
const Evidence = React.lazy(() => import('@/pages/Evidence'))
const Settings = React.lazy(() => import('@/pages/Settings'))
const Defence = React.lazy(() => import('@/pages/Defence'))

class Boundary extends React.Component<{ children: React.ReactNode }, { error: Error | null }> {
  state = { error: null as Error | null }
  static getDerivedStateFromError(error: Error) {
    return { error }
  }
  render() {
    if (this.state.error) {
      return (
        <div className="m-6 rounded-lg border border-crit/40 bg-crit/10 p-4 text-sm text-crit">
          Something went wrong rendering this screen: {this.state.error.message}
          <button className="ml-3 underline" onClick={() => this.setState({ error: null })}>Retry</button>
        </div>
      )
    }
    return this.props.children
  }
}

export default function App() {
  return <SessionGate><BrowserRouter><Workspace /></BrowserRouter></SessionGate>
}

function Workspace() {
  const location = useLocation()
  const { production,scope } = useSession()
  React.useEffect(() => scope ? undefined : connectLive(), [scope])
  if(scope)return <ScopedWorkspace/>
  return (
    <>
      <MissionProvider>
        <Shell>
          <Boundary key={location.pathname}>
            <React.Suspense fallback={<div className="grid h-64 place-items-center"><Spinner /></div>}>
              <Routes>
                <Route path="/reports" element={<Command />} />
                <Route path="/" element={<Command />} />
                <Route path="/diagnostics" element={<Dashboard />} />
                {!production && <Route path="/defence" element={<Defence />} />}
                {!production && <Route path="/mission" element={<MissionControl />} />}
                <Route path="/assets" element={<Assets />} />
                <Route path="/graph" element={<Graph />} />
                <Route path="/threats" element={<Threats />} />
                <Route path="/vulnerabilities" element={<Vulnerabilities />} />
                {!production && <Route path="/recovery" element={<Recovery />} />}
                {!production && <Route path="/restart" element={<Restart />} />}
                <Route path="/assurance" element={<Assurance />} />
                <Route path="/agents" element={<Agents />} />
                <Route path="/approvals" element={<Approvals />} />
                <Route path="/evidence" element={<Evidence />} />
                <Route path="/settings" element={<Settings />} />
                <Route path="*" element={<Navigate replace to="/" />} />
              </Routes>
            </React.Suspense>
          </Boundary>
        </Shell>
      </MissionProvider>
    </>
  )
}
