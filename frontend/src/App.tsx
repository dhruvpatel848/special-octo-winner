import * as React from 'react'
import { BrowserRouter, Route, Routes } from 'react-router-dom'
import { Shell } from '@/components/layout/Shell'
import { Spinner } from '@/components/ui/misc'
import { connectLive } from '@/lib/live'
import { MissionProvider } from '@/lib/mission'
import Dashboard from '@/pages/Dashboard'
import MissionControl from '@/pages/MissionControl'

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
  React.useEffect(() => connectLive(), [])
  return (
    <BrowserRouter>
      <MissionProvider>
        <Shell>
          <Boundary>
            <React.Suspense fallback={<div className="grid h-64 place-items-center"><Spinner /></div>}>
              <Routes>
                <Route path="/" element={<Dashboard />} />
                <Route path="/mission" element={<MissionControl />} />
                <Route path="/assets" element={<Assets />} />
                <Route path="/graph" element={<Graph />} />
                <Route path="/threats" element={<Threats />} />
                <Route path="/vulnerabilities" element={<Vulnerabilities />} />
                <Route path="/recovery" element={<Recovery />} />
                <Route path="/restart" element={<Restart />} />
                <Route path="/assurance" element={<Assurance />} />
                <Route path="/agents" element={<Agents />} />
                <Route path="/approvals" element={<Approvals />} />
                <Route path="/evidence" element={<Evidence />} />
                <Route path="/settings" element={<Settings />} />
              </Routes>
            </React.Suspense>
          </Boundary>
        </Shell>
      </MissionProvider>
    </BrowserRouter>
  )
}
