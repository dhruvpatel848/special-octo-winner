import { Activity, ClipboardCheck, History, LockKeyhole, ShieldCheck, ShieldOff } from 'lucide-react'
import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardBody, CardHeader } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Empty, PageHeader } from '@/components/ui/misc'
import { api, ApiError } from '@/lib/api'
import { setDefenceToken, useDefenceToken } from '@/lib/defence-session'

type Time = string | number
type Role = 'viewer' | 'requester' | 'approver' | 'operator'
type State = 'awaiting_approval' | 'queued' | 'applying' | 'verifying' | 'verified' | 'rejected' | 'cancelled' | 'compensated' | 'escalated'
type ActionKind = 'close_public_access' | 'recover_private_service'
type Target = { id: string; service: string; public_access: boolean; service_healthy: boolean; revision: number; eligible_action: ActionKind | null }
type Result = { public_access: boolean; service_healthy: boolean }
type Action = {
  id: string; target_id: string; state: State; requested_by: string; approved_by: string | null
  created_at: Time; updated_at: Time; expires_at: Time; reason: string | null; verification: Result | null
  before_revision: number; before_state: Result; kind: ActionKind; policy_version: string
}
type Audit = { seq: number; action_id: string | null; kind: string; actor: string; created_at: Time; detail: string }
type Snapshot = {
  mode: 'sandbox'; frozen: boolean; auto: boolean; principal: { id: string; role: Role }
  targets: Target[]; actions: Action[]; audit: Audit[]
}

const endpoint = '/api/defence'
const pending = new Set<State>(['awaiting_approval', 'queued', 'applying', 'verifying'])
const statuses: Record<State, { label: string; tone: 'warn' | 'ok' | 'crit' | 'neutral' }> = {
  awaiting_approval: { label: 'Awaiting approval', tone: 'warn' },
  queued: { label: 'Queued', tone: 'neutral' },
  applying: { label: 'Applying', tone: 'warn' },
  verifying: { label: 'Verifying', tone: 'warn' },
  verified: { label: 'Verified', tone: 'ok' },
  rejected: { label: 'Rejected', tone: 'neutral' },
  cancelled: { label: 'Cancelled', tone: 'neutral' },
  compensated: { label: 'Rolled back', tone: 'warn' },
  escalated: { label: 'Escalated', tone: 'crit' },
}

function timeLabel(time: Time) {
  const date = new Date(typeof time === 'number' ? time * 1000 : time)
  return Number.isNaN(date.getTime()) ? 'Time unavailable' : date.toLocaleString()
}

function errorMessage(error: unknown) {
  if (error instanceof ApiError) {
    if (error.status === 404) return 'The sandbox defence service is unavailable.'
    if (error.status === 401) return 'The sandbox access token was rejected.'
    if (error.status === 403) return 'The current role is not authorized for this operation.'
    return error.message
  }
  return 'The defence service could not be reached.'
}

export default function Defence() {
  const connectedToken = useDefenceToken()
  const [attempt, setAttempt] = useState('')
  const token = attempt || connectedToken

  function connect(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const credential = new FormData(form).get('credential')
    if (typeof credential === 'string' && credential.trim()) {
      setAttempt(credential.trim())
      form.reset()
    }
  }

  return (
    <div className="space-y-5">
      <PageHeader title="Defence Console" subtitle="Authorize and verify defensive actions in the sandbox." icon={<ShieldCheck />} />
      {token ? <ConnectedDefence token={token} disconnect={() => { setDefenceToken(''); setAttempt('') }} /> : (
        <Card className="max-w-xl">
          <CardHeader title="Sandbox access" icon={<LockKeyhole />} />
          <CardBody>
            <form onSubmit={connect} className="space-y-3" aria-label="Sandbox access">
              <div>
                <label htmlFor="defence-credential" className="mb-1.5 block text-sm font-medium text-ink-200">Access token</label>
                <Input id="defence-credential" type="password" name="credential" autoComplete="off" required className="h-10" />
              </div>
              <Button type="submit">Connect</Button>
            </form>
          </CardBody>
        </Card>
      )}
    </div>
  )
}

function ConnectedDefence({ token, disconnect }: { token: string; disconnect: () => void }) {
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null)
  const [refreshError, setRefreshError] = useState('')
  const [operationMessage, setOperationMessage] = useState('')
  const [operationFailed, setOperationFailed] = useState(false)
  const [busy, setBusy] = useState(false)
  const [confirmResume, setConfirmResume] = useState(false)
  const session = useRef<AbortController | null>(null)
  const refreshing = useRef<AbortController | null>(null)
  const operating = useRef(false)
  const connected = useRef(false)

  const refresh = useCallback(async (replace = false) => {
    const active = session.current
    if (!active || active.signal.aborted) return
    if (refreshing.current && !replace) return
    refreshing.current?.abort()
    const request = new AbortController()
    refreshing.current = request
    const signal = AbortSignal.any([active.signal, request.signal, AbortSignal.timeout(10_000)])
    try {
      const result = await api<Snapshot>(endpoint, {
        headers: { Authorization: `Bearer ${token}` }, signal, cache: 'no-store',
      })
      if (active.signal.aborted || request.signal.aborted) return
      if (result.mode !== 'sandbox') throw new Error('Unexpected environment')
      connected.current = true
      setDefenceToken(token)
      setSnapshot(result)
      setRefreshError('')
    } catch (error) {
      if (active.signal.aborted || request.signal.aborted) return
      setRefreshError(errorMessage(error))
      if (error instanceof ApiError && [401, 403, 404].includes(error.status)) {
        connected.current = false
        setDefenceToken('')
        setSnapshot(null)
      }
    } finally {
      if (refreshing.current === request) refreshing.current = null
    }
  }, [token])

  useEffect(() => {
    const active = new AbortController()
    session.current = active
    void refresh()
    const timer = window.setInterval(() => {
      if (connected.current && !document.hidden && !operating.current) void refresh()
    }, 2500)
    return () => {
      active.abort()
      refreshing.current = null
      window.clearInterval(timer)
    }
  }, [refresh])

  async function change(path: string, json: object, message: string) {
    const active = session.current
    if (!active || operating.current || (refreshError && path !== 'stop')) return
    operating.current = true
    setBusy(true)
    setOperationMessage('')
    setOperationFailed(false)
    try {
      await api(`${endpoint}/${path}`, {
        method: 'POST', json, headers: { Authorization: `Bearer ${token}` },
        signal: AbortSignal.any([active.signal, AbortSignal.timeout(10_000)]),
      })
      if (!active.signal.aborted) setOperationMessage(message)
    } catch (error) {
      if (active.signal.aborted) return
      setOperationFailed(true)
      setOperationMessage(error instanceof ApiError ? errorMessage(error) : 'The operation could not be confirmed. Check the ledger before retrying.')
    } finally {
      if (!active.signal.aborted) {
        await refresh(true)
        operating.current = false
        if (!active.signal.aborted) setBusy(false)
      }
    }
  }

  const locked = busy || Boolean(refreshError)
  const role = snapshot?.principal.role
  const frozen = snapshot?.frozen ?? false
  const pendingTargets = new Set(snapshot?.actions.filter(action => pending.has(action.state)).map(action => action.target_id))

  return (
    <>
      <Card>
        <CardBody className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex flex-wrap items-center gap-3">
            <Badge tone={snapshot && !refreshError ? frozen ? 'crit' : 'ok' : 'neutral'}>
              {refreshError ? 'State unavailable' : !snapshot ? 'Connecting' : frozen ? 'Execution frozen' : 'Execution enabled'}
            </Badge>
            {snapshot && <span className="text-sm text-ink-300 capitalize">
              {snapshot.principal.id === role ? role : `${snapshot.principal.id} · ${role}`}
            </span>}
            {snapshot?.auto && <Badge tone="warn">Policy-authorized sandbox execution</Badge>}
          </div>
          <div className="flex flex-wrap gap-2">
            {role === 'operator' && !frozen && (
              <Button variant="danger" disabled={busy} onClick={() => void change('stop', {}, 'Emergency stop requested.')}>
                <ShieldOff aria-hidden /> Emergency stop
              </Button>
            )}
            {role === 'operator' && frozen && !confirmResume && (
              <Button variant="secondary" disabled={locked} onClick={() => setConfirmResume(true)}>Resume execution</Button>
            )}
            {role === 'operator' && frozen && confirmResume && (
              <>
                <Button disabled={locked} onClick={() => {
                  setConfirmResume(false)
                  void change('resume', {}, 'Resume requested.')
                }}>Confirm resume</Button>
                <Button variant="ghost" onClick={() => setConfirmResume(false)}>Cancel</Button>
              </>
            )}
            <Button variant="outline" onClick={disconnect}>Disconnect</Button>
          </div>
        </CardBody>
      </Card>
      {refreshError && (
        <div className="flex flex-wrap items-center gap-3 rounded-lg border border-warn/40 bg-warn/10 px-4 py-3 text-sm text-warn">
          <span role="alert">{refreshError}{snapshot && ' Displayed evidence may be out of date.'}</span>
          <Button variant="outline" size="sm" onClick={() => void refresh(true)}>Retry connection</Button>
        </div>
      )}
      {operationMessage && (
        <div role={operationFailed ? 'alert' : 'status'} className={operationFailed ? 'text-sm text-crit' : 'text-sm text-ok'}>{operationMessage}</div>
      )}
      {snapshot && (
        <div className="grid items-start gap-5 xl:grid-cols-[minmax(18rem,1fr)_minmax(0,1.6fr)]">
          <Card>
            <CardHeader title="Enrolled services" icon={<Activity />} />
            <CardBody className="space-y-3">
              {snapshot.targets.length === 0 && <Empty title="No enrolled services" />}
              {snapshot.targets.map(target => (
                <article key={target.id} className="space-y-3 rounded-lg border border-ink-700 p-3.5">
                  <div>
                    <h3 className="break-words text-sm font-semibold text-ink-100">{target.service}</h3>
                    <p className="break-all font-mono text-xs text-ink-400">{target.id} · rev {target.revision}</p>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <Badge tone={target.public_access ? 'warn' : 'ok'}>{target.public_access ? 'Public access enabled' : 'Public access closed'}</Badge>
                    <Badge tone={target.service_healthy ? 'ok' : 'crit'}>{target.service_healthy ? 'Service healthy' : 'Service unhealthy'}</Badge>
                  </div>
                  {role === 'requester' && target.eligible_action && (
                    <Button size="sm" variant="secondary" disabled={locked || frozen || pendingTargets.size > 0}
                      aria-label={`Request ${target.eligible_action === 'recover_private_service' ? 'recovery' : 'closure'} for ${target.service}`}
                      onClick={() => void change('actions', { target_id: target.id }, 'Action requested. Review the ledger for disposition.')}>
                      {pendingTargets.has(target.id) ? 'Action pending' : target.eligible_action === 'recover_private_service' ? 'Request recovery' : 'Request closure'}
                    </Button>
                  )}
                </article>
              ))}
            </CardBody>
          </Card>
          <Card role="region" aria-label="Action ledger">
            <CardHeader title="Action ledger" icon={<ClipboardCheck />} />
            <CardBody className="space-y-3">
              {snapshot.actions.length === 0 && <Empty title="No actions recorded" />}
              {snapshot.actions.map(action => (
                <article key={action.id} className="space-y-2.5 rounded-lg border border-ink-700 p-3.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className="break-all text-sm font-semibold text-ink-100">{snapshot.targets.find(target => target.id === action.target_id)?.service ?? action.target_id}</h3>
                    <Badge tone={statuses[action.state].tone}>{statuses[action.state].label}</Badge>
                  </div>
                  <div className="text-xs leading-relaxed text-ink-300">
                    <p className="break-all font-mono text-ink-400">{action.id}</p>
                    <p>{action.kind === 'recover_private_service' ? 'Recover private service' : 'Close public access'}</p>
                    <p>Requested by {action.requested_by} · revision {action.before_revision} · {timeLabel(action.created_at)}</p>
                    {action.approved_by && <p>Approved by {action.approved_by}</p>}
                    <p>Updated {timeLabel(action.updated_at)}</p>
                    {action.state === 'awaiting_approval' && (
                      <div className="mt-2 space-y-0.5">
                        <p>Policy {action.policy_version} · expires {timeLabel(action.expires_at)}</p>
                        <p>Before action: public access {action.before_state.public_access ? 'enabled' : 'closed'} · private service {action.before_state.service_healthy ? 'healthy' : 'unhealthy'}</p>
                        <p>Required outcome: public access closed and private service healthy.</p>
                      </div>
                    )}
                  </div>
                  {action.reason && <p className="break-words text-sm text-ink-200">{action.reason}</p>}
                  {action.verification && (
                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <span className="text-ink-300">Verification</span>
                      <Badge tone={action.verification.public_access ? 'warn' : 'ok'}>{action.verification.public_access ? 'Public access enabled' : 'Public access closed'}</Badge>
                      <Badge tone={action.verification.service_healthy ? 'ok' : 'crit'}>{action.verification.service_healthy ? 'Service healthy' : 'Service unhealthy'}</Badge>
                    </div>
                  )}
                  {role === 'approver' && action.state === 'awaiting_approval' && action.requested_by !== snapshot.principal.id && (
                    <div className="flex flex-wrap gap-2">
                      <Button size="sm" disabled={locked || frozen} onClick={() => void change(`actions/${encodeURIComponent(action.id)}/approve`, {}, 'Approval recorded. Verification follows execution.')}>{action.kind === 'recover_private_service' ? 'Approve recovery' : 'Approve closure'}</Button>
                      <Button size="sm" variant="outline" disabled={locked} onClick={() => void change(`actions/${encodeURIComponent(action.id)}/reject`, {}, 'Rejection recorded.')}>Reject</Button>
                    </div>
                  )}
                </article>
              ))}
            </CardBody>
          </Card>
        </div>
      )}
      {snapshot && (
        <Card>
          <CardHeader title="Audit trail" icon={<History />} />
          <CardBody>
            {!snapshot.audit.length && <Empty title="No audit events" />}
            <ol className="divide-y divide-ink-700">
              {snapshot.audit.map(event => (
                <li key={event.seq} className="py-2">
                  <details>
                    <summary className="cursor-pointer rounded-sm text-sm text-ink-100 focus-visible:outline-2 focus-visible:outline-accent">
                      <span className="capitalize">{event.kind.replaceAll('_', ' ')}</span>
                      <span className="ml-2 text-xs text-ink-400">{event.actor} · {timeLabel(event.created_at)}</span>
                    </summary>
                    {event.action_id && <p className="break-all pl-4 pt-1 font-mono text-xs text-ink-400">{event.action_id}</p>}
                    <p className="break-words pl-4 pt-1 text-xs text-ink-300">{event.detail}</p>
                  </details>
                </li>
              ))}
            </ol>
          </CardBody>
        </Card>
      )}
    </>
  )
}
