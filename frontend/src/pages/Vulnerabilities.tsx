import { useSearchParams } from 'react-router-dom'
import { usePermissions } from '@/lib/session'
import {
  Camera, Check, CheckCircle2, Cloud, Copy, Loader2, Network, PackageCheck, RefreshCw,
  RotateCcw, Search, Server, ShieldAlert, ShieldCheck, Terminal, Wrench, Zap,
} from 'lucide-react'
import * as React from 'react'
import { DataTable, ExecBadge, JsonView, SeverityBadge, StatusBadge } from '@/components/domain'
import { InsightBlock } from '@/components/mission/Widgets'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardBody, CardHeader } from '@/components/ui/card'
import { Input, Select } from '@/components/ui/input'
import { KV, PageHeader, Stat } from '@/components/ui/misc'
import { Sheet } from '@/components/ui/sheet'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { api, useApi } from '@/lib/api'
import { useMission } from '@/lib/mission'
import { cn } from '@/lib/utils'

function sevOf(cvss: number): 'critical' | 'high' | 'medium' | 'low' {
  return cvss >= 9 ? 'critical' : cvss >= 7 ? 'high' : cvss >= 4 ? 'medium' : 'low'
}

const DOMAIN_META: Record<string, { label: string; tone: 'accent' | 'warn' | 'info' | 'ok'; icon: React.ReactNode }> = {
  cloud:            { label: 'GCP Cloud', tone: 'info', icon: <Cloud className="size-3" /> },
  host_posture:     { label: 'Host Posture', tone: 'accent', icon: <Server className="size-3" /> },
  network_exposure: { label: 'Exposed Port', tone: 'warn', icon: <Network className="size-3" /> },
  workload:         { label: 'Workload App', tone: 'ok', icon: <ShieldCheck className="size-3" /> },
}

export default function Vulnerabilities() {
  const {production,operate}=usePermissions()
  const { mission } = useMission()
  const { data: vulns, reload } = useApi<any[]>('/api/vulnerabilities', ['evidence', 'reset', 'mission', 'asset'], 400)
  const { data: patches, reload: reloadPatches } = useApi<any[]>('/api/patches', ['reset', 'evidence'], 800)

  const [q, setQ] = React.useState('')
  const [st, setSt] = React.useState('')
  const [dom, setDom] = React.useState('')
  const [sev, setSev] = React.useState('')
  const [params, setParams]=useSearchParams()
  const [chosen, setSel] = React.useState<any | null>(null)
  const sel = chosen ?? vulns?.find(item=>item.id===params.get("id")) ?? null
  const [scanning, setScanning] = React.useState(false)
  const [autoBusy, setAutoBusy] = React.useState(false)
  const [copiedKey, setCopiedKey] = React.useState<string | null>(null)

  const pat = mission?.state?.patching
  const v = vulns ?? []

  // Deduplicate mission hardening results by vuln_id so legacy missions never trigger duplicate React keys
  const uniquePatResults = React.useMemo(() => {
    if (!pat?.results) return []
    const seen = new Map<string, any>()
    for (const r of pat.results) {
      seen.set(r.vuln_id ?? r.patch_id, r)
    }
    return Array.from(seen.values())
  }, [pat])

  const rows = React.useMemo(() => {
    const ql = q.toLowerCase()
    return v.filter((x) =>
      (!st || x.status === st) &&
      (!dom || x.domain === dom) &&
      (!sev || sevOf(x.cvss) === sev) &&
      (!ql || `${x.id} ${x.cve} ${x.title} ${x.asset_hostname ?? ''} ${x.asset_id} ${x.software ?? ''}`.toLowerCase().includes(ql)),
    )
  }, [v, st, dom, sev, q])

  const openCount = v.filter((x) => x.status === 'open').length
  const kevOpen = v.filter((x) => x.known_exploited && x.status === 'open').length
  const mitigatedCount = v.filter((x) => x.status === 'mitigated').length
  const closedCount = v.filter((x) => x.status === 'closed').length
  const autoFixableCount = v.filter((x) => x.auto_fixable).length

  const copyCmd = (key: string, text: string) => {
    navigator.clipboard?.writeText(text)
    setCopiedKey(key)
    window.setTimeout(() => setCopiedKey(null), 1800)
  }

  const runScan = async () => {
    setScanning(true)
    try {
      await api('/api/vulnerabilities/scan', { method: 'POST' })
      reload()
      reloadPatches()
    } finally {
      setScanning(false)
    }
  }

  const runAutoRemediate = async () => {
    setAutoBusy(true)
    try {
      await api('/api/vulnerabilities/remediate-auto', { method: 'POST' })
      reload()
    } finally {
      setAutoBusy(false)
    }
  }

  // Keep drawer item synced after status updates
  const activeSel = React.useMemo(() => {
    if (!sel) return null
    return v.find((x) => x.id === sel.id) ?? sel
  }, [v, sel])

  return (
    <div className="space-y-4">
      <PageHeader
        title="Vulnerability, Posture & Hardening"
        subtitle="Unified Cloud (GCP), Host Posture, Network Exposure & Workload remediation center with verified runbooks"
        icon={<Wrench />}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {!production && autoFixableCount > 0 && (
              <Button size="sm" disabled={autoBusy || !autoFixableCount} onClick={runAutoRemediate} data-testid="remediate-auto">
                {autoBusy ? <Loader2 className="animate-spin" /> : <Zap />}
                Auto-Remediate ({autoFixableCount})
              </Button>
            )}
            <Button size="sm" variant="outline" disabled={!operate || scanning} onClick={runScan}>
              <RefreshCw className={cn('size-3.5', scanning && 'animate-spin')} />
              {scanning ? 'Scanning…' : 'Re-Scan Posture'}
            </Button>
          </div>
        }
      />

      {/* KPI Strip */}
      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        <Stat label="Total Findings" value={v.length} sub="Cloud + Host + Workload" />
        <Stat label="Open Findings" value={openCount} tone={openCount ? 'text-high' : 'text-ok'} sub={production?'Observation only':`${autoFixableCount} auto-remediable now`} />
        <Stat label="Known Exploited (KEV)" value={kevOpen} tone={kevOpen ? 'text-crit' : 'text-ok'} sub="High-priority exposure" />
        <Stat label="Mitigated (Control)" value={mitigatedCount} tone={mitigatedCount ? 'text-info' : 'text-ink-200'} sub="Compensating guard active" />
        <Stat label="Closed (Verified)" value={closedCount} tone="text-ok" sub="Independently verified" />
        <Stat label="Installed OS Updates" value={patches?.length ?? '…'} sub={patches?.[0] ? `Latest ${patches[0].id}` : 'Windows WUA / HotFix'} />
      </div>

      {/* Mission Hardening Execution Summary */}
      {pat && (
        <Card>
          <CardHeader
            title="Autonomous Hardening & Verification Cycle"
            subtitle="Changes applied by Agent 6 (Intelligent Patching), each verified by a live functional test"
            icon={<PackageCheck />}
          />
          <CardBody className="grid gap-5 lg:grid-cols-2">
            <div className="space-y-3 min-w-0">
              {uniquePatResults.map((r: any, idx: number) => {
                const ver = r.verification ?? {}
                const verSummary =
                  ver.old_password_http !== undefined
                    ? `Old password rejected (HTTP ${ver.old_password_http}) · Lockout threshold = ${ver.lockout_threshold}`
                    : ver.verified
                      ? 'Post-remediation state verified clean'
                      : ver.failures?.join('; ') || 'Verification recorded'

                return (
                  <div
                    key={`${r.vuln_id ?? 'patch'}-${r.patch_id ?? idx}`}
                    className="rounded-xl border border-ink-750 bg-ink-900/60 p-3.5"
                    data-testid="patch-result"
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-xs font-bold text-ink-100">{r.patch_id ?? `HRD-${r.vuln_id}`}</span>
                      <Badge tone="neutral">{r.vuln_id}</Badge>
                      <ExecBadge value={r.execution ?? 'host'} />
                      <span className="ml-auto">
                        <StatusBadge value={r.status === 'verified' ? 'closed' : r.status === 'rolled_back' ? 'rolled_back' : 'failed'} />
                      </span>
                    </div>

                    {r.snapshot ? (
                      <div className="mt-2.5 grid grid-cols-3 gap-2 text-xs">
                        <div className="rounded-lg border border-ink-750 bg-ink-850/60 p-2">
                          <Camera className="mb-1 size-3.5 text-accent" />Snapshot
                          <div className="font-mono text-[10px] text-ink-400">{r.snapshot?.sha256?.slice(0, 16)}</div>
                        </div>
                        <div className="rounded-lg border border-ink-750 bg-ink-850/60 p-2">
                          <Wrench className="mb-1 size-3.5 text-accent" />Update
                          <div className="font-mono text-[10px] text-ink-400">{r.from_version ?? '2.3.1'} → 2.3.4</div>
                        </div>
                        <div className="rounded-lg border border-ink-750 bg-ink-850/60 p-2">
                          {r.status === 'rolled_back' ? <RotateCcw className="mb-1 size-3.5 text-warn" /> : <PackageCheck className="mb-1 size-3.5 text-ok" />}
                          {r.status === 'rolled_back' ? 'Rolled back' : 'Verified'}
                          <div className="text-[10px] text-ink-400">{verSummary}</div>
                        </div>
                      </div>
                    ) : (
                      <div className="mt-2.5 grid gap-2 sm:grid-cols-2 text-xs">
                        <div className="rounded-lg border border-ink-800 bg-ink-950/60 px-3 py-2">
                          <div className="text-[10px] uppercase tracking-wider text-ink-400">State Transition</div>
                          <div className="mt-0.5 text-ink-300">
                            <span className="line-through text-ink-500">{r.from_version}</span>{' → '}
                            <span className="font-semibold text-ok">{r.to_version}</span>
                          </div>
                        </div>
                        <div className="rounded-lg border border-ok/25 bg-ok/[0.06] px-3 py-2">
                          <div className="flex items-center gap-1 text-[10px] uppercase tracking-wider text-ok">
                            <CheckCircle2 className="size-3" />Functional Verification
                          </div>
                          <div className="mt-0.5 text-ink-200">{verSummary}</div>
                        </div>
                      </div>
                    )}

                    <details className="mt-2">
                      <summary className="cursor-pointer text-xs text-accent hover:underline">Execution evidence JSON</summary>
                      <div className="mt-1.5"><JsonView data={r} maxHeight="max-h-56" /></div>
                    </details>
                  </div>
                )
              })}
              <InsightBlock insight={pat.insight} />
            </div>

            {/* Right column: Structured Elevated / Cloud Remediation Queue */}
            <div className="min-w-0 space-y-2.5">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-ink-400">
                {pat.recommendations ? 'Administrator & Cloud Remediation Runbooks' : 'Patch Plan (Exploitability · Compatibility · Eligibility)'}
              </div>
              {pat.recommendations ? (
                <div className="space-y-2">
                  {v.filter((x) => x.status === 'open').slice(0, 6).map((item) => (
                    <div
                      key={item.id}
                      onClick={() => setSel(item)}
                      className="cursor-pointer rounded-xl border border-ink-750 bg-ink-900/50 p-3 transition-colors hover:border-accent/50"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex items-center gap-2 min-w-0">
                          <SeverityBadge value={sevOf(item.cvss)} />
                          <span className="truncate text-xs font-semibold text-ink-100">{item.title}</span>
                        </div>
                        <Badge tone={DOMAIN_META[item.domain]?.tone ?? 'neutral'}>
                          {DOMAIN_META[item.domain]?.label ?? item.domain}
                        </Badge>
                      </div>
                      <div className="mt-2 flex items-center gap-2 rounded-md border border-ink-800 bg-ink-950/80 px-2.5 py-1.5 font-mono text-[11px] text-ink-300">
                        <Terminal className="size-3.5 shrink-0 text-accent" />
                        <span className="flex-1 truncate">{item.runbook_cmd}</span>
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation()
                            copyCmd(item.id, item.runbook_cmd)
                          }}
                          className="shrink-0 cursor-pointer rounded px-1.5 py-0.5 text-[10px] text-accent hover:bg-accent/15"
                        >
                          {copiedKey === item.id ? <span className="flex items-center gap-1 text-ok"><Check className="size-3" />Copied</span> : <span className="flex items-center gap-1"><Copy className="size-3" />Copy</span>}
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <DataTable
                  rows={Array.isArray(pat.plan) && typeof pat.plan[0] === 'object' ? pat.plan : []}
                  rowKey={(p: any) => p.vuln_id ?? String(p)}
                  dense
                  columns={[
                    { key: 'cve', header: 'ATT&CK', render: (p: any) => <span className="font-mono text-xs">{p.cve}</span> },
                    { key: 'asset_id', header: 'Asset', render: (p: any) => <span className="text-xs">{p.asset_id}</span> },
                    { key: 'decision', header: 'Decision', render: (p: any) => <Badge tone={p.decision === 'patch_now' ? 'accent' : 'info'}>{p.decision}</Badge> },
                    { key: 'reason', header: 'Reason', render: (p: any) => <span className="text-xs text-ink-400">{p.reason}</span> },
                  ]}
                />
              )}
            </div>
          </CardBody>
        </Card>
      )}

      {/* Findings & Installed Updates Tabs */}
      <Tabs defaultValue="vulns">
        <TabsList>
          <TabsTrigger value="vulns">Posture & Vulnerability Findings ({rows.length})</TabsTrigger>
          <TabsTrigger value="catalog">Installed OS Updates ({patches?.length ?? 0})</TabsTrigger>
        </TabsList>

        <TabsContent value="vulns">
          <Card>
            <div className="flex flex-wrap items-center gap-2 border-b border-ink-700/70 p-3">
              <div className="relative w-64">
                <Search className="absolute left-2.5 top-2 size-4 text-ink-400" />
                <Input
                  aria-label="Search vulnerabilities"
                  className="pl-8"
                  placeholder="Search finding, VM, port, CVE…"
                  value={q}
                  onChange={(e) => setQ(e.target.value)}
                />
              </div>
              <Select aria-label="Domain" value={dom} onChange={(e) => setDom(e.target.value)}>
                <option value="">All domains</option>
                <option value="cloud">GCP Cloud</option>
                <option value="host_posture">Host Posture</option>
                <option value="network_exposure">Exposed Ports</option>
                <option value="workload">Workload App</option>
              </Select>
              <Select aria-label="Severity" value={sev} onChange={(e) => setSev(e.target.value)}>
                <option value="">All severities</option>
                {['critical', 'high', 'medium', 'low'].map((s) => <option key={s} value={s}>{s}</option>)}
              </Select>
              <Select aria-label="Status" value={st} onChange={(e) => setSt(e.target.value)}>
                <option value="">All statuses</option>
                {['open', 'mitigated', 'closed'].map((s) => <option key={s} value={s}>{s}</option>)}
              </Select>
              <span className="ml-auto text-xs text-ink-400">{rows.length} of {v.length} shown · click row to remediate</span>
            </div>

            <DataTable
              rows={rows}
              rowKey={(x: any) => x.id}
              onRowClick={setSel}
              initialSort={{ key: 'cvss', dir: -1 }}
              columns={[
                { key: 'severity', header: 'Severity', render: (x: any) => <SeverityBadge value={sevOf(x.cvss)} />, sort: (x: any) => x.cvss },
                {
                  key: 'domain',
                  header: 'Domain',
                  render: (x: any) => {
                    const m = DOMAIN_META[x.domain]
                    return m ? <Badge tone={m.tone}>{m.icon}{m.label}</Badge> : <Badge>{x.software}</Badge>
                  },
                },
                {
                  key: 'title',
                  header: 'Finding',
                  render: (x: any) => (
                    <div className="max-w-[420px]">
                      <div className="font-medium text-ink-100 leading-snug">{x.title}</div>
                      <div className="mt-0.5 font-mono text-[10.5px] text-ink-400">{x.id} · {x.cve} · {x.software}</div>
                    </div>
                  ),
                },
                {
                  key: 'asset_id',
                  header: 'Affected CI',
                  render: (x: any) => (
                    <div>
                      <div className="font-mono text-xs text-ink-100">{x.asset_hostname ?? x.asset_id}</div>
                      {x.installed_version && <div className="text-[10.5px] text-ink-500">{x.installed_version}</div>}
                    </div>
                  ),
                },
                {
                  key: 'cvss',
                  header: 'CVSS',
                  render: (x: any) => (
                    <span className={cn('font-mono text-xs font-bold', x.cvss >= 9 ? 'text-crit' : x.cvss >= 7 ? 'text-high' : 'text-warn')}>
                      {x.cvss.toFixed(1)}
                    </span>
                  ),
                },
                { key: 'known_exploited', header: 'KEV', render: (x: any) => (x.known_exploited ? <Badge tone="crit">KEV</Badge> : <span className="text-ink-600 text-xs">—</span>) },
                { key: 'status', header: 'Status', render: (x: any) => <StatusBadge value={x.status} /> },
                {
                  key: 'action',
                  header: 'Action',
                  render: (x: any) => (
                    <Button
                      size="sm"
                      variant={x.status === 'open' ? (x.auto_fixable ? 'default' : 'secondary') : 'ghost'}
                      onClick={(e) => {
                        e.stopPropagation()
                        setSel(x)
                      }}
                    >
                      {x.status === 'open' ? (x.auto_fixable ? 'Auto-Fix' : 'Remediate') : 'Details'}
                    </Button>
                  ),
                },
              ]}
            />
          </Card>
        </TabsContent>

        <TabsContent value="catalog">
          <Card>
            <DataTable
              rows={patches ?? []}
              rowKey={(p: any) => p.id}
              columns={[
                { key: 'id', header: 'KB / Patch ID', render: (p: any) => <span className="font-mono text-xs font-semibold text-ink-100">{p.id}</span> },
                { key: 'name', header: 'Category', render: (p: any) => <Badge tone="ok">{p.name}</Badge> },
                { key: 'software', header: 'Component', render: (p: any) => <span className="text-xs text-ink-300">{p.compatible_os?.[0] ?? p.software}</span> },
                {
                  key: 'installed',
                  header: 'Installed Date',
                  render: (p: any) => (
                    <span className="font-mono text-xs text-ink-200">
                      {p.config_changes?.installed_on
                        ? new Date(p.config_changes.installed_on * 1000).toLocaleDateString()
                        : 'Pre-installed (OS Image)'}
                    </span>
                  ),
                },
                { key: 'by', header: 'Installed By', render: (p: any) => <span className="font-mono text-xs text-ink-400">{p.config_changes?.installed_by ?? 'SYSTEM'}</span> },
                { key: 'sha256', header: 'Verification SHA-256', render: (p: any) => <span className="font-mono text-[10.5px] text-ink-400">{p.sha256.slice(0, 20)}…</span> },
              ]}
            />
          </Card>
        </TabsContent>
      </Tabs>

      {/* Interactive Remediation & Playbook Drawer */}
      <Sheet
        open={!!activeSel}
        onOpenChange={(o) => {if(!o){setSel(null);if(params.has("id"))setParams({}, {replace:true})}}}
        title={activeSel ? `${activeSel.id} · ${activeSel.cve}` : ''}
        subtitle={activeSel?.title}
        width="max-w-2xl"
      >
        {activeSel && <FindingRemediationSheet item={activeSel} onChanged={reload} />}
      </Sheet>
    </div>
  )
}

function FindingRemediationSheet({ item, onChanged }: { item: any; onChanged: () => void }) {
  const [busy, setBusy] = React.useState<string | null>(null)
  const [note, setNote] = React.useState('')
  const [err, setErr] = React.useState<string | null>(null)
  const {production}=usePermissions()
  const [recorded, setRecorded] = React.useState(false)
  const [copied, setCopied] = React.useState(false)

  const runAction = async (action: 'remediate' | 'mitigate' | 'reopen') => {
    setBusy(action)
    setErr(null)
    setRecorded(false)
    try {
      await api(`/api/vulnerabilities/${encodeURIComponent(item.id)}/action`, {
        method: 'POST',
        json: { action, note: note.trim() || undefined },
      })
      setRecorded(action === 'mitigate')
      onChanged()
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setBusy(null)
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <SeverityBadge value={sevOf(item.cvss)} />
        <StatusBadge value={item.status} />
        {item.known_exploited && <Badge tone="crit">CISA KEV / Active Exposure</Badge>}
        <Badge tone={DOMAIN_META[item.domain]?.tone ?? 'neutral'}>
          {DOMAIN_META[item.domain]?.label ?? item.domain}
        </Badge>
      </div>

      <div className="rounded-xl border border-ink-750 bg-ink-900/60 p-3.5">
        <KV k="Affected CI" v={item.asset_hostname ?? item.asset_id} mono />
        <KV k="Asset ID" v={item.asset_id} mono />
        <KV k="Component / Surface" v={item.software} />
        <KV k="Observed Configuration" v={item.installed_version} mono />
        <KV k="Target Hardened State" v={item.fixed_version} />
        <KV k="CVSS / Exploitability" v={`CVSS ${item.cvss} · EPSS ${(item.exploitability * 100).toFixed(0)}%`} mono />
        <KV k="MITRE ATT&CK" v={item.cve} mono />
      </div>

      {/* CLI Remediation Runbook */}
      <div className="rounded-xl border border-accent/30 bg-ink-950/90 p-3.5 space-y-2">
        <div className="flex items-center justify-between">
          <span className="flex items-center gap-1.5 text-xs font-semibold text-ink-100">
            <Terminal className="size-4 text-accent" />Verified Remediation Command / Runbook
          </span>
          <Button
            size="sm"
            variant="ghost"
            onClick={() => {
              navigator.clipboard?.writeText(item.runbook_cmd ?? '')
              setCopied(true)
              window.setTimeout(() => setCopied(false), 1800)
            }}
          >
            {copied ? <><Check className="size-3.5 text-ok" />Copied</> : <><Copy className="size-3.5" />Copy guidance</>}
          </Button>
        </div>
        <pre className="overflow-x-auto rounded-lg border border-ink-800 bg-[#080a12] p-3 font-mono text-xs text-accent whitespace-pre-wrap break-all">
          {item.runbook_cmd}
        </pre>
      </div>

      {/* Interactive Remediation / Mitigation Controls */}
      {production ? <p className="text-sm text-ink-300">Observation only · {item.status}</p> : item.status === 'open' ? (
        <div className="rounded-xl border border-ink-750 bg-ink-900/60 p-4 space-y-3">
          <div className="text-xs font-semibold text-ink-100">Execute Remediation or Record Compensating Control</div>
          <Input
            placeholder="Optional change ticket / compensating control note (e.g., Restricted at upstream VPC firewall)"
            value={note}
            onChange={(e) => setNote(e.target.value)}
          />
          <div className="flex flex-wrap items-center gap-2">
            {item.auto_fixable && (
              <Button variant="success" disabled={!!busy} onClick={() => runAction('remediate')}>
                {busy === 'remediate' ? <Loader2 className="animate-spin" /> : <Zap />}
                Auto-Remediate & Verify Now
              </Button>
            )}
            <Button variant="secondary" disabled={!!busy} onClick={() => runAction('mitigate')}>
              {busy === 'mitigate' ? <Loader2 className="animate-spin" /> : <ShieldCheck />}
              Record Proposed Control
            </Button>
          </div>
          {!item.auto_fixable && (
            <p className="text-[11px] text-ink-400">
              <ShieldAlert className="mr-1 inline size-3.5 text-warn" />
              Proposed controls are recorded as evidence. The finding stays open until a correction is verified.
            </p>
          )}
          {err && <div className="rounded-md border border-crit/40 bg-crit/10 px-3 py-2 text-xs text-crit">{err}</div>}
          {recorded && <p role="status" className="text-xs text-ink-300">Control proposal recorded. The finding remains open.</p>}
        </div>
      ) : (
        <div className="rounded-xl border border-ok/30 bg-ok/[0.06] p-4 space-y-3">
          <div className="flex items-center justify-between">
            <span className="flex items-center gap-1.5 text-xs font-semibold text-ok">
              <CheckCircle2 className="size-4" />
              Finding is {item.status.toUpperCase()}
            </span>
            <Button size="sm" variant="outline" disabled={!!busy} onClick={() => runAction('reopen')}>
              Reopen for Verification
            </Button>
          </div>
          {item.closed_evidence && <JsonView data={item.closed_evidence} maxHeight="max-h-48" />}
        </div>
      )}
    </div>
  )
}
