import { Shield } from 'lucide-react'
import * as React from 'react'
import { CartesianGrid, Line, LineChart, ReferenceDot, ReferenceLine, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { cn } from '@/lib/utils'

/* --------------------------------------------------------------------------
 * 1. Row 2 Left: Findings Types & Severity Gradient Bars + Glowing Donut Ring
 * -------------------------------------------------------------------------- */
const SEV_COLORS: Record<string, string> = {
  critical: '#f43f5e',
  high: '#fb923c',
  medium: '#fbbf24',
  low: '#34d399',
  informational: '#fe4a23',
  unknown: '#818cf8',
}

export function SeverityAndTypePanel({
  byType,
  bySeverity,
}: {
  byType: { label: string; count: number; tone?: string }[]
  bySeverity: Record<string, number>
}) {
  const maxType = Math.max(1, ...byType.map((x) => x.count))
  const sevEntries = [
    { key: 'critical', label: 'Critical', val: bySeverity.critical ?? 0 },
    { key: 'high', label: 'High', val: bySeverity.high ?? 0 },
    { key: 'medium', label: 'Medium', val: bySeverity.medium ?? 0 },
    { key: 'low', label: 'Low', val: bySeverity.low ?? 0 },
    { key: 'informational', label: 'Informational', val: bySeverity.informational ?? 0 },
    { key: 'unknown', label: 'Unknown', val: bySeverity.unknown ?? 0 },
  ]
  const maxSev = Math.max(1, ...sevEntries.map((s) => s.val))
  const donutItems = sevEntries
  const totalDonut = donutItems.reduce((acc, s) => acc + s.val, 0)

  // Build SVG arc segments for the donut ring
  const R = 56
  const C = 2 * Math.PI * R
  let offset = 0
  const arcs = donutItems.map((item) => {
    const frac = totalDonut ? item.val / totalDonut : 0
    const len = frac * C
    const seg = { ...item, dashArray: `${len} ${C - len}`, dashOffset: -offset }
    offset += frac * C
    return seg
  })

  return (
    <div className="grid gap-5 md:grid-cols-[minmax(0,1.45fr)_minmax(0,1fr)] items-center">
      <div className="space-y-4 min-w-0">
        <div>
          <div className="mb-2.5 text-[15px] font-semibold text-ink-100">Findings & Exposures by Domain</div>
          <div className="space-y-2">
            {byType.map((t, idx) => {
              const pct = (t.count / maxType) * 100
              const grad =
                idx === 0
                  ? 'from-[#fb923c] via-[#f97316] to-[#ef4444]'
                  : idx === 1
                    ? 'from-[#f59e0b] to-[#f43f5e]'
                    : idx === 2
                      ? 'from-[#fb7185] to-[#e11d48]'
                      : 'from-[#a78bfa] to-[#ec4899]'
              return (
                <div key={t.label} className="grid grid-cols-[minmax(0,1.6fr)_24px_minmax(42px,1fr)] items-center gap-2 text-[13px]">
                  <span className="truncate text-ink-300" title={t.label}>{t.label}</span>
                  <span className="font-mono text-right font-semibold text-ink-100 tabular-nums">{String(t.count).padStart(2, '0')}</span>
                  <div className="h-2 rounded-full bg-ink-800/90 overflow-hidden">
                    <div className={cn('h-full rounded-full bg-gradient-to-r transition-all duration-700', grad)} style={{ width: `${pct}%` }} />
                  </div>
                </div>
              )
            })}
          </div>
        </div>

        <div className="pt-1 border-t border-ink-750/70">
          <div className="mb-2.5 text-[15px] font-semibold text-ink-100">Findings Severity Breakdown</div>
          <div className="space-y-1.5">
            {sevEntries.map((s) => {
              const pct = (s.val / maxSev) * 100
              return (
                <div key={s.key} className="grid grid-cols-[minmax(0,1.6fr)_24px_minmax(42px,1fr)] items-center gap-2 text-[13px]">
                  <span className="truncate text-ink-300">{s.label}</span>
                  <span className="font-mono text-right font-semibold text-ink-100 tabular-nums">{String(s.val).padStart(2, '0')}</span>
                  <div className="h-2 rounded-full bg-ink-800/90 overflow-hidden">
                    <div
                      className="h-full rounded-full bg-gradient-to-r from-[#818cf8] via-[#8d5cfc] to-[#c084fc] transition-all duration-700"
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                </div>
              )
            })}
          </div>
        </div>
      </div>

      <div className="grid justify-items-center gap-4">
        <div className="relative grid place-items-center">
          <svg width="156" height="156" viewBox="0 0 156 156" className="-rotate-90" aria-hidden>
            <circle cx="78" cy="78" r={R} fill="none" stroke="#303030" strokeWidth="14"/>
            {arcs.map(a=><circle key={a.key} cx="78" cy="78" r={R} fill="none" stroke={SEV_COLORS[a.key]}
              strokeWidth="14" strokeDasharray={a.dashArray} strokeDashoffset={a.dashOffset}/>)}
          </svg>
          <div className="absolute text-center"><strong className="text-3xl">{totalDonut}</strong><p className="text-xs text-ink-300">Active findings</p></div>
        </div>
        <div className="grid w-full max-w-48 gap-2 text-[13px]">
          {donutItems.map(d=><div key={d.key} className="flex items-center gap-2">
            <span className="size-2 rounded-full" style={{background:SEV_COLORS[d.key]}}/>{d.label}
            <span className="flex-1 border-b border-dotted border-ink-600"/>{d.val}
          </div>)}
        </div>
      </div>
    </div>
  )
}

export function TopEntitiesCapsuleChart({
  entities,
  onSelect,
}: {
  entities: { id: string; hostname: string; risk_score: number; tier: string }[]
  onSelect?: (id: string) => void
}) {
  const items = entities.slice(0, 8)
  const maxVal = Math.max(100, ...items.map((x) => x.risk_score))
  const top = items[0]

  return (
    <div className="relative flex h-[220px] flex-col justify-end pt-7">
      {top && (
        <div className="pointer-events-none absolute right-2 top-0 z-10 rounded-xl bg-white px-2.5 py-1 text-center shadow-[0_6px_20px_rgba(139,92,246,0.35)]">
          <div className="font-mono text-xs font-extrabold text-[#111424]">{top.risk_score}.0</div>
          <div className="text-[9px] font-semibold text-[#4c5578] truncate max-w-[96px]">#1 {top.hostname}</div>
        </div>
      )}

      <div className="relative flex flex-1 items-end justify-between gap-2 border-b border-ink-750 pb-2 pl-7 pr-1">
        {/* Y-axis labels + dashed grid */}
        {[100, 75, 50, 25].map((lvl) => (
          <div
            key={lvl}
            className="pointer-events-none absolute left-0 right-0 flex items-center gap-2"
            style={{ bottom: `${(lvl / maxVal) * 86}%` }}
          >
            <span className="w-5 text-right font-mono text-[9.5px] text-ink-500">{lvl}</span>
            <div className="flex-1 border-b border-dashed border-ink-800" />
          </div>
        ))}

        {items.map((e, idx) => {
          const hPct = (e.risk_score / maxVal) * 88
          const isTop = idx === 0
          return (
            <button
              key={e.id}
              type="button"
              onClick={() => onSelect?.(e.id)}
              title={`${e.hostname} · Risk ${e.risk_score}/100`}
              className="group relative z-10 flex h-full flex-1 cursor-pointer flex-col items-center justify-end"
            >
              <div
                className={cn(
                  'w-2.5 md:w-3 rounded-full transition-all duration-500 group-hover:scale-110',
                  isTop
                    ? 'bg-gradient-to-t from-[#6366f1] via-[#8d5cfc] to-[#f43f5e] shadow-[0_0_12px_rgba(244,63,94,0.45)]'
                    : 'bg-gradient-to-t from-[#4f46e5] via-[#818cf8] to-[#a5b4fc]',
                )}
                style={{ height: `${hPct}%` }}
              />
            </button>
          )
        })}
      </div>

      <div className="mt-1.5 flex items-center justify-between gap-1 pl-7 pr-1">
        {items.map((e) => (
          <span key={e.id} className="flex-1 truncate text-center text-[9.5px] text-ink-400" title={e.hostname}>
            {e.hostname.replace(/^gcp-vm-.*?-/, '').slice(0, 7)}
          </span>
        ))}
      </div>
    </div>
  )
}

/* --------------------------------------------------------------------------
 * 4. Row 3 Col 2: Distribution by Source (3-Segment Donut + Center Shield)
 * -------------------------------------------------------------------------- */
export function SourceDistributionDonut({
  cloudPct,
  endpointPct,
  identityPct,
}: {
  cloudPct: number
  endpointPct: number
  identityPct: number
}) {
  const R = 54
  const C = 2 * Math.PI * R
  const segs = [
    { label: 'Endpoint', pct: endpointPct, color: '#8d5cfc' },
    { label: 'Cloud (GCP)', pct: cloudPct, color: '#fb923c' },
    { label: 'Identity', pct: identityPct, color: '#6366f1' },
  ]
  let off = 0
  const arcs = segs.map((s) => {
    const len = (s.pct / 100) * C
    const out = { ...s, dashArray: `${len} ${C - len}`, dashOffset: -off }
    off += len
    return out
  })

  return (
    <div className="flex h-[220px] flex-col justify-between">
      <div className="flex flex-wrap items-center justify-center gap-3 text-[10.5px]">
        <span className="flex items-center gap-1 text-ink-300"><span className="size-2 rounded-full bg-[#8d5cfc]" />Defender / Endpoint</span>
        <span className="flex items-center gap-1 text-ink-300"><span className="size-2 rounded-full bg-[#fb923c]" />Cloud (GCP)</span>
        <span className="flex items-center gap-1 text-ink-300"><span className="size-2 rounded-full bg-[#6366f1]" />Identity</span>
      </div>

      <div className="grid grid-cols-[1fr_auto_1fr] items-center gap-2 my-auto">
        <div className="space-y-3 text-left">
          <div>
            <div className="font-mono text-xl font-bold text-ink-100">{identityPct}%</div>
            <div className="text-[10px] leading-tight text-ink-400">Telemetry of<br />Identity & Net</div>
          </div>
          <div>
            <div className="font-mono text-xl font-bold text-ink-100">{cloudPct}%</div>
            <div className="text-[10px] leading-tight text-ink-400">Assets & Flows<br />of Cloud (GCP)</div>
          </div>
        </div>

        <div className="relative grid place-items-center">
          <svg width="142" height="142" viewBox="0 0 142 142" className="-rotate-90">
            <circle cx="71" cy="71" r={R} fill="none" stroke="#1f2538" strokeWidth="15" />
            {arcs.map((a) => (
              <circle
                key={a.label}
                cx="71"
                cy="71"
                r={R}
                fill="none"
                stroke={a.color}
                strokeWidth="15"
                strokeDasharray={a.dashArray}
                strokeDashoffset={a.dashOffset}
              />
            ))}
          </svg>
          <div className="absolute grid size-10 place-items-center rounded-full bg-ink-800/90 border border-ink-600/60 text-ink-100 shadow-inner">
            <Shield className="size-4.5 fill-ink-100 text-ink-100" />
          </div>
        </div>

        <div className="text-right">
          <div className="font-mono text-xl font-bold text-ink-100">{endpointPct}%</div>
          <div className="text-[10px] leading-tight text-ink-400">Telemetry<br />of Endpoint</div>
        </div>
      </div>
    </div>
  )
}

/* --------------------------------------------------------------------------
 * 5. Row 3 Col 3: Incident & Telemetry Trends Overtime (Dual Smooth Spline)
 * -------------------------------------------------------------------------- */
export function IncidentTrendsSpline({
  trends,
}: {
  trends: { window: string; lower: number; higher: number }[]
}) {
  const peak = React.useMemo(() => {
    if (!trends.length) return null
    return trends.reduce((best, cur) => (cur.higher > best.higher ? cur : best), trends[0])
  }, [trends])

  return (
    <div className="flex h-[220px] flex-col justify-between">
      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
        <div className="flex items-center gap-4">
          <span className="flex items-center gap-1.5 text-ink-300"><span className="size-2 rounded-full bg-[#34d399]" />Other severities</span>
          <span className="flex items-center gap-1.5 text-ink-300"><span className="size-2 rounded-full bg-[#f43f5e]" />High and critical</span>
        </div>
        {peak && (
          <span className="rounded-full bg-white px-2.5 py-0.5 font-mono text-[11px] font-bold text-[#111424] shadow">
            Peak {peak.higher} ({peak.window})
          </span>
        )}
      </div>

      <div className="h-[182px] w-full">
        <ResponsiveContainer width="100%" height="100%">
          <LineChart data={trends} margin={{ top: 12, right: 12, left: -16, bottom: 0 }}>
            <CartesianGrid stroke="#1e2438" strokeDasharray="3 3" vertical={false} />
            <XAxis dataKey="window" tick={{ fill: '#7c8aa8', fontSize: 10.5 }} axisLine={false} tickLine={false} />
            <YAxis tick={{ fill: '#7c8aa8', fontSize: 10 }} axisLine={false} tickLine={false} />
            <Tooltip
              contentStyle={{ background: '#171717', border: '1px solid #2b3554', borderRadius: 8, fontSize: 12 }}
              itemStyle={{ color: '#eef2fb' }}
            />
            {peak && <ReferenceLine x={peak.window} stroke="#a4b0ca" strokeDasharray="3 3" />}
            {peak && <ReferenceDot x={peak.window} y={peak.higher} r={4.5} fill="#f43f5e" stroke="#ffffff" strokeWidth={1.5} />}
            <Line type="monotone" dataKey="lower" name="Other severities" stroke="#34d399" strokeWidth={2.4} dot={false} />
            <Line type="monotone" dataKey="higher" name="High and critical" stroke="#f43f5e" strokeWidth={2.4} dot={false} />
          </LineChart>
        </ResponsiveContainer>
      </div>
    </div>
  )
}
