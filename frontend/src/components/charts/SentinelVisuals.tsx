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
  informational: '#38bdf8',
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
    { key: 'unknown', label: 'Unknown / Rogue', val: bySeverity.unknown ?? 0 },
  ]
  const maxSev = Math.max(1, ...sevEntries.map((s) => s.val))
  const donutItems = sevEntries.filter((s) => s.key !== 'informational')
  const totalDonut = Math.max(1, donutItems.reduce((acc, s) => acc + s.val, 0))

  // Build SVG arc segments for the donut ring
  const R = 56
  const C = 2 * Math.PI * R
  let offset = 0
  const arcs = donutItems.map((item) => {
    const frac = item.val / totalDonut
    const len = Math.max(frac > 0 ? 4 : 0, frac * C)
    const seg = { ...item, dashArray: `${len} ${C - len}`, dashOffset: -offset }
    offset += frac * C
    return seg
  })

  return (
    <div className="grid gap-5 md:grid-cols-[1.25fr_0.95fr] items-center">
      <div className="space-y-4 min-w-0">
        <div>
          <div className="mb-2.5 text-[12.5px] font-semibold text-ink-100">Findings & Exposures by Domain</div>
          <div className="space-y-2">
            {byType.map((t, idx) => {
              const pct = Math.max(8, Math.round((t.count / maxType) * 100))
              const grad =
                idx === 0
                  ? 'from-[#fb923c] via-[#f97316] to-[#ef4444]'
                  : idx === 1
                    ? 'from-[#f59e0b] to-[#f43f5e]'
                    : idx === 2
                      ? 'from-[#fb7185] to-[#e11d48]'
                      : 'from-[#a78bfa] to-[#ec4899]'
              return (
                <div key={t.label} className="grid grid-cols-[128px_28px_1fr] items-center gap-2 text-[11.5px]">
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
          <div className="mb-2.5 text-[12.5px] font-semibold text-ink-100">Findings Severity Breakdown</div>
          <div className="space-y-1.5">
            {sevEntries.map((s) => {
              const pct = Math.max(6, Math.round((s.val / maxSev) * 100))
              return (
                <div key={s.key} className="grid grid-cols-[128px_28px_1fr] items-center gap-2 text-[11.5px]">
                  <span className="truncate text-ink-300">{s.label}</span>
                  <span className="font-mono text-right font-semibold text-ink-100 tabular-nums">{String(s.val).padStart(2, '0')}</span>
                  <div className="h-2 rounded-full bg-ink-800/90 overflow-hidden">
                    <div
                      className="h-full rounded-full bg-gradient-to-r from-[#818cf8] via-[#8b5cf6] to-[#c084fc] transition-all duration-700"
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                </div>
              )
            })}
          </div>
        </div>
      </div>

      {/* Right column: Glowing Active Severity Donut + Dotted Legend */}
      <div className="flex flex-col items-center justify-between gap-4">
        <div className="relative grid place-items-center">
          <svg width="154" height="154" viewBox="0 0 154 154" className="-rotate-90 drop-shadow-[0_0_16px_rgba(139,92,246,0.22)]">
            <circle cx="77" cy="77" r={R} fill="none" stroke="#1f2538" strokeWidth="14" />
            {arcs.map((a) => (
              <circle
                key={a.key}
                cx="77"
                cy="77"
                r={R}
                fill="none"
                stroke={SEV_COLORS[a.key]}
                strokeWidth="14"
                strokeDasharray={a.dashArray}
                strokeDashoffset={a.dashOffset}
                strokeLinecap="butt"
              />
            ))}
          </svg>
          <div className="absolute inset-0 flex flex-col items-center justify-center text-center px-5">
            <span className="text-[11px] font-semibold leading-tight text-ink-100">Active Findings</span>
            <span className="text-[10.5px] text-ink-400">by Severity</span>
            <span className="mt-0.5 font-mono text-sm font-bold text-accent">{totalDonut}</span>
          </div>
        </div>

        <div className="w-full max-w-[195px] space-y-1.5 text-[11.5px]">
          {donutItems.map((d) => (
            <div key={d.key} className="flex items-center gap-1.5">
              <span className="size-2 shrink-0 rounded-full" style={{ backgroundColor: SEV_COLORS[d.key] }} />
              <span className="text-ink-300 shrink-0">{d.label.split(' ')[0]}</span>
              <span className="flex-1 border-b border-dotted border-ink-600/80 translate-y-[-2px]" />
              <span className="font-mono font-semibold text-ink-100 tabular-nums">{d.val}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}

/* --------------------------------------------------------------------------
 * 2. Row 2 Right: Geo-Based Threat & Cloud Region Heatmap (World SVG)
 * -------------------------------------------------------------------------- */
type GeoSpot = {
  region: string
  city: string
  country: string
  lat: number
  lon: number
  assets: number
  threats: number
  max_risk: number
  intensity: 'limited' | 'lower' | 'mid' | 'higher'
}

// Equirectangular projection into 480x240 SVG viewport
function project(lat: number, lon: number): { x: number; y: number } {
  const x = ((lon + 180) / 360) * 460 + 10
  const y = ((90 - lat) / 180) * 210 + 15
  return { x, y }
}

export function GeoThreatHeatmap({ spots }: { spots: GeoSpot[] }) {
  const [hover, setHover] = React.useState<GeoSpot | null>(null)
  const totalThreats = spots.reduce((a, b) => a + b.threats, 0)
  const totalAssets = spots.reduce((a, b) => a + b.assets, 0)

  // Always include baseline global cloud monitoring POPs alongside live discovered GCP & socket regions
  const displaySpots: GeoSpot[] = React.useMemo(() => {
    const base: GeoSpot[] = [...spots]
    const hasRegion = (r: string) => base.some((s) => s.region.includes(r))
    if (!hasRegion('us-')) {
      base.push({ region: 'us-central1', city: 'Iowa Cloud Core', country: 'US', lat: 41.2, lon: -95.8, assets: 2, threats: 0, max_risk: 28, intensity: 'limited' })
    }
    if (!hasRegion('eu') && !hasRegion('external')) {
      base.push({ region: 'eu-west3', city: 'Frankfurt Edge', country: 'DE', lat: 50.1, lon: 8.6, assets: 1, threats: 0, max_risk: 35, intensity: 'lower' })
    }
    return base
  }, [spots])

  return (
    <div className="flex h-full flex-col justify-between space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
        <div className="flex items-center gap-3">
          <span className="flex items-center gap-1.5 text-ink-300"><span className="size-2 rounded-full bg-[#22c55e]" />Limited</span>
          <span className="flex items-center gap-1.5 text-ink-300"><span className="size-2 rounded-full bg-[#eab308]" />Lower</span>
          <span className="flex items-center gap-1.5 text-ink-300"><span className="size-2 rounded-full bg-[#f97316]" />Mid level</span>
          <span className="flex items-center gap-1.5 text-ink-300"><span className="size-2 rounded-full bg-[#ef4444]" />Higher</span>
        </div>
        <span className="font-mono text-ink-400">{totalAssets} CIs · {totalThreats} elevated</span>
      </div>

      <div className="relative overflow-hidden rounded-lg border border-ink-800/80 bg-[#0d101b] p-1">
        <div className="text-center text-[11px] font-medium text-ink-300 pt-1">
          No. of Monitored CIs & Regional Threat Density
        </div>
        <svg viewBox="0 0 480 235" className="w-full h-[205px] select-none">
          <defs>
            <radialGradient id="heat-higher" cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor="#ef4444" stopOpacity="0.95" />
              <stop offset="38%" stopColor="#f59e0b" stopOpacity="0.75" />
              <stop offset="72%" stopColor="#22c55e" stopOpacity="0.38" />
              <stop offset="100%" stopColor="#38bdf8" stopOpacity="0" />
            </radialGradient>
            <radialGradient id="heat-mid" cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor="#f97316" stopOpacity="0.9" />
              <stop offset="48%" stopColor="#eab308" stopOpacity="0.6" />
              <stop offset="85%" stopColor="#22c55e" stopOpacity="0.25" />
              <stop offset="100%" stopColor="#22c55e" stopOpacity="0" />
            </radialGradient>
            <radialGradient id="heat-lower" cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor="#eab308" stopOpacity="0.82" />
              <stop offset="55%" stopColor="#22c55e" stopOpacity="0.45" />
              <stop offset="100%" stopColor="#38bdf8" stopOpacity="0" />
            </radialGradient>
            <radialGradient id="heat-limited" cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor="#22c55e" stopOpacity="0.8" />
              <stop offset="65%" stopColor="#38bdf8" stopOpacity="0.3" />
              <stop offset="100%" stopColor="#38bdf8" stopOpacity="0" />
            </radialGradient>
          </defs>

          {/* Subtle coordinate gridlines */}
          {Array.from({ length: 11 }).map((_, i) => (
            <line key={`v-${i}`} x1={20 + i * 44} y1={12} x2={20 + i * 44} y2={225} stroke="#1b2136" strokeWidth="0.7" />
          ))}
          {Array.from({ length: 6 }).map((_, i) => (
            <line key={`h-${i}`} x1={10} y1={22 + i * 38} x2={470} y2={22 + i * 38} stroke="#1b2136" strokeWidth="0.7" />
          ))}

          {/* Stylized World Continents in Sentinel Royal Indigo */}
          <g fill="#353b96" stroke="#4f58c4" strokeWidth="0.6" opacity="0.92">
            {/* North America */}
            <path d="M42,42 L88,34 L126,45 L138,66 L121,92 L104,108 L92,122 L78,112 L66,92 L48,74 Z" />
            {/* Greenland */}
            <path d="M146,24 L176,22 L182,38 L158,44 Z" />
            {/* South America */}
            <path d="M116,130 L146,134 L162,158 L152,192 L134,216 L124,198 L118,162 Z" />
            {/* Europe */}
            <path d="M214,44 L254,36 L278,48 L272,74 L246,82 L222,78 L212,62 Z" />
            {/* Africa */}
            <path d="M214,90 L256,88 L282,108 L286,144 L268,186 L246,192 L234,158 L216,124 Z" />
            {/* Asia + India Subcontinent */}
            <path d="M278,40 L356,32 L418,46 L432,74 L408,104 L378,118 L352,112 L336,134 L322,114 L298,106 L282,82 Z" />
            {/* Southeast Asia / Indonesia */}
            <path d="M362,128 L398,132 L412,146 L374,148 Z" />
            {/* Australia */}
            <path d="M376,162 L422,158 L434,184 L412,202 L380,192 Z" />
          </g>

          {/* Thermal Hotspots */}
          {displaySpots.map((s) => {
            const { x, y } = project(s.lat, s.lon)
            const radius = s.intensity === 'higher' ? 34 : s.intensity === 'mid' ? 28 : s.intensity === 'lower' ? 23 : 18
            return (
              <g
                key={s.region}
                className="cursor-pointer"
                onMouseEnter={() => setHover(s)}
                onMouseLeave={() => setHover(null)}
              >
                <circle cx={x} cy={y} r={radius} fill={`url(#heat-${s.intensity})`} />
                <circle
                  cx={x}
                  cy={y}
                  r={4}
                  fill={s.intensity === 'higher' ? '#ef4444' : s.intensity === 'mid' ? '#f97316' : s.intensity === 'lower' ? '#eab308' : '#22c55e'}
                  stroke="#ffffff"
                  strokeWidth="1.2"
                />
              </g>
            )
          })}
        </svg>

        {/* Bottom regional summary strip / hover tooltip */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-ink-800/80 px-2.5 py-1.5 text-[11px]">
          {hover ? (
            <>
              <span className="font-semibold text-ink-100">{hover.city} ({hover.region})</span>
              <span className="font-mono text-accent">{hover.assets} CIs · {hover.threats} high-risk · peak score {hover.max_risk}</span>
            </>
          ) : (
            <>
              <span className="text-ink-400">Primary GCP Zone: <span className="font-mono text-ink-200">{spots[0]?.region ?? 'asia-south1'}</span> ({spots[0]?.city ?? 'Mumbai, India'})</span>
              <span className="text-ink-400">Hover hotspot for telemetry</span>
            </>
          )}
        </div>
      </div>
    </div>
  )
}

/* --------------------------------------------------------------------------
 * 3. Row 3 Col 1: Top 10 Entities Involved in Incidents / Risk (Capsule Bars)
 * -------------------------------------------------------------------------- */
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
          const hPct = Math.max(12, Math.round((e.risk_score / maxVal) * 88))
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
                    ? 'bg-gradient-to-t from-[#6366f1] via-[#8b5cf6] to-[#f43f5e] shadow-[0_0_12px_rgba(244,63,94,0.45)]'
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
    { label: 'Endpoint', pct: endpointPct, color: '#8b5cf6' },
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
        <span className="flex items-center gap-1 text-ink-300"><span className="size-2 rounded-full bg-[#8b5cf6]" />Defender / Endpoint</span>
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
          <span className="flex items-center gap-1.5 text-ink-300"><span className="size-2 rounded-full bg-[#34d399]" />Lower Severity Baseline</span>
          <span className="flex items-center gap-1.5 text-ink-300"><span className="size-2 rounded-full bg-[#f43f5e]" />Higher Severity Overlay</span>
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
              contentStyle={{ background: '#121624', border: '1px solid #2b3554', borderRadius: 8, fontSize: 12 }}
              itemStyle={{ color: '#eef2fb' }}
            />
            {peak && <ReferenceLine x={peak.window} stroke="#a4b0ca" strokeDasharray="3 3" />}
            {peak && <ReferenceDot x={peak.window} y={peak.higher} r={4.5} fill="#f43f5e" stroke="#ffffff" strokeWidth={1.5} />}
            <Line type="monotone" dataKey="lower" name="Telemetry Baseline" stroke="#34d399" strokeWidth={2.4} dot={false} />
            <Line type="monotone" dataKey="higher" name="High-Risk Overlay" stroke="#f43f5e" strokeWidth={2.4} dot={false} />
          </LineChart>
        </ResponsiveContainer>
      </div>
    </div>
  )
}
