import * as React from 'react'
import { liveStore, type MetricSample } from '@/lib/live'

/** Validated on the dark surface (#0b1324): lightness band, chroma, CVD & normal-vision separation, 3:1 contrast. */
export const SERIES = ['#fe4a23', '#8d5cfc'] as const

export interface Series {
  key: keyof MetricSample
  label: string
  color?: string
}

const DELAY_S = 1.6 // render slightly behind real time so the newest segment never "jumps"

function niceMax(v: number, floor: number) {
  const m = Math.max(v, floor)
  const p = 10 ** Math.floor(Math.log10(m))
  const n = m / p
  const step = n <= 1 ? 1 : n <= 2 ? 2 : n <= 2.5 ? 2.5 : n <= 5 ? 5 : 10
  return step * p
}

/** Catmull-Rom -> cubic Bezier: a smooth curve through every sample (no overshoot at our sampling density). */
function smoothPath(pts: [number, number][]) {
  if (pts.length < 2) return ''
  let d = `M${pts[0][0].toFixed(1)},${pts[0][1].toFixed(1)}`
  for (let i = 0; i < pts.length - 1; i++) {
    const p0 = pts[i - 1] ?? pts[i], p1 = pts[i], p2 = pts[i + 1], p3 = pts[i + 2] ?? p2
    const c1x = p1[0] + (p2[0] - p0[0]) / 6, c1y = p1[1] + (p2[1] - p0[1]) / 6
    const c2x = p2[0] - (p3[0] - p1[0]) / 6, c2y = p2[1] - (p3[1] - p1[1]) / 6
    d += `C${c1x.toFixed(1)},${c1y.toFixed(1)} ${c2x.toFixed(1)},${c2y.toFixed(1)} ${p2[0].toFixed(1)},${p2[1].toFixed(1)}`
  }
  return d
}

function fmt(v: number, unit: string) {
  if (unit === '%') return `${v.toFixed(v < 10 ? 1 : 0)}%`
  if (unit === 'KB/s') return v >= 1024 ? `${(v / 1024).toFixed(1)} MB/s` : `${v.toFixed(v < 10 ? 1 : 0)} KB/s`
  return `${Math.round(v)}${unit ? ' ' + unit : ''}`
}

/**
 * Real-time line chart that scrolls continuously at 60 fps (requestAnimationFrame), with a smoothly
 * easing y-scale, a crosshair + tooltip on hover, and a legend for multi-series charts.
 */
export function LiveChart({ series, unit, windowS = 120, height = 150, floor = 1, max: fixedMax, area = true, title, now: nowValue }: {
  series: Series[]; unit: string; windowS?: number; height?: number; floor?: number; max?: number; area?: boolean; title: string
  now?: (s: MetricSample) => React.ReactNode
}) {
  const wrap = React.useRef<HTMLDivElement>(null)
  const lines = React.useRef<(SVGPathElement | null)[]>([])
  const fills = React.useRef<(SVGPathElement | null)[]>([])
  const grid = React.useRef<(SVGTextElement | null)[]>([])
  const [w, setW] = React.useState(400)
  const [hover, setHover] = React.useState<{ x: number; s: MetricSample } | null>(null)
  const [latest, setLatest] = React.useState<MetricSample | null>(null)
  const yMax = React.useRef(fixedMax ?? floor)
  const PAD_L = 44, PAD_R = 8, PAD_T = 8, PAD_B = 18
  const ih = height - PAD_T - PAD_B

  React.useEffect(() => {
    if (!wrap.current) return
    const ro = new ResizeObserver(([e]) => setW(Math.max(200, e.contentRect.width)))
    ro.observe(wrap.current)
    return () => ro.disconnect()
  }, [])

  React.useEffect(() => {
    let raf = 0
    let lastLatest = 0
    const iw = w - PAD_L - PAD_R
    const frame = () => {
      const data = liveStore.get().metrics
      const right = Date.now() / 1000 - DELAY_S
      const left = right - windowS
      const vis = data.filter((d) => d.t >= left - 3 && d.t <= right + 3)
      if (!fixedMax) {
        const peak = Math.max(0, ...vis.flatMap((d) => series.map((s) => Number(d[s.key]) || 0)))
        const target = niceMax(peak * 1.15, floor)
        yMax.current += (target - yMax.current) * 0.08 // ease the scale instead of snapping
      }
      const ym = yMax.current
      const x = (t: number) => PAD_L + ((t - left) / windowS) * iw
      const y = (v: number) => PAD_T + ih - (Math.min(v, ym * 1.05) / ym) * ih
      series.forEach((s, i) => {
        const pts = vis.map((d) => [x(d.t), y(Number(d[s.key]) || 0)] as [number, number])
        const d = smoothPath(pts)
        lines.current[i]?.setAttribute('d', d)
        if (fills.current[i] && pts.length > 1) {
          fills.current[i]!.setAttribute('d', `${d}L${pts[pts.length - 1][0].toFixed(1)},${PAD_T + ih}L${pts[0][0].toFixed(1)},${PAD_T + ih}Z`)
        }
      })
      grid.current.forEach((el, i) => { if (el) el.textContent = fmt((ym * (3 - i)) / 3, unit) })
      const last = data[data.length - 1]
      if (last && last.t !== lastLatest) {
        lastLatest = last.t
        setLatest(last)
      }
      raf = requestAnimationFrame(frame)
    }
    raf = requestAnimationFrame(frame)
    return () => cancelAnimationFrame(raf)
  }, [w, series, windowS, unit, floor, fixedMax, ih])

  const onMove = (e: React.MouseEvent) => {
    const r = wrap.current!.getBoundingClientRect()
    const px = e.clientX - r.left
    const iw = w - PAD_L - PAD_R
    if (px < PAD_L || px > w - PAD_R) return setHover(null)
    const right = Date.now() / 1000 - DELAY_S
    const t = right - windowS + ((px - PAD_L) / iw) * windowS
    const data = liveStore.get().metrics
    let best: MetricSample | null = null
    for (const d of data) if (!best || Math.abs(d.t - t) < Math.abs(best.t - t)) best = d
    if (best) setHover({ x: PAD_L + ((best.t - (right - windowS)) / windowS) * iw, s: best })
  }

  const gridY = [0, 1, 2, 3].map((i) => PAD_T + (ih * i) / 3)
  const ttLeft = hover ? Math.min(Math.max(hover.x + 10, 0), w - 170) : 0
  return (
    <div className="min-w-0">
      <div className="mb-1.5 flex flex-wrap items-baseline justify-between gap-2">
        <span className="text-xs font-medium text-ink-300">{title}</span>
        <span className="font-mono text-sm tabular-nums text-ink-100">{latest ? (nowValue ? nowValue(latest) : fmt(Number(latest[series[0].key]), unit)) : '—'}</span>
      </div>
      {series.length > 1 && (
        <div className="mb-1 flex flex-wrap gap-3 text-[11px] text-ink-300">
          {series.map((s, i) => (
            <span key={String(s.key)} className="flex items-center gap-1.5">
              <span className="h-0.5 w-3 rounded" style={{ background: s.color ?? SERIES[i] }} />{s.label}
              {latest && <span className="font-mono text-ink-200">{fmt(Number(latest[s.key]), unit)}</span>}
            </span>
          ))}
        </div>
      )}
      <div ref={wrap} className="relative select-none" style={{ height }} onMouseMove={onMove} onMouseLeave={() => setHover(null)}
        role="img" aria-label={`${title}: live chart, last ${windowS} seconds`}>
        <svg width="100%" height={height} viewBox={`0 0 ${w} ${height}`} className="block">
          <defs>
            {series.map((s, i) => (
              <linearGradient key={i} id={`lc-${title.replace(/\W/g, '')}-${i}`} x1="0" x2="0" y1="0" y2="1">
                <stop offset="0%" stopColor={s.color ?? SERIES[i]} stopOpacity={0.28} />
                <stop offset="100%" stopColor={s.color ?? SERIES[i]} stopOpacity={0} />
              </linearGradient>
            ))}
            <clipPath id={`clip-${title.replace(/\W/g, '')}`}><rect x={PAD_L} y={0} width={Math.max(0, w - PAD_L - PAD_R)} height={height} /></clipPath>
          </defs>
          {gridY.map((gy, i) => (
            <g key={i}>
              <line x1={PAD_L} x2={w - PAD_R} y1={gy} y2={gy} stroke="#18253f" strokeWidth={1} />
              <text ref={(el) => { grid.current[i] = el }} x={PAD_L - 6} y={gy + 3} textAnchor="end" fontSize={10} fill="#aaa6a6" className="font-mono" />
            </g>
          ))}
          <text x={PAD_L} y={height - 3} fontSize={10} fill="#aaa6a6">−{windowS}s</text>
          <text x={w - PAD_R} y={height - 3} fontSize={10} fill="#aaa6a6" textAnchor="end">now</text>
          <g clipPath={`url(#clip-${title.replace(/\W/g, '')})`}>
            {area && series.map((_, i) => <path key={`f${i}`} ref={(el) => { fills.current[i] = el }} fill={`url(#lc-${title.replace(/\W/g, '')}-${i})`} />)}
            {series.map((s, i) => (
              <path key={`l${i}`} ref={(el) => { lines.current[i] = el }} fill="none" stroke={s.color ?? SERIES[i]} strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" />
            ))}
          </g>
          {hover && <line x1={hover.x} x2={hover.x} y1={PAD_T} y2={PAD_T + ih} stroke="#aaa6a6" strokeWidth={1} strokeDasharray="3 3" />}
        </svg>
        {hover && (
          <div className="pointer-events-none absolute top-1 z-10 w-40 rounded-md border border-ink-600 bg-ink-850/95 px-2.5 py-1.5 text-[11px] shadow-lg" style={{ left: ttLeft }}>
            <div className="mb-0.5 font-mono text-ink-400">{new Date(hover.s.t * 1000).toLocaleTimeString()}</div>
            {series.map((s, i) => (
              <div key={String(s.key)} className="flex items-center justify-between gap-2">
                <span className="flex items-center gap-1.5 text-ink-300"><span className="size-2 rounded-full" style={{ background: s.color ?? SERIES[i] }} />{s.label}</span>
                <span className="font-mono text-ink-100">{fmt(Number(hover.s[s.key]), unit)}</span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  )
}
