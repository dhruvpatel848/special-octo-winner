import * as React from 'react'
import { cn } from '@/lib/utils'

const tones = {
  neutral: 'bg-ink-700/60 text-ink-200 border-ink-600',
  accent: 'bg-accent/10 text-accent border-accent/30',
  ok: 'bg-ok/10 text-ok border-ok/30',
  warn: 'bg-warn/10 text-warn border-warn/30',
  high: 'bg-high/10 text-high border-high/30',
  crit: 'bg-crit/10 text-crit border-crit/30',
  info: 'bg-info/10 text-info border-info/30',
  violet: 'bg-violet/10 text-violet border-violet/30',
} as const
export type Tone = keyof typeof tones

export function Badge({ tone = 'neutral', className, ...p }: React.HTMLAttributes<HTMLSpanElement> & { tone?: Tone }) {
  return <span className={cn('inline-flex items-center gap-1 whitespace-nowrap rounded-md border px-1.5 py-0.5 text-[11px] font-medium leading-none [&_svg]:size-3', tones[tone], className)} {...p} />
}
