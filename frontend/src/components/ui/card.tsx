import * as React from 'react'
import { cn } from '@/lib/utils'

export function Card({ className, ...p }: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cn('rounded-xl border border-ink-700/80 bg-ink-850/80 backdrop-blur-sm shadow-[0_1px_0_0_rgba(255,255,255,0.02)_inset]', className)} {...p} />
}

export function CardHeader({ title, subtitle, icon, actions, className }: {
  title: React.ReactNode; subtitle?: React.ReactNode; icon?: React.ReactNode; actions?: React.ReactNode; className?: string
}) {
  return (
    <div className={cn('flex items-start justify-between gap-3 border-b border-ink-700/70 px-4 py-3', className)}>
      <div className="flex min-w-0 items-center gap-2.5">
        {icon && <div className="text-accent [&_svg]:size-4">{icon}</div>}
        <div className="min-w-0">
          <h3 className="truncate text-[13px] font-semibold tracking-wide text-ink-100">{title}</h3>
          {subtitle && <p className="truncate text-xs text-ink-400">{subtitle}</p>}
        </div>
      </div>
      {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
    </div>
  )
}

export function CardBody({ className, ...p }: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cn('p-4', className)} {...p} />
}
