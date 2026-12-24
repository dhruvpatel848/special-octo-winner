import * as React from 'react'
import { cn } from '@/lib/utils'

export function Card({ className, ...p }: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cn('workspace-card min-w-0 rounded-[18px] bg-ink-900', className)} {...p} />
}

export function CardHeader({ title, subtitle, icon, actions, className }: {
  title: React.ReactNode; subtitle?: React.ReactNode; icon?: React.ReactNode; actions?: React.ReactNode; className?: string
}) {
  return (
    <div className={cn('flex flex-wrap items-start justify-between gap-3 px-5 pt-5 pb-3', className)}>
      <div className="flex min-w-0 items-center gap-2.5">
        {icon && <div className="text-accent [&_svg]:size-4">{icon}</div>}
        <div className="min-w-0">
          <h3 className="text-[17px] font-semibold tracking-tight text-ink-100">{title}</h3>
          {subtitle && <p className="mt-1 text-[13px] text-ink-400">{subtitle}</p>}
        </div>
      </div>
      {actions && <div className="flex min-w-0 flex-wrap items-center gap-2">{actions}</div>}
    </div>
  )
}

export function CardBody({ className, ...p }: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cn('p-4', className)} {...p} />
}
