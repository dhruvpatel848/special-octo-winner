import * as React from 'react'
import { cn } from '@/lib/utils'

export const Input = React.forwardRef<HTMLInputElement, React.InputHTMLAttributes<HTMLInputElement>>(({ className, ...p }, ref) => (
  <input ref={ref} className={cn('h-8 w-full rounded-md border border-ink-600 bg-ink-900 px-2.5 text-[13px] text-ink-100 placeholder:text-ink-400 focus:border-accent/60 focus:outline-none', className)} {...p} />
))
Input.displayName = 'Input'

export function Select({ className, children, ...p }: React.SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <select className={cn('h-8 cursor-pointer rounded-md border border-ink-600 bg-ink-900 px-2 text-[13px] text-ink-100 focus:border-accent/60 focus:outline-none', className)} {...p}>
      {children}
    </select>
  )
}
