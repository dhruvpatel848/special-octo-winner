import * as T from '@radix-ui/react-tabs'
import * as React from 'react'
import { cn } from '@/lib/utils'

export const Tabs = T.Root
export function TabsList({ className, ...p }: React.ComponentProps<typeof T.List>) {
  return <T.List className={cn('inline-flex max-w-full flex-wrap items-center gap-1 rounded-xl bg-ink-900 p-1', className)} {...p} />
}
export function TabsTrigger({ className, ...p }: React.ComponentProps<typeof T.Trigger>) {
  return <T.Trigger className={cn('rounded-[9px] px-4 py-2 text-sm font-medium text-ink-300 transition-colors hover:text-ink-100 data-[state=active]:bg-ink-750 data-[state=active]:text-ink-100 cursor-pointer', className)} {...p} />
}
export function TabsContent({ className, ...p }: React.ComponentProps<typeof T.Content>) {
  return <T.Content className={cn('mt-4 outline-none', className)} {...p} />
}
