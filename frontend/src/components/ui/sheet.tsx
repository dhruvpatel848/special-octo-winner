import * as Dialog from '@radix-ui/react-dialog'
import { X } from 'lucide-react'
import * as React from 'react'
import { cn } from '@/lib/utils'

export function Sheet({ open, onOpenChange, title, subtitle, children, width = 'max-w-xl' }: {
  open: boolean; onOpenChange: (o: boolean) => void; title: React.ReactNode; subtitle?: React.ReactNode; children: React.ReactNode; width?: string
}) {
  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-40 bg-ink-950/70 backdrop-blur-[2px] data-[state=open]:animate-in" />
        <Dialog.Content className={cn('fixed right-0 top-0 z-50 flex h-full w-full flex-col border-l border-ink-700 bg-ink-900 shadow-2xl outline-none', width)}>
          <div className="flex items-start justify-between border-b border-ink-700 px-5 py-4">
            <div className="min-w-0">
              <Dialog.Title className="truncate text-base font-semibold text-ink-100">{title}</Dialog.Title>
              {subtitle ? <Dialog.Description className="mt-0.5 text-xs text-ink-400">{subtitle}</Dialog.Description> : <Dialog.Description className="sr-only">details</Dialog.Description>}
            </div>
            <Dialog.Close className="rounded-md p-1 text-ink-300 hover:bg-ink-750 hover:text-ink-100" aria-label="Close"><X className="size-4" /></Dialog.Close>
          </div>
          <div className="flex-1 overflow-y-auto px-5 py-4">{children}</div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  )
}
