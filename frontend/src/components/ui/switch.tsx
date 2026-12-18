import * as S from '@radix-ui/react-switch'
import * as React from 'react'
import { cn } from '@/lib/utils'

export function Switch({ className, ...p }: React.ComponentProps<typeof S.Root>) {
  return (
    <S.Root className={cn('relative h-5 w-9 shrink-0 cursor-pointer rounded-full border border-ink-600 bg-ink-700 transition-colors data-[state=checked]:border-accent/50 data-[state=checked]:bg-accent/30 disabled:cursor-not-allowed disabled:opacity-50', className)} {...p}>
      <S.Thumb className="block size-3.5 translate-x-0.5 rounded-full bg-ink-200 transition-transform data-[state=checked]:translate-x-[18px] data-[state=checked]:bg-accent" />
    </S.Root>
  )
}
