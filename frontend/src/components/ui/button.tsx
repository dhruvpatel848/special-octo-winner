import { Slot } from '@radix-ui/react-slot'
import { cva, type VariantProps } from 'class-variance-authority'
import * as React from 'react'
import { cn } from '@/lib/utils'

const buttonVariants = cva(
  'inline-flex items-center justify-center gap-1.5 rounded-[9px] text-[13px] font-medium transition-colors disabled:pointer-events-none disabled:opacity-40 [&_svg]:size-3.5 [&_svg]:shrink-0 cursor-pointer',
  {
    variants: {
      variant: {
        default: 'glass-action text-white',
        secondary: 'bg-ink-750 text-ink-100 border border-ink-600 hover:bg-ink-700 hover:border-ink-500',
        ghost: 'text-ink-200 hover:bg-ink-750 hover:text-ink-100',
        outline: 'border border-ink-600 text-ink-200 hover:border-accent/60 hover:text-ink-100 bg-transparent',
        success: 'bg-ok/15 text-ok border border-ok/30 hover:bg-ok/25',
        danger: 'bg-crit/15 text-crit border border-crit/30 hover:bg-crit/25',
      },
      size: { default: 'min-h-10 px-4', sm: 'min-h-9 px-3 text-[13px]', lg: 'h-10 px-4 text-sm', icon: 'h-8 w-8' },
    },
    defaultVariants: { variant: 'default', size: 'default' },
  },
)

export interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement>, VariantProps<typeof buttonVariants> {
  asChild?: boolean
}

export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(({ className, variant, size, asChild = false, ...props }, ref) => {
  const Comp = asChild ? Slot : 'button'
  return <Comp className={cn(buttonVariants({ variant, size, className }))} ref={ref} {...props} />
})
Button.displayName = 'Button'
