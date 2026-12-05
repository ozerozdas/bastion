import { useEffect, useId, useRef, useState, type ReactNode } from 'react'

import { cn } from '../lib/utils'

export type PillTone = 'accent' | 'warning' | 'critical'

const dotClass: Record<PillTone, string> = {
  accent: 'bg-accent',
  warning: 'bg-medium',
  critical: 'bg-critical',
}

/**
 * BarPill is a status pill in the Rail layout's top bar. With children it is a
 * button that opens them in a popover under the pill (Escape or a click
 * outside closes it, Escape returns focus); without children it only shows
 * the status. icon replaces the coloured dot, e.g. with a spinner.
 */
export function BarPill({
  label,
  tone = 'accent',
  icon,
  children,
}: {
  label: string
  tone?: PillTone
  icon?: ReactNode
  children?: ReactNode
}) {
  const [open, setOpen] = useState(false)
  const root = useRef<HTMLDivElement>(null)
  const button = useRef<HTMLButtonElement>(null)
  const panelId = useId()

  useEffect(() => {
    if (!open) return
    function onPointer(event: PointerEvent) {
      if (!root.current?.contains(event.target as Node)) setOpen(false)
    }
    function onKey(event: KeyboardEvent) {
      if (event.key !== 'Escape') return
      setOpen(false)
      // Escape elsewhere (e.g. in the top-bar search) must not move focus.
      if (root.current?.contains(document.activeElement)) {
        button.current?.focus()
      }
    }
    document.addEventListener('pointerdown', onPointer)
    document.addEventListener('keydown', onKey)
    return () => {
      document.removeEventListener('pointerdown', onPointer)
      document.removeEventListener('keydown', onKey)
    }
  }, [open])

  const pillClass =
    'notice-in flex h-10 items-center gap-2 rounded-xl border border-border-subtle px-3 text-xs font-medium whitespace-nowrap text-fg'
  const mark = icon ?? (
    <span aria-hidden="true" className={cn('size-1.5 rounded-full', dotClass[tone])} />
  )

  if (children === undefined || children === null) {
    return (
      <div role="status" className={pillClass}>
        {mark}
        {label}
      </div>
    )
  }

  return (
    <div ref={root} className="relative">
      <button
        ref={button}
        type="button"
        aria-expanded={open}
        aria-controls={open ? panelId : undefined}
        onClick={() => setOpen((value) => !value)}
        className={cn(pillClass, 'transition-colors hover:bg-hover')}
      >
        {mark}
        {label}
      </button>
      {open ? (
        <div
          id={panelId}
          className="absolute top-[calc(100%+8px)] right-0 z-30 w-[22rem] shadow-xl">
          {children}
        </div>
      ) : null}
    </div>
  )
}
