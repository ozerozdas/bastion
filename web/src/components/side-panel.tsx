import { useRouterState } from '@tanstack/react-router'
import { useEffect, useId, useRef, type ReactNode } from 'react'

import { useT } from '../lib/i18n'
import { useDrawerFocus } from './drawer-focus'
import { Button } from './ui/button'
import { useDelayedClose } from './ui/presence'

export type SidePanelProps = {
  /** title is the panel's heading and its accessible name. */
  title: string
  onClose: () => void
  children: ReactNode
}

/**
 * SidePanel is a right-hand drawer for content that already exists in a card,
 * so a dense dashboard can open one block at a time. It copies the finding
 * drawer's overlay, focus trap and exit animation; a link inside it closes the
 * panel by navigating, because the panel belongs to the page that opened it.
 */
export function SidePanel({ title, onClose, children }: SidePanelProps) {
  const t = useT()
  const titleId = useId()
  const { close, closing } = useDelayedClose(onClose)
  const { panel, onKeyDown } = useDrawerFocus(close)
  const href = useRouterState({ select: (state) => state.location.href })
  const openedAt = useRef(href)
  const closeRef = useRef(close)
  closeRef.current = close

  // A route change replaces the page under the panel, so the panel must not
  // stay open over it.
  useEffect(() => {
    if (href !== openedAt.current) closeRef.current()
  }, [href])

  return (
    <div className="fixed inset-0 z-40" data-closing={closing ? '' : undefined}>
      <div
        aria-hidden="true"
        onClick={close}
        className="absolute inset-0 overlay-scrim"
      />
      <div
        ref={panel}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        tabIndex={-1}
        onKeyDown={onKeyDown}
        className="panel-side side-panel absolute inset-y-0 right-0 flex w-full max-w-[640px] flex-col gap-4 overflow-y-auto border-l border-border-subtle bg-surface p-5 shadow-xl focus:outline-none"
      >
        <div className="sticky -top-5 z-10 -mx-5 -mt-5 flex items-start gap-3 border-b border-border-subtle bg-surface px-5 pt-5 pb-3">
          <h2 id={titleId} className="min-w-0 text-[0.9375rem] font-semibold break-words">
            {title}
          </h2>
          <Button
            type="button"
            size="sm"
            variant="ghost"
            className="ml-auto shrink-0"
            onClick={close}
          >
            {t('common.close')}
          </Button>
        </div>
        {children}
      </div>
    </div>
  )
}
