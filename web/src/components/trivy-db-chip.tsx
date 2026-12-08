import { useQuery } from '@tanstack/react-query'

import { trivyDBQuery, useDownloadTrivyDB } from '../api/trivy-db'
import { useT } from '../lib/i18n'
import { trivyDBView } from '../lib/trivy-db'
import { BarPill } from './bar-pill'
import { Button } from './ui/button'

/**
 * TrivyDBPill is the Rail layout's top-bar form of the chip: a short pill that
 * opens the full card (download or retry) in a popover; while downloading it
 * is a plain status with a spinner.
 */
export function TrivyDBPill() {
  const t = useT()
  const { data } = useQuery(trivyDBQuery)
  const view = trivyDBView(data)

  switch (view.kind) {
    case 'missing':
      return (
        <BarPill label={t('trivyDb.pill.missing')} tone="warning">
          <TrivyDBChip />
        </BarPill>
      )
    case 'failed':
      return (
        <BarPill label={t('trivyDb.pill.failed')} tone="critical">
          <TrivyDBChip />
        </BarPill>
      )
    case 'downloading':
      return (
        <BarPill
          label={t('trivyDb.pill.downloading')}
          icon={
            <span
              aria-hidden="true"
              className="size-3 shrink-0 rounded-full border-2 border-border-strong border-t-accent motion-safe:animate-spin"
            />
          }
        />
      )
    case 'hidden':
      return null
  }
}

/**
 * TrivyDBChip is the sidebar's vulnerability DB line, above the version chip.
 *
 * It only reads the cached status on load; the ~1.7 GB download starts when the
 * user asks for it (or when a scan needs the DB, which the API reports here).
 */
export function TrivyDBChip() {
  const t = useT()
  const { data } = useQuery(trivyDBQuery)
  const download = useDownloadTrivyDB()
  const view = trivyDBView(data)

  switch (view.kind) {
    case 'missing':
      return (
        <section
          aria-label={t('trivyDb.aria')}
          className="flex flex-col gap-1.5 rounded-lg border border-border-subtle bg-surface p-2.5"
        >
          <p className="text-xs font-medium">{t('trivyDb.missing')}</p>
          <Button
            type="button"
            size="sm"
            variant="outline"
            className="self-start"
            aria-label={t('trivyDb.downloadAria')}
            onClick={() => download.mutate()}
            disabled={download.isPending}
          >
            {t('trivyDb.download')}
          </Button>
        </section>
      )

    case 'downloading':
      return (
        <div
          role="status"
          aria-label={t('trivyDb.downloadingAria')}
          className="flex items-center gap-2 rounded-lg border border-border-subtle py-2.5 pr-2 pl-3"
        >
          <span
            aria-hidden="true"
            className="size-3 shrink-0 rounded-full border-2 border-border-strong border-t-accent motion-safe:animate-spin"
          />
          <span className="min-w-0 font-mono text-[0.6875rem] text-muted">
            {t('trivyDb.downloading')}
            {view.fromScan ? t('trivyDb.fromScan') : ''}
          </span>
        </div>
      )

    case 'failed':
      return (
        <section
          aria-label={t('trivyDb.aria')}
          className="flex flex-col gap-1.5 rounded-lg border border-border-subtle bg-surface p-2.5"
        >
          <p className="text-xs font-medium text-critical">
            {t('trivyDb.failed')}
          </p>
          {view.error ? (
            <p
              className="min-w-0 truncate font-mono text-[0.625rem] text-muted"
              title={view.error}
            >
              {view.error}
            </p>
          ) : null}
          <Button
            type="button"
            size="sm"
            variant="outline"
            className="self-start"
            aria-label={t('trivyDb.retryAria')}
            onClick={() => download.mutate()}
            disabled={download.isPending}
          >
            {t('trivyDb.retry')}
          </Button>
        </section>
      )

    case 'hidden':
      return null
  }
}
