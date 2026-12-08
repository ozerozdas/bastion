import { useQuery } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { useState, useSyncExternalStore, type ReactNode } from 'react'

import { assetsQuery } from '../api/assets'
import { ApiError } from '../api/client'
import { connectionsQuery } from '../api/connections'
import {
  dashboardQuery,
  openFindingTotal,
  type AssetRisk,
  type AssetTrend,
  type LastScan,
  type SeverityTotals,
  type TypeTotals,
} from '../api/reports'
import { scansQuery } from '../api/scans'
import { EmptyState } from '../components/empty-state'
import {
  ContainersIcon,
  ProjectsIcon,
  ReportsIcon,
} from '../components/icons'
import {
  SecurityNewsRecommendation,
  SecurityNewsSection,
} from '../components/security-news'
import { BandHeader, BandSummary } from '../components/page-band'
import { SidePanel } from '../components/side-panel'
import { Badge } from '../components/ui/badge'
import { Button, buttonVariants } from '../components/ui/button'
import { InfoTip } from '../components/ui/info-tip'
import { SeverityDonut } from '../components/severity-donut'
import {
  getStartedState,
  isCliStepDone,
  isGetStartedDismissed,
  type GetStartedState,
  type GetStartedStep,
} from '../lib/get-started'
import { useT } from '../lib/i18n'
import {
  cliDonePreference,
  dismissedPreference,
  setPreference,
  subscribePreferences,
} from '../lib/preferences'
import { storedLayout, subscribeAppearance } from '../lib/theme'
import { formatDateTime, relativeTime } from '../lib/time'

/** typeLabels maps the API's type keys to the words shown in the UI. */
const typeLabels: { key: keyof TypeTotals; labelKey: string }[] = [
  { key: 'vulnerability', labelKey: 'type.plural.vulnerability' },
  { key: 'secret', labelKey: 'type.plural.secret' },
  { key: 'outdated', labelKey: 'type.plural.outdated' },
  { key: 'misconfig', labelKey: 'type.plural.misconfig' },
  { key: 'license', labelKey: 'type.plural.license' },
  { key: 'malware', labelKey: 'type.plural.malware' },
  { key: 'sast', labelKey: 'type.plural.sast' },
]

/** statusView maps a scan status to its badge text and tone. */
const statusView: Record<
  LastScan['status'],
  { tone: 'neutral' | 'ok' | 'critical'; labelKey: string }
> = {
  queued: { tone: 'neutral', labelKey: 'scanStatus.queued' },
  running: { tone: 'neutral', labelKey: 'scanStatus.running' },
  succeeded: { tone: 'ok', labelKey: 'scanStatus.succeeded' },
  failed: { tone: 'critical', labelKey: 'scanStatus.failed' },
  canceled: { tone: 'neutral', labelKey: 'scanStatus.canceled' },
}

export function DashboardPage() {
  const t = useT()
  const dashboard = useQuery(dashboardQuery)
  const connections = useQuery(connectionsQuery)
  const assets = useQuery(assetsQuery)
  const scans = useQuery(scansQuery())
  // The dismissals live in localStorage and on the server (#150); subscribing
  // makes a value that arrives from the startup fetch re-render the card.
  const cliDone = useSyncExternalStore(subscribePreferences, () =>
    isCliStepDone(window.localStorage),
  )
  const dismissed = useSyncExternalStore(subscribePreferences, () =>
    isGetStartedDismissed(window.localStorage),
  )
  // Quick actions and the severity donut are Rail-only (#226); Classic keeps
  // the dashboard exactly as it was.
  const layout = useSyncExternalStore(subscribeAppearance, storedLayout)
  // In Rail the four detail cards collapse into summary buttons; this is the
  // one whose full component is open in the side panel.
  const [panel, setPanel] = useState<DashboardPanel | null>(null)

  // The checklist reads only data these three queries already return; while one
  // is still loading the card waits rather than flashing open steps.
  const checklist =
    connections.isSuccess && assets.isSuccess && scans.isSuccess
      ? getStartedState({
          connectionCount: connections.data.length,
          assetCount: assets.data.length,
          hasSucceededScan: scans.data.some(
            (scan) => scan.status === 'succeeded',
          ),
          cliDone,
          dismissed,
        })
      : undefined

  const dismissChecklist = () => {
    setPreference(dismissedPreference, '1')
  }

  const markCliStep = () => {
    setPreference(cliDonePreference, '1')
  }

  // Every page's title lives in its band; the meta line carries what the old
  // header bar showed.
  const band = (meta?: ReactNode) => (
    <BandHeader>
      <BandSummary title={t('nav.dashboard')} meta={meta} />
    </BandHeader>
  )

  if (dashboard.status === 'pending') {
    return (
      <>
        {band()}
        <section className="rounded-card border border-border-subtle bg-surface p-4">
          <p className="text-muted">{t('dashboard.loading')}</p>
        </section>
      </>
    )
  }

  if (dashboard.status === 'error') {
    return (
      <>
        {band()}
        <section className="flex flex-col gap-1 rounded-card border border-border-subtle bg-surface p-4">
          <h2 className="text-[0.8125rem] font-semibold">
            {t('dashboard.failed')}
          </h2>
          <ErrorNote error={dashboard.error} />
        </section>
      </>
    )
  }

  const data = dashboard.data

  // last_scans holds an entry for every asset that has ever been scanned, so an
  // empty list means there is nothing to aggregate yet: explain the next step.
  if (data.last_scans.length === 0) {
    return (
      <>
        {band()}
        <div className="flex flex-col gap-6">
          {layout === 'rail' ? <QuickActions /> : null}
          {checklist?.visible === true ? (
            <GetStartedStrip
              state={checklist}
              onDismiss={dismissChecklist}
              onCliDone={markCliStep}
            />
          ) : null}
          <EmptyState
            title={t('dashboard.noScans.title')}
            body={t('dashboard.noScans.body')}
          >
            {checklist === undefined || checklist.visible ? null : (
              <>
                <Link to="/connections" className={buttonVariants()}>
                  {t('dashboard.connectGithub')}
                </Link>
                <Link
                  to="/repositories"
                  className={buttonVariants({ variant: 'outline' })}
                >
                  {t('dashboard.addLocalPath')}
                </Link>
              </>
            )}
          </EmptyState>
          <SecurityNewsSection />
        </div>
      </>
    )
  }

  const names = assetNames(data.last_scans, data.top_assets)
  const panelTitles: Record<DashboardPanel, string> = {
    riskiest: t('dashboard.riskiest.title'),
    types: t('dashboard.byType.title'),
    trend: t('dashboard.trend.title'),
    scans: t('dashboard.lastScans.title'),
  }

  return (
    <>
      {band(<LatestScan scans={data.last_scans} />)}
      <div className="flex flex-col gap-6">
        {layout === 'rail' ? <QuickActions /> : null}
        {checklist?.visible === true ? (
          <GetStartedStrip
            state={checklist}
            onDismiss={dismissChecklist}
            onCliDone={markCliStep}
          />
        ) : null}
        {layout === 'rail' ? (
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-[minmax(0,1fr)_20rem]">
            <RiskSummary totals={data.totals_by_severity} />
            <section
              aria-labelledby="severity-mix-heading"
              className={`${CARD} flex flex-col gap-4`}
            >
              <SectionHeading
                id="severity-mix-heading"
                title={t('dashboard.donut.title')}
              />
              <SeverityDonut totals={data.totals_by_severity} />
            </section>
          </div>
        ) : (
          <RiskSummary totals={data.totals_by_severity} />
        )}
        {layout === 'rail' ? (
          <SummaryGrid
            topAssets={data.top_assets}
            totalsByType={data.totals_by_type}
            trends={data.trend}
            names={names}
            scans={data.last_scans}
            onOpen={setPanel}
          />
        ) : (
          <>
            <RiskiestProjects assets={data.top_assets} />
            <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
              <FindingsByType totals={data.totals_by_type} />
              <Trend trends={data.trend} names={names} />
            </div>
            <LastScans scans={data.last_scans} />
          </>
        )}
        <SecurityNewsSection />
      </div>
      {layout === 'rail' && panel !== null ? (
        <SidePanel
          title={panelTitles[panel]}
          onClose={() => setPanel(null)}
        >
          {panel === 'riskiest' ? (
            <RiskiestProjects assets={data.top_assets} />
          ) : null}
          {panel === 'types' ? (
            <FindingsByType totals={data.totals_by_type} />
          ) : null}
          {panel === 'trend' ? (
            <Trend trends={data.trend} names={names} />
          ) : null}
          {panel === 'scans' ? <LastScans scans={data.last_scans} /> : null}
        </SidePanel>
      ) : null}
    </>
  )
}

/** DashboardPanel is the summary whose full card is open in the side panel. */
type DashboardPanel = 'riskiest' | 'types' | 'trend' | 'scans'

/**
 * SummaryGrid is the Rail dashboard's compact bottom half: four equal-height
 * buttons, each one key figure and a short preview, opening the full card in a
 * side panel so the page keeps its totals without four long tables.
 */
function SummaryGrid({
  topAssets,
  totalsByType,
  trends,
  names,
  scans,
  onOpen,
}: {
  topAssets: AssetRisk[]
  totalsByType: TypeTotals
  trends: AssetTrend[]
  names: Map<number, string>
  scans: LastScan[]
  onOpen: (panel: DashboardPanel) => void
}) {
  return (
    <div className="grid auto-rows-fr grid-cols-1 gap-3 md:grid-cols-2">
      <RiskiestSummary assets={topAssets} onOpen={() => onOpen('riskiest')} />
      <TypesSummary totals={totalsByType} onOpen={() => onOpen('types')} />
      <TrendSummary
        trends={trends}
        names={names}
        onOpen={() => onOpen('trend')}
      />
      <ScansSummary scans={scans} onOpen={() => onOpen('scans')} />
    </div>
  )
}

/** SummaryCard is the shared button frame; its title is also its accessible name. */
function SummaryCard({
  title,
  onOpen,
  children,
}: {
  title: string
  onOpen: () => void
  children: ReactNode
}) {
  return (
    <button
      type="button"
      aria-label={title}
      onClick={onOpen}
      className="flex h-full w-full flex-col gap-2 rounded-card border border-border-subtle bg-surface px-4 py-3.5 text-left transition-colors hover:border-border-strong hover:bg-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent"
    >
      <span className="text-[0.8125rem] font-semibold">{title}</span>
      {children}
    </button>
  )
}

/** SummaryFigure is the card's one number, with what it counts beside it. */
function SummaryFigure({ value, label }: { value: ReactNode; label: string }) {
  return (
    <span className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
      <span className="text-[1.75rem] leading-none font-semibold tracking-tight tabular-nums">
        {value}
      </span>
      <span className="text-xs text-muted">{label}</span>
    </span>
  )
}

/** SummaryRows holds the preview lines under a figure. */
function SummaryRows({ children }: { children: ReactNode }) {
  return (
    <span className="mt-auto flex flex-col gap-1 text-xs text-muted">
      {children}
    </span>
  )
}

/** SummaryRow is one name and its number, both on one line. */
function SummaryRow({ label, value }: { label: string; value: ReactNode }) {
  return (
    <span className="flex items-baseline justify-between gap-3">
      <span className="truncate">{label}</span>
      <span className="shrink-0 tabular-nums">{value}</span>
    </span>
  )
}

/** SummaryEmpty reuses a full card's empty text in the compact version. */
function SummaryEmpty({ text }: { text: string }) {
  return <span className="text-xs text-muted">{text}</span>
}

/** RiskiestSummary previews the top three projects by score. */
function RiskiestSummary({
  assets,
  onOpen,
}: {
  assets: AssetRisk[]
  onOpen: () => void
}) {
  const t = useT()
  const lead = assets[0]
  return (
    <SummaryCard title={t('dashboard.riskiest.title')} onOpen={onOpen}>
      {lead === undefined ? (
        <SummaryEmpty text={t('dashboard.riskiest.empty')} />
      ) : (
        <>
          <SummaryFigure
            value={lead.score}
            label={t('dashboard.column.score')}
          />
          <SummaryRows>
            {assets.slice(0, 3).map((asset) => (
              <SummaryRow
                key={asset.asset_id}
                label={asset.display_name}
                value={asset.score}
              />
            ))}
          </SummaryRows>
        </>
      )}
    </SummaryCard>
  )
}

/** TypesSummary previews the three largest finding types with a thin bar each. */
function TypesSummary({
  totals,
  onOpen,
}: {
  totals: TypeTotals
  onOpen: () => void
}) {
  const t = useT()
  const rows = typeLabels
    .map((row) => ({ ...row, count: totals[row.key] }))
    .filter((row) => row.count > 0)
    .sort((a, b) => b.count - a.count)
  const lead = rows[0]
  const max = Math.max(1, ...rows.map((row) => row.count))
  return (
    <SummaryCard title={t('dashboard.byType.title')} onOpen={onOpen}>
      {lead === undefined ? (
        <SummaryEmpty text={t('dashboard.byType.empty')} />
      ) : (
        <>
          <SummaryFigure value={lead.count} label={t(lead.labelKey)} />
          <SummaryRows>
            {rows.slice(0, 3).map((row) => (
              <span key={row.key} className="flex items-center gap-2">
                <span className="w-32 shrink-0 truncate">
                  {t(row.labelKey)}
                </span>
                <span
                  aria-hidden="true"
                  className="h-1 flex-1 rounded-full bg-hover"
                >
                  <span
                    className="block h-1 rounded-full bg-accent/60"
                    style={{ width: `${String((row.count / max) * 100)}%` }}
                  />
                </span>
                <span className="shrink-0 tabular-nums">{row.count}</span>
              </span>
            ))}
          </SummaryRows>
        </>
      )}
    </SummaryCard>
  )
}

/** TrendSummary previews the open critical+high total and the three projects driving it. */
function TrendSummary({
  trends,
  names,
  onOpen,
}: {
  trends: AssetTrend[]
  names: Map<number, string>
  onOpen: () => void
}) {
  const t = useT()
  if (trends.length === 0) {
    return (
      <SummaryCard title={t('dashboard.trend.title')} onOpen={onOpen}>
        <SummaryEmpty text={t('dashboard.trend.empty')} />
      </SummaryCard>
    )
  }
  const rows = trends
    .map((trend) => ({
      asset_id: trend.asset_id,
      name:
        names.get(trend.asset_id) ??
        t('asset.fallback', { id: trend.asset_id }),
      count: trend.scans.at(-1)?.critical_high_open ?? 0,
    }))
    .sort((a, b) => b.count - a.count)
  const total = rows.reduce((sum, row) => sum + row.count, 0)
  return (
    <SummaryCard title={t('dashboard.trend.title')} onOpen={onOpen}>
      <SummaryFigure value={total} label={t('dashboard.donut.open')} />
      <SummaryRows>
        {rows.slice(0, 3).map((row) => (
          <SummaryRow key={row.asset_id} label={row.name} value={row.count} />
        ))}
      </SummaryRows>
    </SummaryCard>
  )
}

/** ScansSummary previews how many projects last succeeded or failed, then the newest three. */
function ScansSummary({
  scans,
  onOpen,
}: {
  scans: LastScan[]
  onOpen: () => void
}) {
  const t = useT()
  const succeeded = scans.filter((scan) => scan.status === 'succeeded').length
  const failed = scans.filter((scan) => scan.status === 'failed').length
  // ISO timestamps sort as strings; a scan without one finishes last.
  const latest = [...scans]
    .sort((a, b) => (b.finished_at ?? '').localeCompare(a.finished_at ?? ''))
    .slice(0, 3)
  return (
    <SummaryCard title={t('dashboard.lastScans.title')} onOpen={onOpen}>
      <SummaryFigure
        value={`${String(succeeded)} / ${String(failed)}`}
        label={`${t('scanStatus.succeeded')} / ${t('scanStatus.failed')}`}
      />
      <SummaryRows>
        {latest.map((scan) => {
          const status = statusView[scan.status]
          return (
            <span key={scan.asset_id} className="flex items-center gap-2">
              <span className="min-w-0 flex-1 truncate">
                {scan.display_name}
              </span>
              <Badge tone={status.tone}>{t(status.labelKey)}</Badge>
              <span className="shrink-0 text-faint tabular-nums">
                {scan.finished_at
                  ? relativeTime(scan.finished_at)
                  : t('dashboard.notFinished')}
              </span>
            </span>
          )
        })}
      </SummaryRows>
    </SummaryCard>
  )
}

/** LatestScan says in the page header when the newest scan finished, or that one is running. */
export function LatestScan({ scans }: { scans: LastScan[] }) {
  const t = useT()
  if (scans.some((s) => s.status === 'queued' || s.status === 'running')) {
    return <span className="text-xs text-muted">{t('dashboard.header.scanning')}</span>
  }
  // ISO timestamps sort as strings.
  const newest = scans
    .map((s) => s.finished_at)
    .filter((f): f is string => f !== undefined)
    .sort()
    .at(-1)
  if (!newest) {
    return null
  }
  return (
    <span className="text-xs text-faint tabular-nums" title={formatDateTime(newest)}>
      {t('dashboard.header.lastScan', { when: relativeTime(newest) })}
    </span>
  )
}

// Same frame as RiskSummary so every dashboard block reads as its own card.
const CARD = 'rounded-card border border-border-subtle bg-surface px-4 py-3.5'

/**
 * quickActions are the Rail dashboard's four shortcuts. The colour is the tile
 * tint only; labels come from the nav so the row and the sidebar agree.
 */
const quickActions = [
  {
    to: '/findings',
    labelKey: 'nav.findings',
    icon: ReportsIcon,
    color: 'var(--b-critical)',
  },
  {
    to: '/repositories',
    labelKey: 'nav.repositories',
    icon: ProjectsIcon,
    color: 'var(--b-accent)',
  },
  {
    to: '/containers',
    labelKey: 'nav.containers',
    icon: ContainersIcon,
    color: 'var(--b-low)',
  },
  {
    to: '/reports',
    labelKey: 'nav.reports',
    icon: ReportsIcon,
    color: 'var(--b-medium)',
  },
] as const

/** QuickActions is the Rail-only row of large icon shortcuts near the top. */
function QuickActions() {
  const t = useT()
  return (
    <section
      aria-labelledby="quick-actions-heading"
      className="flex flex-col gap-2.5"
    >
      <h2
        id="quick-actions-heading"
        className="text-[0.8125rem] font-semibold"
      >
        {t('dashboard.quickActions')}
      </h2>
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        {quickActions.map((action) => (
          <Link
            key={action.to}
            to={action.to}
            className="group flex flex-col items-center justify-center gap-2.5 rounded-card border border-border-subtle bg-surface px-3 py-4 text-center transition-colors hover:border-border-strong hover:bg-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent"
          >
            <span
              aria-hidden="true"
              className="grid size-11 place-items-center rounded-full"
              style={{
                background: `color-mix(in oklab, ${action.color} 16%, transparent)`,
                color: action.color,
              }}
            >
              <action.icon width={20} height={20} />
            </span>
            <span className="text-[0.8125rem] font-medium">
              {t(action.labelKey)}
            </span>
          </Link>
        ))}
      </div>
    </section>
  )
}

/** SectionHeading names a block and carries its secondary explanation. */
function SectionHeading({
  id,
  title,
  tip,
}: {
  id: string
  title: string
  tip?: { label: string; content: string }
}) {
  return (
    <div className="flex flex-wrap items-center gap-2">
      <h2 id={id} className="text-[0.8125rem] font-semibold">
        {title}
      </h2>
      {tip === undefined ? null : (
        <InfoTip label={tip.label} content={tip.content} />
      )}
    </div>
  )
}

/**
 * GetStartedStrip is the checklist as one line: progress, the next open step,
 * and a disclosure with every step's own action when it is needed.
 */
function GetStartedStrip({
  state,
  onDismiss,
  onCliDone,
}: {
  state: GetStartedState
  onDismiss: () => void
  onCliDone: () => void
}) {
  const t = useT()
  const [open, setOpen] = useState(false)
  const next = state.steps.find((step) => !step.done)
  const percent = Math.round((state.doneCount / state.total) * 100)
  const linkClass =
    'underline underline-offset-2 hover:text-accent'
  return (
    <section
      aria-labelledby="get-started-heading"
      className="flex flex-col gap-2 rounded-card border border-border-subtle bg-surface px-4 py-2.5"
    >
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <h2 id="get-started-heading" className="text-[0.8125rem] font-semibold">
          {t('dashboard.getStarted.title')}
        </h2>
        <span className="flex items-center gap-2 text-xs text-muted">
          <span
            aria-hidden="true"
            className="h-1 w-16 overflow-hidden rounded-full bg-hover"
          >
            <span
              className="block h-1 rounded-full bg-ok"
              style={{ width: `${String(percent)}%` }}
            />
          </span>
          <span className="tabular-nums">
            {t('dashboard.getStarted.progress', {
              done: state.doneCount,
              total: state.total,
            })}
          </span>
        </span>
        {next === undefined ? null : (
          <span className="text-xs text-muted">
            {t('dashboard.getStarted.next')}{' '}
            <GetStartedStepLink
              step={next}
              onCliDone={onCliDone}
              className={`text-[0.8125rem] ${linkClass}`}
            />
          </span>
        )}
        <div className="ml-auto flex items-center gap-1">
          <Button
            type="button"
            size="sm"
            variant="ghost"
            aria-expanded={open}
            onClick={() => setOpen((shown) => !shown)}
          >
            {t('dashboard.getStarted.steps')}
          </Button>
          <Button type="button" size="sm" variant="ghost" onClick={onDismiss}>
            {t('dashboard.getStarted.dismiss')}
          </Button>
        </div>
      </div>
      {open ? (
        <ol className="flex flex-col gap-2.5 border-t border-border-subtle pt-2.5">
          {state.steps.map((step, index) => (
            <li key={step.id} className="flex items-start gap-2.5">
              <span
                aria-hidden="true"
                className={`mt-0.5 flex size-5 shrink-0 items-center justify-center rounded-full border text-[0.6875rem] tabular-nums ${
                  step.done
                    ? 'border-ok/30 bg-ok/10 text-ok'
                    : 'border-border-strong text-muted'
                }`}
              >
                {step.done ? '✓' : String(index + 1)}
              </span>
              <div className="flex min-w-0 flex-col gap-0.5">
                <div className="flex flex-wrap items-center gap-2">
                  <GetStartedStepLink
                    step={step}
                    onCliDone={onCliDone}
                    className={`text-[0.8125rem] ${linkClass}`}
                  />
                  {step.done ? (
                    <Badge tone="ok">{t('dashboard.getStarted.done')}</Badge>
                  ) : null}
                </div>
                <p className="text-xs text-muted">{step.hint}</p>
              </div>
            </li>
          ))}
        </ol>
      ) : null}
      <SecurityNewsRecommendation />
    </section>
  )
}

/** GetStartedStepLink keeps each step's own action: a route or the CLI docs. */
function GetStartedStepLink({
  step,
  onCliDone,
  className,
}: {
  step: GetStartedStep
  onCliDone: () => void
  className: string
}) {
  if (step.href !== undefined) {
    return (
      <a
        href={step.href}
        target="_blank"
        rel="noreferrer"
        onClick={onCliDone}
        className={className}
      >
        {step.title}
      </a>
    )
  }
  if (step.to !== undefined) {
    return (
      <Link to={step.to} className={className}>
        {step.title}
      </Link>
    )
  }
  return <span className={className}>{step.title}</span>
}

/**
 * RiskSummary is the dashboard hero: the total and a one-line verdict on the
 * left, the per-severity breakdown on the right, and one segmented bar that
 * shows the mix at a glance.
 */
function RiskSummary({ totals }: { totals: SeverityTotals }) {
  const t = useT()
  const total = openFindingTotal(totals)
  const rows = ([
    { key: 'critical', count: totals.critical, label: t('severity.critical'), mark: 'bg-critical', strong: true },
    { key: 'high', count: totals.high, label: t('severity.high'), mark: 'bg-high', strong: true },
    { key: 'medium', count: totals.medium, label: t('severity.medium'), mark: 'bg-medium', strong: false },
    { key: 'low', count: totals.low, label: t('severity.low'), mark: 'bg-low', strong: false },
    { key: 'unknown', count: totals.unknown, label: t('severity.unknown'), mark: 'bg-border-strong', strong: false },
  ] as const).filter((r) => r.key !== 'unknown' || r.count > 0)
  return (
    <section
      aria-labelledby="severity-heading"
      className="flex flex-col gap-5 rounded-card border border-border-subtle bg-surface px-5 py-5 sm:px-6"
    >
      <div className="flex flex-col gap-5 lg:flex-row lg:items-end lg:justify-between">
        <div className="flex flex-col gap-2">
          <SectionHeading
            id="severity-heading"
            title={t('dashboard.openFindings')}
            tip={{
              label: t('dashboard.openFindings.scopeAria'),
              content: t('dashboard.openFindings.scope', { total }),
            }}
          />
          <div className="flex items-baseline gap-3">
            <span className="text-[2.5rem] leading-none font-semibold tracking-tight tabular-nums">
              {total}
            </span>
            <Link to="/findings" className="text-[0.8125rem] text-muted hover:text-fg hover:underline">
              {t('dashboard.hero.viewAll')}
            </Link>
          </div>
          <p className="text-[0.8125rem] text-muted">
            {t('dashboard.hero.headline', { critical: totals.critical, high: totals.high })}
          </p>
        </div>
        <ul className="grid grid-cols-2 gap-2 sm:grid-cols-5 lg:w-[34rem]">
          {rows.map((r) => (
            <li key={r.key}>
              {/* Every tile opens the list filtered to its severity; a zero
                  count still links to the empty filtered list. */}
              <Link
                to="/findings"
                search={{ severity: r.key }}
                className={`flex h-full flex-col gap-1.5 rounded-md px-3 py-2.5 transition-colors hover:bg-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent ${
                  r.strong ? 'bg-hover hover:bg-border-subtle' : ''
                }`}
              >
                <span
                  className={`leading-none tabular-nums ${
                    r.strong ? 'text-[1.5rem] font-semibold' : 'text-[1.125rem] font-medium text-muted'
                  }`}
                >
                  {r.count}
                </span>
                <span className="flex items-center gap-1.5 text-xs text-muted">
                  <span aria-hidden="true" className={`size-1.5 rounded-full ${r.mark}`} />
                  {r.label}
                </span>
              </Link>
            </li>
          ))}
        </ul>
      </div>
      {total > 0 ? (
        <div aria-hidden="true" className="flex h-1.5 w-full gap-0.5 overflow-hidden rounded-full">
          {rows.map((r) =>
            r.count > 0 ? (
              <span key={r.key} className={r.mark} style={{ flexGrow: r.count }} />
            ) : null,
          )}
        </div>
      ) : null}
    </section>
  )
}

/** FindingsByType lists open findings per type with a proportional bar. */
function FindingsByType({ totals }: { totals: TypeTotals }) {
  const t = useT()
  const rows = typeLabels
    .map((row) => ({ ...row, count: totals[row.key] }))
    .filter((row) => row.count > 0)
  const max = Math.max(1, ...rows.map((row) => row.count))

  return (
    <section aria-labelledby="by-type-heading" className={`flex flex-col gap-3 ${CARD}`}>
      <SectionHeading id="by-type-heading" title={t('dashboard.byType.title')} />
      {rows.length === 0 ? (
        <p className="text-xs text-muted">{t('dashboard.byType.empty')}</p>
      ) : (
        <ul className="flex flex-col gap-2.5">
          {rows.map((row) => (
            <li key={row.key}>
              <Link
                to="/findings"
                search={{ type: row.key }}
                className="-mx-2 flex flex-col gap-1 rounded-md px-2 py-1 transition-colors hover:bg-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent"
              >
                <div className="flex items-baseline justify-between gap-3">
                  <span className="flex items-baseline gap-2 text-[0.8125rem]">
                    {t(row.labelKey)}
                    {row.key === 'license' ? (
                      <span className="text-xs text-faint">
                        {t('dashboard.byType.informational')}
                      </span>
                    ) : null}
                  </span>
                  <span className="text-xs text-muted tabular-nums">{row.count}</span>
                </div>
                <div aria-hidden="true" className="h-1 w-full rounded-full bg-hover">
                  <div
                    className="h-1 rounded-full bg-accent/60"
                    style={{ width: `${String((row.count / max) * 100)}%` }}
                  />
                </div>
              </Link>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}

/** RiskiestProjects is the top five by score, as compact full-width rows. */
function RiskiestProjects({ assets }: { assets: AssetRisk[] }) {
  const t = useT()
  return (
    <section aria-labelledby="riskiest-heading" className={`flex flex-col gap-2 ${CARD}`}>
      <SectionHeading
        id="riskiest-heading"
        title={t('dashboard.riskiest.title')}
        tip={{
          label: t('dashboard.riskiest.aria'),
          content: t('dashboard.riskiest.subtitle'),
        }}
      />
      {assets.length === 0 ? (
        <p className="text-xs text-muted">{t('dashboard.riskiest.empty')}</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-[0.875rem]">
            <thead className="text-xs text-faint">
              <tr>
                <th className="w-full border-b border-border-subtle pb-1.5 font-medium">
                  {t('dashboard.column.project')}
                </th>
                <th className="border-b border-border-subtle pb-1.5 pl-4 text-right font-medium">
                  {t('dashboard.column.score')}
                </th>
                <th className="border-b border-border-subtle pb-1.5 pl-4 font-medium whitespace-nowrap">
                  {t('severity.critical')}
                </th>
                <th className="border-b border-border-subtle pb-1.5 pl-3 font-medium whitespace-nowrap">
                  {t('severity.high')}
                </th>
                <th className="hidden border-b border-border-subtle pb-1.5 pl-3 font-medium whitespace-nowrap sm:table-cell">
                  {t('severity.medium')}
                </th>
                <th className="hidden border-b border-border-subtle pb-1.5 pl-3 font-medium whitespace-nowrap sm:table-cell">
                  {t('severity.low')}
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border-subtle">
              {assets.map((asset) => (
                <tr key={asset.asset_id} className="hover:bg-hover">
                  <td className="w-full max-w-0 py-1.5 pr-3">
                    <Link
                      to="/findings"
                      search={{ asset: asset.asset_id }}
                      className="block truncate hover:underline"
                      title={`${asset.kind}: ${asset.display_name}`}
                    >
                      {asset.display_name}
                    </Link>
                  </td>
                  <td className="py-1.5 pl-4 text-right text-muted tabular-nums">
                    {asset.score}
                  </td>
                  <td className="py-1.5 pl-4 whitespace-nowrap">
                    <CountBadge count={asset.critical} tone="critical" />
                  </td>
                  <td className="py-1.5 pl-3 whitespace-nowrap">
                    <CountBadge count={asset.high} tone="high" />
                  </td>
                  <td className="hidden py-1.5 pl-3 whitespace-nowrap sm:table-cell">
                    <CountBadge count={asset.medium} tone="medium" />
                  </td>
                  <td className="hidden py-1.5 pl-3 whitespace-nowrap sm:table-cell">
                    <CountBadge count={asset.low} tone="low" />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  )
}

/** Trend plots each project's open critical and high count, newest scan last. */
function Trend({
  trends,
  names,
}: {
  trends: AssetTrend[]
  names: Map<number, string>
}) {
  const t = useT()
  return (
    <section aria-labelledby="trend-heading" className={`flex flex-col gap-3 ${CARD}`}>
      <SectionHeading
        id="trend-heading"
        title={t('dashboard.trend.title')}
        tip={{
          label: t('dashboard.trend.aria'),
          content: t('dashboard.trend.body'),
        }}
      />
      {trends.length === 0 ? (
        <p className="text-xs text-muted">{t('dashboard.trend.empty')}</p>
      ) : (
        <ul className="flex flex-col divide-y divide-border-subtle">
          {trends.map((trend) => {
            const name =
              names.get(trend.asset_id) ??
              t('asset.fallback', { id: trend.asset_id })
            return (
              <li
                key={trend.asset_id}
                // No negative margin: it pushed the row 8px past the grid
                // column, so the dashboard grid scrolled sideways at 1440.
                className="flex items-center justify-between gap-4 rounded py-1.5 hover:bg-hover"
              >
                <Link
                  to="/findings"
                  search={{ asset: trend.asset_id }}
                  title={name}
                  className="min-w-0 truncate text-[0.875rem] hover:underline"
                >
                  {name}
                </Link>
                <div className="flex shrink-0 items-center gap-3">
                  <span className="whitespace-nowrap text-xs text-faint tabular-nums">
                    {t('dashboard.trend.open', {
                      count: trend.scans.at(-1)?.critical_high_open ?? 0,
                    })}
                  </span>
                  <Sparkline trend={trend} label={name} />
                </div>
              </li>
            )
          })}
        </ul>
      )}
    </section>
  )
}

/** LastScans shows the newest scan of every project and how it ended. */
function LastScans({ scans }: { scans: LastScan[] }) {
  const t = useT()
  return (
    <section aria-labelledby="last-scans-heading" className={`flex flex-col gap-2 ${CARD}`}>
      <SectionHeading
        id="last-scans-heading"
        title={t('dashboard.lastScans.title')}
        tip={{
          label: t('dashboard.lastScans.aria'),
          content: t('dashboard.lastScans.subtitle'),
        }}
      />
      <div className="overflow-x-auto">
        <table className="w-full text-left text-[0.8125rem]">
          <thead className="text-xs text-faint">
            <tr>
              <th className="border-b border-border-subtle pb-1.5 font-medium">
                {t('dashboard.column.project')}
              </th>
              <th className="status-cell border-b border-border-subtle pb-1.5 font-medium">
                {t('dashboard.column.status')}
              </th>
              <th className="hidden border-b border-border-subtle pb-1.5 text-right font-medium sm:table-cell">
                {t('dashboard.column.lastScan')}
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border-subtle">
            {scans.map((scan) => {
              const status = statusView[scan.status]
              return (
                <tr key={scan.asset_id} className="hover:bg-hover">
                  <td className="w-full max-w-0 py-1.5 pr-3">
                    <Link
                      to="/findings"
                      search={{ asset: scan.asset_id }}
                      className="block truncate hover:underline"
                      title={scan.display_name}
                    >
                      {scan.display_name}
                    </Link>
                  </td>
                  <td className="status-cell py-1.5 pr-3">
                    <Badge tone={status.tone}>{t(status.labelKey)}</Badge>
                  </td>
                  <td
                    className="hidden py-1.5 text-right whitespace-nowrap text-muted tabular-nums sm:table-cell"
                    title={
                      scan.finished_at
                        ? formatDateTime(scan.finished_at)
                        : undefined
                    }
                  >
                    {scan.finished_at
                      ? relativeTime(scan.finished_at)
                      : t('dashboard.notFinished')}
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
    </section>
  )
}

/** CountBadge keeps severity colour on the badge and greys out zero counts. */
function CountBadge({
  count,
  tone,
}: {
  count: number
  tone: 'critical' | 'high' | 'medium' | 'low'
}) {
  if (count === 0) {
    return <span className="text-xs text-faint tabular-nums">0</span>
  }
  return (
    <Badge tone={tone} className="tabular-nums">
      {count}
    </Badge>
  )
}

/**
 * Sparkline draws the critical+high series with plain SVG. It is decorative
 * only up to its accessible title; there is no chart library for one polyline.
 */
function Sparkline({ trend, label }: { trend: AssetTrend; label: string }) {
  const t = useT()
  const values = trend.scans.map((scan) => scan.critical_high_open)
  const width = 96
  const height = 24
  const pad = 2.5
  const max = Math.max(...values, 1)
  const step = values.length > 1 ? (width - pad * 2) / (values.length - 1) : 0
  const points = values.map((value, index) => ({
    x: pad + index * step,
    y: height - pad - (value / max) * (height - pad * 2),
  }))
  const summary = values.join(', ')
  const title = t('dashboard.sparkline', {
    label,
    count: values.length,
    scans: t('dashboard.sparkline.scans', { count: values.length }),
    values: summary,
  })

  return (
    <svg
      role="img"
      aria-label={title}
      width={width}
      height={height}
      viewBox={`0 0 ${String(width)} ${String(height)}`}
      className="shrink-0 text-critical"
    >
      <title>{title}</title>
      {points.length === 1 ? (
        <circle
          cx={points[0]?.x ?? width / 2}
          cy={points[0]?.y ?? height / 2}
          r={2}
          fill="currentColor"
        />
      ) : (
        <polyline
          points={points.map((point) => `${String(point.x)},${String(point.y)}`).join(' ')}
          fill="none"
          stroke="currentColor"
          strokeWidth={1.5}
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      )}
    </svg>
  )
}

/** assetNames joins trend rows (asset_id only) to a human name. */
function assetNames(
  lastScans: LastScan[],
  assets: AssetRisk[],
): Map<number, string> {
  const names = new Map<number, string>()
  for (const asset of assets) {
    names.set(asset.asset_id, asset.display_name)
  }
  for (const scan of lastScans) {
    names.set(scan.asset_id, scan.display_name)
  }
  return names
}

/** ErrorNote shows the problem detail the API returned, plus what to do next. */
function ErrorNote({ error }: { error: unknown }) {
  const t = useT()
  const cause =
    error instanceof ApiError
      ? `${error.message}${error.problem?.title ? ` (${error.problem.title})` : ''}`
      : error instanceof Error
        ? error.message
        : t('common.requestFailed')

  return (
    <p role="alert" className="text-xs text-critical">
      {cause} <span className="text-muted">{t('common.reloadFix')}</span>
    </p>
  )
}
