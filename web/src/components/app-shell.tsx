import { useQuery } from '@tanstack/react-query'
import { Link, useNavigate, useRouterState } from '@tanstack/react-router'
import {
  useEffect,
  useRef,
  useState,
  useSyncExternalStore,
  type ReactNode,
} from 'react'

import { useDrawerFocus } from './drawer-focus'
import { HealthChip } from './health-chip'
import { CloseIcon, MenuIcon, MoonIcon, SunIcon } from './icons'
import { pageBandId, pageHeadingId } from './page-band'
import { TrivyDBChip, TrivyDBPill } from './trivy-db-chip'
import { UpdateNotice, UpdatePill } from './update-notice'
import { useDelayedClose } from './ui/presence'
import { assetsQuery } from '../api/assets'
import { dashboardQuery, openFindingTotal } from '../api/reports'
import { securityNewsQuery } from '../api/security-news'
import { useT } from '../lib/i18n'
import {
  navBadge,
  navGroups,
  navItemFor,
  navItems,
  securityNewsNavItem,
  type NavCounts,
  type NavItem,
} from '../lib/nav'
import {
  resolveMode,
  setMode,
  storedMode,
  storedLayout,
  subscribeAppearance,
} from '../lib/theme'
import { cn } from '../lib/utils'

const sidebarId = 'app-sidebar'
/**
 * mobileTabRoutes are the destinations the rail's bottom bar keeps one tap
 * away; the rest stay in the drawer behind More.
 */
const mobileTabRoutes = ['/', '/findings', '/repositories', '/containers']
const mobileTabs = mobileTabRoutes
  .map((to) => navItems.find((item) => item.to === to))
  .filter((item): item is NavItem => item !== undefined)
/**
 * mainScrollId names the inset panel, the desktop scroll container; the
 * router resets it to the top on navigation (scrollToTopSelectors).
 */
export const mainScrollId = 'app-main'
const desktopQuery = '(min-width: 1024px)'

/**
 * subscribeDesktop reports the lg breakpoint to AppShell, which decides whether
 * the sidebar is the fixed column or the off-canvas drawer. One element is in
 * the DOM either way, so there is never a second navigation to land in.
 */
function subscribeDesktop(onChange: () => void): () => void {
  const media = window.matchMedia(desktopQuery)
  media.addEventListener('change', onChange)
  return () => media.removeEventListener('change', onChange)
}

function desktopSnapshot(): boolean {
  return window.matchMedia(desktopQuery).matches
}

function serverDesktopSnapshot(): boolean {
  return false
}

/** navItemClass is the look every sidebar entry shares, links and Configuration alike. */
const navItemClass =
  'flex h-[34px] items-center gap-2.5 rounded-md px-2.5 text-[0.8125rem] text-muted transition-colors hover:bg-hover hover:text-fg'
const navItemActiveClass =
  'bg-active text-fg shadow-[0_0_0_1px_var(--b-border-subtle)]'

/**
 * AppShell is the concept's layout: a fixed 232px sidebar with the ADR-007
 * sections, a 56px header for the page title, and a scrolling page area.
 */
export function AppShell({ children }: { children: ReactNode }) {
  const t = useT()
  const pathname = useRouterState({
    select: (state) => state.location.pathname,
  })
  const current = navItemFor(pathname)
  const [drawerOpen, setDrawerOpen] = useState(false)
  // The close button and the scrim let the drawer slide out before it unmounts.
  const drawer = useDelayedClose(() => setDrawerOpen(false))
  // The route the drawer was opened from; a route change closes it and moves
  // focus into the new page instead of back to the menu button.
  const drawerPath = useRef(pathname)
  const previousPath = useRef(pathname)
  const isDesktop = useSyncExternalStore(
    subscribeDesktop,
    desktopSnapshot,
    serverDesktopSnapshot,
  )
  const layout = useSyncExternalStore(subscribeAppearance, storedLayout)
  // Below lg the rail column is gone, so its phone navigation is a tab bar.
  const showTabBar = !isDesktop && layout === 'rail'
  const assets = useQuery(assetsQuery)
  const dashboard = useQuery(dashboardQuery)
  const counts: NavCounts = {
    // Repositories are the non-image assets; images have their own entry.
    projects: assets.data?.filter((asset) => asset.kind !== 'image').length,
    containers: assets.data?.filter((asset) => asset.kind === 'image').length,
    openFindings: dashboard.data
      ? openFindingTotal(dashboard.data.totals_by_severity)
      : undefined,
  }

  // A link inside the drawer navigates and the drawer must not stay over the
  // page it just opened; the same goes when the viewport grows past lg.
  useEffect(() => {
    if (previousPath.current === pathname) return
    previousPath.current = pathname
    if (!drawerOpen) return
    setDrawerOpen(false)
    // Every page keeps its title in a band; focus lands there after a nav.
    document.getElementById(pageHeadingId)?.focus()
  }, [pathname, drawerOpen])

  useEffect(() => {
    if (isDesktop) setDrawerOpen(false)
  }, [isDesktop])

  // The header button and the rail's More tab open the same drawer.
  function openDrawer() {
    drawerPath.current = pathname
    setDrawerOpen(true)
  }

  return (
    // Desktop: the frame is exactly the viewport and only the inset panel
    // (main) scrolls, so the frame's bottom edge stays put on long pages.
    // Below lg the window scrolls as before (mobile browser chrome, pull to
    // refresh).
    <div className="app-frame flex min-h-screen bg-bg text-fg lg:relative lg:h-screen lg:overflow-hidden lg:bg-sidebar">
      {isDesktop && layout === 'rail' ? (
        <aside className="sticky top-0 flex h-screen z-30 w-[72px] shrink-0 flex-col items-center gap-4 bg-sidebar py-4">
          <RailContent current={current} counts={counts} />
        </aside>
      ) : isDesktop ? (
        <aside className="sticky top-0 flex h-screen w-[232px] shrink-0 flex-col gap-[18px] overflow-y-auto bg-sidebar px-3 py-4">
          <SidebarContent current={current} counts={counts} />
        </aside>
      ) : null}

      {!isDesktop && drawerOpen ? (
        <SidebarDrawer
          id={sidebarId}
          label={t('app.nav.primary')}
          restoreFocus={drawerPath.current === pathname}
          closing={drawer.closing}
          onClose={drawer.close}
        >
          <SidebarContent
            current={current}
            counts={counts}
            onClose={drawer.close}
          />
        </SidebarDrawer>
      ) : null}

      {/* Desktop: the sidebar colour is the frame and the page sits inset in
          it as one surface panel, so cards inside separate by border only. */}
      <main
        id={mainScrollId}
        className="flex min-w-0 flex-1 flex-col lg:relative lg:my-2 lg:mr-2 lg:overflow-y-auto lg:overscroll-contain lg:rounded-xl lg:border lg:border-border-subtle lg:bg-surface">
        {/* Below lg the page titles live in their bands, so this bar keeps only
            the drawer button. */}
        <header className="flex min-h-14 items-center gap-x-3 border-b border-border-subtle px-4 py-2.5 sm:px-7 lg:hidden">
          <button
            type="button"
            aria-label={t('app.nav.open')}
            aria-expanded={drawerOpen}
            aria-controls={drawerOpen && !isDesktop ? sidebarId : undefined}
            onClick={openDrawer}
            className="-ml-1 flex size-8 shrink-0 items-center justify-center rounded-md text-muted transition-colors hover:bg-hover hover:text-fg"
          >
            <MenuIcon />
          </button>
        </header>
        {/* The band spans the main area; page-content keeps its own column. */}
        {isDesktop && layout === 'rail' ? <RailTopBar pathname={pathname} /> : null}
        <div id={pageBandId} />
        <div
          className={cn(
            'page-content flex flex-col gap-4 px-4 py-4 sm:px-7 sm:py-6',
            // The tab bar floats over the page; keep the last row above it.
            showTabBar && 'rail-tabbar-pad',
          )}
        >
          {children}
        </div>
      </main>

      {showTabBar ? (
        <MobileTabBar
          current={current}
          counts={counts}
          drawerOpen={drawerOpen}
          drawerId={sidebarId}
          onOpen={openDrawer}
        />
      ) : null}
    </div>
  )
}

/**
 * SidebarSearch sends a query to the Findings table, which owns the search
 * (the q URL param). ⌘K / Ctrl+K focuses it from anywhere.
 */
function SidebarSearch() {
  const t = useT()
  const navigate = useNavigate()
  const input = useRef<HTMLInputElement>(null)
  const [value, setValue] = useState('')

  useEffect(() => {
    function onKey(event: KeyboardEvent) {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault()
        input.current?.focus()
        input.current?.select()
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  return (
    <form
      role="search"
      onSubmit={(event) => {
        event.preventDefault()
        const q = value.trim()
        void navigate({ to: '/findings', search: q === '' ? {} : { q } })
        setValue('')
        input.current?.blur()
      }}
      className="flex h-8 items-center gap-2 rounded-md border border-border-strong bg-surface px-2.5 text-xs text-faint focus-within:border-accent"
    >
      <SearchIcon />
      <input
        ref={input}
        type="search"
        value={value}
        onChange={(event) => setValue(event.target.value)}
        placeholder={t('app.search.placeholder')}
        aria-label={t('app.search.placeholder')}
        className="min-w-0 flex-1 bg-transparent text-fg outline-none! placeholder:text-faint [&::-webkit-search-cancel-button]:hidden"
      />
      <kbd className="rounded border border-border-strong px-1 font-mono text-[0.6875rem]">
        ⌘K
      </kbd>
    </form>
  )
}

/**
 * SidebarContent is everything the sidebar shows, so the fixed column and the
 * mobile drawer share one definition. onClose renders the drawer's close button.
 */
function SidebarContent({
  current,
  counts,
  onClose,
}: {
  current: NavItem
  counts: NavCounts
  onClose?: () => void
}) {
  const t = useT()
  const news = useQuery(securityNewsQuery)
  const items = news.data?.enabled === true
    ? [...navItems, securityNewsNavItem]
    : navItems
  return (
    <>
      <div className="flex items-center gap-2.5 px-2 py-1">
        {/* The app icon is the same file the favicon uses: one asset, served
            from the bundle, never fetched at runtime. */}
        <img src="/icon.svg" alt="" width={24} height={24} className="size-6" />
        <span className="text-sm font-semibold">Bastion</span>
        {onClose === undefined ? null : (
          <button
            type="button"
            aria-label={t('app.nav.close')}
            onClick={onClose}
            className="ml-auto flex size-7 items-center justify-center rounded-md text-muted transition-colors hover:bg-hover hover:text-fg"
          >
            <CloseIcon />
          </button>
        )}
      </div>

      <SidebarSearch />

      <nav aria-label={t('app.nav.primary')} className="flex flex-col gap-3">
        {navGroups(items).map((group) => (
          <div
            key={group.section}
            role={group.labelKey === null ? undefined : 'group'}
            aria-labelledby={
              group.labelKey === null ? undefined : `nav-${group.section}`
            }
            className="flex flex-col gap-0.5"
          >
            {group.labelKey === null ? null : (
              <h2
                id={`nav-${group.section}`}
                className="px-2.5 pt-1 pb-1 text-[0.625rem] font-semibold tracking-[0.08em] text-faint uppercase"
              >
                {t(group.labelKey)}
              </h2>
            )}
            {group.items.map((item) => {
              const active = item.to === current.to
              const Icon = item.icon
              const badge = navBadge(item, counts)
              return (
                <Link
                  key={item.to}
                  to={item.to}
                  aria-label={badge.name}
                  aria-current={active ? 'page' : undefined}
                  className={cn(navItemClass, active && navItemActiveClass)}
                >
                  <Icon />
                  {t(item.labelKey)}
                  {badge.count === null ? null : (
                    // The accessible name already carries the number, so the pill
                    // must not be read a second time.
                    <span
                      aria-hidden="true"
                      className="ml-auto min-w-[18px] rounded-full bg-surface px-1 text-center font-mono text-[0.6875rem] leading-[16px] tabular-nums"
                    >
                      {badge.count}
                    </span>
                  )}
                </Link>
              )
            })}
          </div>
        ))}
      </nav>

      <div className="mt-auto flex flex-col gap-2">
        <UpdateNotice />
        <TrivyDBChip />
        <HealthChip action={<ThemeToggle />} />
      </div>
    </>
  )
}

/**
 * RailContent is the Rail layout's desktop navigation: a 72px
 * column of large icon tiles, each named by a tooltip on hover and focus,
 * groups split by a divider. Below lg MobileTabBar takes over.
 */
function RailContent({
  current,
  counts,
}: {
  current: NavItem
  counts: NavCounts
}) {
  const t = useT()
  const news = useQuery(securityNewsQuery)
  const items = news.data?.enabled === true
    ? [...navItems, securityNewsNavItem]
    : navItems
  return (
    <>
      <img src="/icon.svg" alt="Bastion" width={32} height={32} className="size-8" />
      <nav
        aria-label={t('app.nav.primary')}
        className="flex flex-col items-center gap-2"
      >
        {navGroups(items).map((group, index) => (
          <div
            key={group.section}
            // Same group semantics as the wide sidebar; the heading is only
            // for assistive tech, the divider is the visual split.
            role={group.labelKey === null ? undefined : 'group'}
            aria-labelledby={
              group.labelKey === null ? undefined : `rail-nav-${group.section}`
            }
            className={cn(
              'flex flex-col items-center gap-1',
              index > 0 && 'border-t border-border-subtle pt-2',
            )}
          >
            {group.labelKey === null ? null : (
              <h2 id={`rail-nav-${group.section}`} className="sr-only">
                {t(group.labelKey)}
              </h2>
            )}
            {group.items.map((item) => {
              const active = item.to === current.to
              const Icon = item.icon
              const badge = navBadge(item, counts)
              const label = t(item.labelKey)
              return (
                <Link
                  key={item.to}
                  to={item.to}
                  aria-label={badge.name}
                  aria-current={active ? 'page' : undefined}
                  className="rail-item"
                >
                  <span className="rail-tile">
                    <Icon />
                  </span>
                  {/* Shown on hover and keyboard focus; the link's
                      aria-label already names it for screen readers. */}
                  <span aria-hidden="true" className="rail-tip">
                    {label}
                  </span>
                  {badge.count === null ? null : (
                    <span aria-hidden="true" className="rail-badge tabular-nums">
                      {badge.count}
                    </span>
                  )}
                </Link>
              )
            })}
          </div>
        ))}
      </nav>
    </>
  )
}

/**
 * MobileTabBar is the Rail layout below lg: the rail column has no room at
 * phone width, so the four primary destinations and the drawer (More) become a
 * bottom tab bar, the pattern a phone user expects.
 */
function MobileTabBar({
  current,
  counts,
  drawerOpen,
  drawerId,
  onOpen,
}: {
  current: NavItem
  counts: NavCounts
  drawerOpen: boolean
  drawerId: string
  onOpen: () => void
}) {
  const t = useT()
  return (
    <nav aria-label={t('app.nav.mobile')} className="rail-tabbar">
      {mobileTabs.map((item) => {
        const active = item.to === current.to
        const Icon = item.icon
        const badge = navBadge(item, counts)
        return (
          <Link
            key={item.to}
            to={item.to}
            aria-label={badge.name}
            aria-current={active ? 'page' : undefined}
            className="rail-tab"
          >
            <span className="rail-tab-icon">
              <Icon />
              {badge.count === null ? null : (
                // The link's accessible name carries the number already.
                <span aria-hidden="true" className="rail-tab-badge tabular-nums">
                  {badge.count}
                </span>
              )}
            </span>
            <span aria-hidden="true" className="rail-tab-label">
              {t(item.labelKey)}
            </span>
          </Link>
        )
      })}
      <button
        type="button"
        aria-label={t('app.nav.more')}
        aria-expanded={drawerOpen}
        aria-controls={drawerOpen ? drawerId : undefined}
        onClick={onOpen}
        className="rail-tab"
      >
        <span className="rail-tab-icon">
          <MenuIcon />
        </span>
        <span aria-hidden="true" className="rail-tab-label">
          {t('app.nav.more')}
        </span>
      </button>
    </nav>
  )
}

/**
 * RailTopBar is the Rail layout's sticky header: the search the rail has no
 * room for (⌘K still focuses it) on the left, health and the light/dark
 * toggle on the right. Page titles stay in their bands below it.
 */
function RailTopBar({ pathname }: { pathname: string }) {
  // The page title lives in the band; once the band scrolls under this bar,
  // the bar repeats the title so the page stays named.
  const [title, setTitle] = useState<string | null>(null)
  useEffect(() => {
    setTitle(null)
    // A page renders its band (and heading) after this effect, often once its
    // data arrives, so watch the band slot and re-attach whenever the heading
    // element changes instead of looking it up once.
    let heading: HTMLElement | null = null
    const visibility = new IntersectionObserver(
      ([entry]) => {
        setTitle(entry.isIntersecting ? null : entry.target.textContent)
      },
      // The panel is the scroll container; 64px is the bar's own height, so
      // "hidden" means hidden under the bar.
      {
        root: document.getElementById(mainScrollId),
        rootMargin: '-64px 0px 0px 0px',
      },
    )
    const attach = () => {
      const next = document.getElementById(pageHeadingId)
      if (next === heading) return
      if (heading !== null) visibility.unobserve(heading)
      heading = next
      if (heading === null) setTitle(null)
      else visibility.observe(heading)
    }
    const band = document.getElementById(pageBandId)
    const changes = new MutationObserver(attach)
    if (band !== null) {
      changes.observe(band, { childList: true, subtree: true })
    }
    attach()
    return () => {
      changes.disconnect()
      visibility.disconnect()
    }
  }, [pathname])

  return (
    <header className="sticky top-0 z-20 flex h-16 shrink-0 items-center gap-4 border-b border-border-subtle bg-surface/85 px-7 backdrop-blur">
      <p
        aria-hidden="true"
        className="rail-bar-title max-w-[16rem] truncate text-base font-semibold"
        data-shown={title === null ? undefined : ''}
      >
        {title}
      </p>
      <div className="w-full max-w-sm [&_form]:h-10 [&_form]:rounded-xl [&_form]:text-sm">
        <SidebarSearch />
      </div>
      <div className="ml-auto flex items-center gap-2 [&>div]:mt-0">
        <TrivyDBPill />
        <UpdatePill />
        <HealthChip />
        <span className="flex size-10 items-center justify-center rounded-xl border border-border-subtle [&_button]:size-9 [&_svg]:size-[18px]">
          <ThemeToggle />
        </span>
      </div>
    </header>
  )
}


/**
 * SidebarDrawer is the sidebar below lg: a panel over a scrim, with the shared
 * drawer focus behaviour, Escape and scrim to close, and the page scroll locked
 * while it is open.
 */
function SidebarDrawer({
  id,
  label,
  restoreFocus,
  closing,
  onClose,
  children,
}: {
  id: string
  label: string
  restoreFocus: boolean
  /** True while the drawer slides out; the parent unmounts it after. */
  closing: boolean
  onClose: () => void
  children: ReactNode
}) {
  const { panel, onKeyDown } = useDrawerFocus(onClose, { restoreFocus })

  useEffect(() => {
    const previous = document.body.style.overflow
    document.body.style.overflow = 'hidden'
    return () => {
      document.body.style.overflow = previous
    }
  }, [])

  return (
    <div className="fixed inset-0 z-40" data-closing={closing ? '' : undefined}>
      <div
        aria-hidden="true"
        onClick={onClose}
        className="absolute inset-0 overlay-scrim"
      />
      <div
        ref={panel}
        id={id}
        role="dialog"
        aria-modal="true"
        aria-label={label}
        tabIndex={-1}
        onKeyDown={onKeyDown}
        className="panel-sheet absolute inset-y-0 left-0 flex w-[232px] max-w-[calc(100vw-3rem)] flex-col gap-[18px] overflow-y-auto border-r border-border-subtle bg-sidebar px-3 py-4 shadow-xl focus:outline-none"
      >
        {children}
      </div>
    </div>
  )
}

/**
 * ThemeToggle flips light and dark inside the current theme family (#142). It
 * pins the mode, so the OS preference stops deciding until System is chosen
 * again in Configuration.
 */
function ThemeToggle() {
  const t = useT()
  const mode = useSyncExternalStore(subscribeAppearance, () =>
    resolveMode(storedMode()),
  )
  const next = mode === 'dark' ? 'light' : 'dark'
  const label = t('app.theme.switch', {
    mode: next === 'dark' ? t('app.theme.dark') : t('app.theme.light'),
  })

  return (
    <button
      type="button"
      aria-label={label}
      title={label}
      onClick={() => setMode(next)}
      className="flex size-7 items-center justify-center rounded-md text-muted transition-colors hover:bg-hover hover:text-fg"
    >
      {mode === 'dark' ? <SunIcon /> : <MoonIcon />}
    </button>
  )
}

function SearchIcon() {
  return (
    <svg
      aria-hidden="true"
      width="14"
      height="14"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
    >
      <circle cx="11" cy="11" r="7" />
      <path d="M20 20l-3.5-3.5" />
    </svg>
  )
}
