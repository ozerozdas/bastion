import { Link } from '@tanstack/react-router'

import { openFindingTotal, type SeverityTotals } from '../api/reports'
import { severitySummary } from '../lib/finding-labels'
import { useT } from '../lib/i18n'

/**
 * SeverityDonut is the open-findings mix as one ring: a segment per severity,
 * the total in the middle and the counts beside it. It is inline SVG so it
 * follows the palette's CSS variables and needs no chart dependency.
 */
const segments = [
  { key: 'critical', color: 'var(--b-critical)' },
  { key: 'high', color: 'var(--b-high)' },
  { key: 'medium', color: 'var(--b-medium)' },
  { key: 'low', color: 'var(--b-low)' },
  { key: 'unknown', color: 'var(--b-border-strong)' },
] as const

const size = 120
const stroke = 14
const radius = (size - stroke) / 2
const circumference = 2 * Math.PI * radius

export function SeverityDonut({ totals }: { totals: SeverityTotals }) {
  const t = useT()
  const total = openFindingTotal(totals)
  // The a11y label is a localized sentence, so the ring follows the language.
  const label = severitySummary(totals)
  let drawn = 0

  return (
    <div className="flex items-center gap-5">
      <div className="relative size-[120px] shrink-0">
        <svg
          width={size}
          height={size}
          viewBox={`0 0 ${String(size)} ${String(size)}`}
          role="img"
          aria-label={label}
        >
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            stroke="var(--b-hover)"
            strokeWidth={stroke}
          />
          {segments.map((segment) => {
            const count = totals[segment.key]
            const length = total === 0 ? 0 : (count / total) * circumference
            const offset = drawn
            drawn += length
            if (count === 0) {
              return null
            }
            return (
              <circle
                key={segment.key}
                cx={size / 2}
                cy={size / 2}
                r={radius}
                fill="none"
                stroke={segment.color}
                strokeWidth={stroke}
                strokeDasharray={`${String(length)} ${String(circumference - length)}`}
                strokeDashoffset={-offset}
                transform={`rotate(-90 ${String(size / 2)} ${String(size / 2)})`}
              />
            )
          })}
        </svg>
        <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
          <span className="text-xl leading-none font-semibold tabular-nums">
            {total}
          </span>
          <span className="mt-1 text-[0.6875rem] text-faint">
            {t('dashboard.donut.open')}
          </span>
        </div>
      </div>
      <ul className="flex min-w-0 flex-1 flex-col gap-1 text-xs">
        {segments
          .filter((segment) => totals[segment.key] > 0)
          .map((segment) => (
            <li key={segment.key}>
              {/* The legend row is the keyboard target; the ring stays a
                  picture so a severity is not a tab stop twice. */}
              <Link
                to="/findings"
                search={{ severity: segment.key }}
                className="-mx-1 flex items-center gap-1.5 rounded px-1 py-0.5 transition-colors hover:bg-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent"
              >
                <span
                  aria-hidden="true"
                  className="size-1.5 shrink-0 rounded-full"
                  style={{ background: segment.color }}
                />
                <span className="min-w-0 truncate text-muted">
                  {t(`severity.${segment.key}`)}
                </span>
                <span className="ml-auto tabular-nums">
                  {totals[segment.key]}
                </span>
              </Link>
            </li>
          ))}
      </ul>
    </div>
  )
}
