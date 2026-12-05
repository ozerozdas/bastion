import type { Page } from '@playwright/test'

import { expect, stubLicencePolicy, test, watch } from './fixtures'

// The dashboard aggregates every project; these tests stub that payload so the
// project links are present without a real scan (#108).
const alpha = {
  id: 1,
  kind: 'path',
  display_name: 'alpha',
  ref: '/tmp/alpha',
  created_at: '2026-01-01T00:00:00Z',
  open_counts: { critical: 1, high: 0, medium: 0, low: 0, unknown: 0 },
}

const beta = {
  id: 2,
  kind: 'repo',
  display_name: 'beta',
  ref: 'acme/beta',
  created_at: '2026-01-01T00:00:00Z',
  open_counts: { critical: 0, high: 1, medium: 0, low: 0, unknown: 0 },
}

const dashboard = {
  totals_by_severity: { critical: 1, high: 1, medium: 0, low: 0, unknown: 0 },
  totals_by_type: {
    vulnerability: 2,
    secret: 0,
    outdated: 0,
    misconfig: 0,
    license: 0,
    malware: 0,
    sast: 0,
  },
  // The trend rows carry only an asset id; the riskiest list supplies the names.
  top_assets: [
    {
      asset_id: alpha.id,
      display_name: alpha.display_name,
      kind: alpha.kind,
      score: 10,
      critical: 1,
      high: 0,
      medium: 0,
      low: 0,
    },
  ],
  trend: [
    {
      asset_id: alpha.id,
      scans: [
        {
          scan_id: 3,
          finished_at: '2026-01-02T00:00:00Z',
          critical_high_open: 1,
        },
      ],
    },
  ],
  last_scans: [
    {
      asset_id: beta.id,
      display_name: beta.display_name,
      scan_id: 4,
      status: 'succeeded',
      finished_at: '2026-01-03T00:00:00Z',
    },
  ],
}

/** dashboardSection scopes locators to the section with that heading. */
function dashboardSection(page: Page, name: string) {
  return page
    .locator('section')
    .filter({ has: page.getByRole('heading', { name }) })
}

/** openSummary opens one of the Rail dashboard's summary cards. */
async function openSummary(page: Page, name: string) {
  await page.getByRole('button', { name, exact: true }).click()
  await expect(page.getByRole('dialog', { name })).toBeVisible()
}

/** stubDashboard answers the three reads the dashboard needs from fixtures. */
async function stubDashboard(page: Page) {
  await page.route('**/api/reports/dashboard', (route) =>
    route.fulfill({ json: dashboard }),
  )
  await page.route('**/api/assets', (route) =>
    route.fulfill({ json: { assets: [alpha, beta] } }),
  )
  await page.route('**/api/findings?**', (route) =>
    route.fulfill({
      json: {
        findings: [],
        groups: [],
        total: 0,
        total_findings: 0,
        limit: 50,
        offset: 0,
      },
    }),
  )
}

test('dashboard project names link to their filtered findings', async ({
  page,
  server,
}) => {
  await stubLicencePolicy(page)
  const problems = watch(page)

  await stubDashboard(page)

  await page.goto(server.url)
  await expect(
    page.getByRole('heading', { level: 1, name: 'Dashboard' }),
  ).toBeVisible()
  const origin = new URL(page.url()).origin

  // Rail collapses the detail cards into summary buttons (#226); open the one
  // whose content this test needs, then follow the project link inside it.
  await openSummary(page, 'Open critical and high')
  await dashboardSection(page, 'Open critical and high')
    .getByRole('link', { name: 'alpha' })
    .click()
  await expect(page).toHaveURL(`${origin}/findings/${String(alpha.id)}`)
  await expect(page.locator('#page-heading')).toBeVisible()
  await expect(page.locator('#findings-project')).toHaveValue(String(alpha.id))
  // Navigating closes the panel rather than leaving it over the new page.
  await expect(page.getByRole('dialog')).toHaveCount(0)

  // Back to the dashboard for the last-scan table's own project link.
  await page.goBack()
  await openSummary(page, 'Last scan per project')
  await dashboardSection(page, 'Last scan per project')
    .getByRole('link', { name: 'beta' })
    .click()
  await expect(page).toHaveURL(`${origin}/findings/${String(beta.id)}`)
  await expect(page.locator('#findings-project')).toHaveValue(String(beta.id))

  expect(problems).toEqual([])
})

test('a severity tile opens the findings list filtered to it', async ({
  page,
  server,
}) => {
  await stubLicencePolicy(page)
  const problems = watch(page)

  await stubDashboard(page)

  const criticalFinding = {
    id: 1,
    scan_id: 1,
    asset_id: beta.id,
    type: 'vulnerability',
    fingerprint: 'fp-critical',
    severity: 'critical',
    title: 'Critical in beta',
    rule_id: 'CVE-2026-0001',
    package_name: 'lodash',
    package_version: '4.17.0',
    fixed_version: '4.17.21',
    location: 'package-lock.json:1',
    occurrences: 1,
    scanner: 'trivy',
    status: 'open',
    description: 'A vulnerability.',
    references: [],
  }
  const highFinding = {
    ...criticalFinding,
    id: 2,
    asset_id: alpha.id,
    fingerprint: 'fp-high',
    severity: 'high',
    title: 'High in alpha',
    rule_id: 'CVE-2026-0002',
  }

  // Registered after stubDashboard, so this stub answers the list request.
  await page.route('**/api/findings?**', (route) => {
    const url = new URL(route.request().url())
    const severity = url.searchParams.get('severity')
    const rows = [criticalFinding, highFinding].filter(
      (finding) => severity === null || finding.severity === severity,
    )
    return route.fulfill({
      json: {
        findings: rows,
        groups: rows.map((finding) => ({
          key: finding.fingerprint,
          rule_id: finding.rule_id,
          title: finding.title,
          type: finding.type,
          severity: finding.severity,
          asset_ids: [finding.asset_id],
          project_count: 1,
          packages: [finding.package_name],
          fixed_versions: [finding.fixed_version],
          fixed_version: finding.fixed_version,
          findings: [finding],
        })),
        total: rows.length,
        total_findings: rows.length,
        limit: 50,
        offset: 0,
      },
    })
  })

  await page.goto(server.url)
  await expect(
    page.getByRole('heading', { level: 1, name: 'Dashboard' }),
  ).toBeVisible()
  const origin = new URL(page.url()).origin

  await dashboardSection(page, 'Open findings')
    .getByRole('link', { name: /Critical/ })
    .click()

  await expect(page).toHaveURL(`${origin}/findings?severity=critical`)
  await expect(page.locator('#findings-severity')).toHaveValue('critical')
  await expect(page.locator('tbody tr')).toHaveCount(1)
  await expect(page.locator('tbody tr').nth(0)).toContainText('Critical in beta')

  expect(problems).toEqual([])
})

test('classic dashboard keeps the full cards', async ({ page, server }) => {
  await stubLicencePolicy(page)
  const problems = watch(page)

  await page.route('**/api/preferences', (route) =>
    route.request().method() === 'GET'
      ? route.fulfill({ json: { 'bastion-layout': 'classic' } })
      : route.fulfill({ status: 204 }),
  )
  await stubDashboard(page)

  await page.goto(server.url)
  await expect(
    page.getByRole('heading', { level: 1, name: 'Dashboard' }),
  ).toBeVisible()

  // Classic renders the four cards in the page, not behind summary buttons.
  await expect(
    dashboardSection(page, 'Riskiest projects').getByRole('link', {
      name: 'alpha',
    }),
  ).toBeVisible()
  await expect(
    dashboardSection(page, 'Last scan per project').getByRole('link', {
      name: 'beta',
    }),
  ).toBeVisible()
  await expect(
    page.getByRole('button', { name: 'Open critical and high', exact: true }),
  ).toHaveCount(0)

  expect(problems).toEqual([])
})
