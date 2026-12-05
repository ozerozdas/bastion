import type { Page } from '@playwright/test'

import { expect, test, watch, type Server } from './fixtures'

// Desktop is the inset panel's turn: the app frame is exactly the viewport and
// only main#app-main scrolls, so the frame's bottom edge stays put. The short
// viewport keeps the page taller than the panel without seeding findings.
test.use({ viewport: { width: 1440, height: 500 } })

/** openSession exchanges the startup token and lands on the dashboard. */
async function openSession(page: Page, server: Server) {
  await page.goto(server.url)
  await expect(
    page.getByRole('heading', { level: 1, name: 'Dashboard' }),
  ).toBeVisible()
}

/** readPanel reads the inset panel's scroll state and computed overflow. */
async function readPanel(page: Page) {
  return page.locator('#app-main').evaluate((panel) => ({
    clientHeight: panel.clientHeight,
    scrollHeight: panel.scrollHeight,
    scrollTop: panel.scrollTop,
    overflowY: getComputedStyle(panel).overflowY,
  }))
}

/** openConfiguration opens the Modules tab, which is taller than the panel. */
async function openConfiguration(page: Page) {
  await page
    .locator('aside')
    .getByRole('link', { name: 'Configuration', exact: true })
    .click()
  await expect(
    page.getByRole('heading', { level: 1, name: 'Configuration' }),
  ).toBeVisible()
  // The cards load after the band; the last one makes the page its full height
  // (Release check is hidden when the e2e env turns the update check off).
  await expect(page.getByText('SAST', { exact: true })).toBeVisible()
}

test('desktop: the inset panel scrolls and the window does not', async ({
  page,
  server,
}) => {
  const problems = watch(page)
  await openSession(page, server)
  await openConfiguration(page)

  const panel = page.locator('#app-main')
  const before = await readPanel(page)
  expect(before.overflowY).toBe('auto')
  expect(before.scrollHeight).toBeGreaterThan(before.clientHeight)

  // The wheel goes to the panel under the pointer, not the window.
  await panel.hover()
  await page.mouse.wheel(0, 600)
  await expect
    .poll(async () => (await readPanel(page)).scrollTop)
    .toBeGreaterThan(0)

  // The frame did not grow: the window stayed at the top and still fits it.
  expect(await page.evaluate(() => window.scrollY)).toBe(0)
  expect(
    await page.evaluate(
      () => document.documentElement.scrollHeight <= window.innerHeight,
    ),
  ).toBe(true)

  expect(problems).toEqual([])
})

test('navigation resets the panel to the top', async ({ page, server }) => {
  const problems = watch(page)
  await openSession(page, server)
  await openConfiguration(page)

  const panel = page.locator('#app-main')
  await panel.evaluate((element) => {
    element.scrollTop = 400
  })
  await expect
    .poll(async () => (await readPanel(page)).scrollTop)
    .toBeGreaterThan(0)

  await page
    .locator('aside')
    .getByRole('link', { name: 'Reports', exact: true })
    .click()
  await expect(
    page.getByRole('heading', { level: 1, name: 'Reports' }),
  ).toBeVisible()

  // Reports is tall too, so without the router's reset the old scroll position
  // would survive (clamped to this page's maximum) instead of reading 0.
  const after = await readPanel(page)
  expect(after.scrollHeight).toBeGreaterThan(after.clientHeight)
  await expect.poll(async () => (await readPanel(page)).scrollTop).toBe(0)

  expect(problems).toEqual([])
})

test.describe('mobile', () => {
  test.use({ viewport: { width: 390, height: 800 } })

  test('the window scrolls, not the panel', async ({ page, server }) => {
    const problems = watch(page)
    await openSession(page, server)
    const origin = new URL(page.url()).origin

    // No drawer to open here: the page is resumed from its URL, which is how a
    // phone reload reaches it too.
    await page.goto(`${origin}/configurations`)
    await expect(
      page.getByRole('heading', { level: 1, name: 'Configuration' }),
    ).toBeVisible()
    await expect(page.getByText('SAST', { exact: true })).toBeVisible()

    const panel = await readPanel(page)
    // Below lg the panel is not a scroll container; the document scrolls as it
    // always has (mobile browser chrome, pull to refresh).
    expect(panel.overflowY).toBe('visible')
    expect(panel.scrollTop).toBe(0)

    const height = await page.evaluate(() => ({
      scrollHeight: document.documentElement.scrollHeight,
      innerHeight: window.innerHeight,
    }))
    expect(height.scrollHeight).toBeGreaterThan(height.innerHeight)

    await page.evaluate(() => window.scrollTo(0, 400))
    await expect
      .poll(() => page.evaluate(() => window.scrollY))
      .toBeGreaterThan(0)

    expect(problems).toEqual([])
  })
})
