import type { Page } from '@playwright/test'

import { expect, openConfiguration, test, watch } from './fixtures'

/** openSession exchanges the startup token and waits for the shell. */
async function openSession(page: Page, url: string) {
  await page.goto(url)
  await expect(
    page.getByRole('heading', { level: 1, name: 'Dashboard' }),
  ).toBeVisible()
}

/**
 * fakeUpdateApi answers /api/update from in-page state. The e2e server runs
 * with BASTION_NO_UPDATE_CHECK=1 (it must never call github.com), so it reports
 * the check as disabled; the consent flow is driven through this stub, and
 * server-side persistence is covered by the Go handler tests.
 */
async function fakeUpdateApi(page: Page) {
  let consent: 'unset' | 'on' | 'off' = 'unset'
  const body = () =>
    JSON.stringify({
      current: 'v0.1.1',
      update_available: false,
      consent,
      disabled: false,
    })
  await page.route('**/api/update/consent', async (route) => {
    const { enabled } = route.request().postDataJSON() as { enabled: boolean }
    consent = enabled ? 'on' : 'off'
    await route.fulfill({ status: 200, contentType: 'application/json', body: body() })
  })
  await page.route('**/api/update', (route) =>
    route.fulfill({ status: 200, contentType: 'application/json', body: body() }),
  )
}

test('does not offer the release check when it is disabled', async ({
  page,
  server,
}) => {
  const problems = watch(page)
  // Wait for the real answer before asserting that nothing is offered.
  const answered = page.waitForResponse(
    (response) => new URL(response.url()).pathname === '/api/update',
  )
  await openSession(page, server.url)
  const status = (await (await answered).json()) as { disabled: boolean }
  expect(status.disabled).toBe(true)

  await openConfiguration(page)
  await expect(
    page.getByRole('region', { name: 'Release check' }),
  ).toHaveCount(0)

  expect(problems).toEqual([])
})

test('turns the release check on in Configuration and remembers it', async ({
  page,
  server,
}) => {
  const problems = watch(page)
  await fakeUpdateApi(page)
  await openSession(page, server.url)

  await openConfiguration(page)
  const section = page.getByRole('region', { name: 'Release check' })
  await expect(section.getByText('Off', { exact: true })).toBeVisible()
  const toggle = section.getByRole('switch', { name: 'Release check' })
  await toggle.click()
  await expect(section.getByText('On', { exact: true })).toBeVisible()
  await expect(toggle).toHaveAttribute('aria-checked', 'true')

  await page.reload()
  await expect(
    page.getByRole('heading', { level: 1, name: 'Configuration' }),
  ).toBeVisible()
  await openConfiguration(page)
  await expect(
    page.getByRole('region', { name: 'Release check' }).getByText('On', {
      exact: true,
    }),
  ).toBeVisible()

  expect(problems).toEqual([])
})

test('shows the update command, release notes and a per-version dismiss', async ({
  page,
  server,
}) => {
  const problems = watch(page)
  // This test covers the sidebar card, which only the Classic layout shows;
  // the Rail layout's top-bar pill has its own test.
  await page.addInitScript(() => localStorage.setItem('bastion-layout', 'classic'))

  const release = {
    current: 'v0.1.0',
    latest: 'v0.1.2',
    update_available: true,
    consent: 'on',
    disabled: false,
    command: 'brew upgrade ozerozdas/tap/bastion',
    release_url: 'https://github.com/ozerozdas/bastion/releases/tag/v0.1.2',
  }
  // The server never calls github.com in tests, so the answer the UI renders
  // comes from this route.
  await page.route('**/api/update', (route) =>
    route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify(release),
    }),
  )

  await page.context().grantPermissions(['clipboard-read', 'clipboard-write'])
  await openSession(page, server.url)

  await expect(page.getByText('v0.1.2 is available', { exact: true })).toBeVisible()
  // "bastion update" is offered first; curl is the only alternative.
  await expect(page.getByText('bastion update', { exact: true })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Homebrew' })).toHaveCount(0)
  await page.getByRole('button', { name: 'curl' }).click()
  await expect(page.getByText(/install\.sh \| sh$/)).toBeVisible()

  const notes = page.getByRole('link', { name: 'Release notes' })
  await expect(notes).toHaveAttribute('href', release.release_url)
  await expect(notes).toHaveAttribute('target', '_blank')
  await expect(notes).toHaveAttribute('rel', /noopener/)

  await page.getByRole('button', { name: 'Copy update command' }).click()
  await expect(page.getByRole('button', { name: 'Copied' })).toBeVisible()
  expect(await page.evaluate(() => navigator.clipboard.readText())).toMatch(
    /install\.sh \| sh$/,
  )

  await page.getByRole('button', { name: 'Dismiss update notice' }).click()
  await expect(page.getByText('v0.1.2 is available', { exact: true })).toHaveCount(0)

  // The dismissal is per version and survives a reload.
  await page.reload()
  await expect(
    page.getByRole('heading', { level: 1, name: 'Dashboard' }),
  ).toBeVisible()
  await expect(page.getByText('v0.1.2 is available', { exact: true })).toHaveCount(0)

  expect(problems).toEqual([])
})

test('opens the update card from the Rail top-bar pill', async ({
  page,
  server,
}) => {
  const problems = watch(page)
  await page.route('**/api/update', (route) =>
    route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        current: 'v0.1.0',
        latest: 'v0.1.2',
        update_available: true,
        consent: 'on',
        disabled: false,
        command: 'bastion update',
        release_url: 'https://github.com/ozerozdas/bastion/releases/tag/v0.1.2',
      }),
    }),
  )
  await openSession(page, server.url)

  // Rail is the default layout: the alert is a pill, the card stays closed.
  const pill = page.getByRole('button', { name: 'v0.1.2 is available' })
  await expect(pill).toHaveAttribute('aria-expanded', 'false')
  await expect(page.getByText('bastion update', { exact: true })).toHaveCount(0)

  await pill.click()
  await expect(pill).toHaveAttribute('aria-expanded', 'true')
  await expect(page.getByText('bastion update', { exact: true })).toBeVisible()

  // Escape closes the popover and returns focus to the pill.
  await page.keyboard.press('Escape')
  await expect(page.getByText('bastion update', { exact: true })).toHaveCount(0)
  await expect(pill).toBeFocused()

  // Dismissing from the card hides the pill too.
  await pill.click()
  await page.getByRole('button', { name: 'Dismiss update notice' }).click()
  await expect(pill).toHaveCount(0)

  expect(problems).toEqual([])
})
