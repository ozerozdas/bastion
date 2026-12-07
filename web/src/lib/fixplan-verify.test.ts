import { describe, expect, it } from 'vitest'

import type { FixPlan, FixPlanStep, FixPlanVerification } from '../api/fixplan'
import {
  verificationPending,
  verificationPollInterval,
  verificationPollMs,
  withQueuedVerification,
} from './fixplan-verify'

const queued = { status: 'queued' } as const
const running = { status: 'running' } as const
const succeeded = { status: 'succeeded' } as const
const failed = { status: 'failed' } as const
const canceled = { status: 'canceled' } as const

describe('verificationPending', () => {
  it('reads queued and running as still going', () => {
    expect(verificationPending(queued)).toBe(true)
    expect(verificationPending(running)).toBe(true)
  })

  it('reads every settled status as done', () => {
    expect(verificationPending(succeeded)).toBe(false)
    expect(verificationPending(failed)).toBe(false)
    expect(verificationPending(canceled)).toBe(false)
    expect(verificationPending(undefined)).toBe(false)
  })
})

describe('verificationPollInterval', () => {
  it('polls while any step is queued or running', () => {
    expect(
      verificationPollInterval([
        { verification: succeeded },
        { verification: running },
      ]),
    ).toBe(verificationPollMs)
    expect(verificationPollInterval([{ verification: queued }])).toBe(
      verificationPollMs,
    )
  })

  it('stops when every verification has settled', () => {
    expect(
      verificationPollInterval([
        { verification: succeeded },
        { verification: failed },
        { verification: canceled },
        {},
      ]),
    ).toBe(false)
  })

  it('does not poll a plan with no verifications', () => {
    expect(verificationPollInterval([])).toBe(false)
    expect(verificationPollInterval(undefined)).toBe(false)
  })
})

/** step builds the parts of a plan step a verification write touches. */
function step(
  ecosystem: string,
  pkg: string,
  target: string,
): FixPlanStep {
  return {
    ecosystem,
    package: pkg,
    installed_versions: [],
    target_version: target,
    approximate: false,
    finding_count: 1,
    severity_counts: { critical: 1, high: 0, medium: 0, low: 0, unknown: 0 },
    finding_ids: [],
    score: 1,
    factors: [],
  }
}

const verification = {
  status: 'queued',
  scan_id: 42,
  base_scan_id: 40,
  head_sha: 'a'.repeat(40),
  partial: false,
  promised: 1,
  closed: 0,
  introduced: 0,
  introduced_finding_ids: [],
} as FixPlanVerification

describe('withQueuedVerification', () => {
  it('attaches the queued verification to the matching step', () => {
    const plan: FixPlan = {
      steps: [step('npm', 'lodash', '4.17.21'), step('npm', 'minimist', '1.2.8')],
      no_fix: [],
    }

    const next = withQueuedVerification(
      plan,
      { ecosystem: 'npm', package: 'lodash', target: '4.17.21' },
      verification,
    )

    expect(next?.steps[0].verification).toEqual(verification)
    expect(next?.steps[1].verification).toBeUndefined()
    expect(plan.steps[0].verification).toBeUndefined()
  })

  it('matches the ecosystem case-insensitively, like the server', () => {
    const plan: FixPlan = {
      steps: [step('npm', 'lodash', '4.17.21')],
      no_fix: [],
    }

    const next = withQueuedVerification(
      plan,
      { ecosystem: 'NPM' as 'npm', package: 'lodash', target: '4.17.21' },
      verification,
    )

    expect(next?.steps[0].verification).toEqual(verification)
  })

  it('leaves an absent plan alone', () => {
    expect(
      withQueuedVerification(
        undefined,
        { ecosystem: 'npm', package: 'lodash', target: '4.17.21' },
        verification,
      ),
    ).toBeUndefined()
  })
})
