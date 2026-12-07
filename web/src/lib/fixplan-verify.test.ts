import { describe, expect, it } from 'vitest'

import {
  verificationPending,
  verificationPollInterval,
  verificationPollMs,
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
