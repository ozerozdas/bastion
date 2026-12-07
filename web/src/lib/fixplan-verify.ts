import type {
  FixPlan,
  FixPlanVerification,
  FixPlanVerificationRequest,
} from '../api/fixplan'

/**
 * How often the fix plan is reread while a verification is queued or running.
 * The verification is a branch scan, so it takes as long as any other scan.
 */
export const verificationPollMs = 2_000

type StepVerification = {
  verification?: Pick<FixPlanVerification, 'status'>
}

/** verificationPending says a verification is queued or still scanning. */
export function verificationPending(
  verification: Pick<FixPlanVerification, 'status'> | undefined,
): boolean {
  return (
    verification?.status === 'queued' || verification?.status === 'running'
  )
}

/**
 * verificationPollInterval keeps rereading the plan while any step's
 * verification is queued or running, and stops once every one has settled.
 * Failed and canceled verifications stop too: only a retry starts a new one.
 */
export function verificationPollInterval(
  steps: readonly StepVerification[] | undefined,
): number | false {
  return (steps ?? []).some((step) => verificationPending(step.verification))
    ? verificationPollMs
    : false
}

/**
 * withQueuedVerification writes the 202's verification into the cached plan, so
 * the step turns pending as soon as the request resolves. Without it the Verify
 * button stays enabled until the plan refetch shows the verification, and a
 * second click queues a second scan. A step key that no longer matches leaves
 * the plan unchanged; the invalidation that follows corrects it.
 */
export function withQueuedVerification(
  plan: FixPlan | undefined,
  input: FixPlanVerificationRequest,
  verification: FixPlanVerification,
): FixPlan | undefined {
  if (plan === undefined) return undefined
  return {
    ...plan,
    steps: plan.steps.map((step) =>
      step.ecosystem.toLowerCase() === input.ecosystem.toLowerCase() &&
      step.package === input.package &&
      step.target_version === input.target
        ? { ...step, verification }
        : step,
    ),
  }
}
