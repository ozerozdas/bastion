import {
  queryOptions,
  useMutation,
  useQueryClient,
} from '@tanstack/react-query'

import { verificationPollInterval, withQueuedVerification } from '../lib/fixplan-verify'
import { api } from './client'
import type { components } from './schema'

/** FixPlan is one asset's open vulnerabilities grouped into package upgrades. */
export type FixPlan = components['schemas']['FixPlan']
export type FixPlanStep = components['schemas']['FixPlanStep']
export type FixPlanNoFix = components['schemas']['FixPlanNoFix']
export type FixPlanFactor = components['schemas']['FixPlanFactor']

/** FixPlanPullRequestRequest is the POST body of a confirmed manifest bump. */
export type FixPlanPullRequestRequest =
  components['schemas']['FixPlanPullRequestRequest']

/** FixPlanPullRequestResult is the pull request that was opened. */
export type FixPlanPullRequestResult =
  components['schemas']['FixPlanPullRequestResult']

/** FixPlanVerification is one pull request verification, as the plan reports it. */
export type FixPlanVerification =
  components['schemas']['FixPlanVerification']

/** FixPlanVerificationRequest is the POST body of a verification (#207). */
export type FixPlanVerificationRequest =
  components['schemas']['FixPlanVerificationRequest']

export const fixPlanKey = ['fix-plan'] as const

/**
 * fixPlanQuery reads GET /api/assets/{id}/fix-plan; it stays idle without an
 * asset. While a verification scans, it polls, so the step's outcome appears
 * without a reload.
 */
export function fixPlanQuery(assetId: number | undefined) {
  return queryOptions({
    queryKey: [...fixPlanKey, assetId],
    queryFn: async () =>
      api.get<FixPlan>(`/api/assets/${String(assetId)}/fix-plan`),
    enabled: assetId !== undefined,
    refetchInterval: (query) =>
      verificationPollInterval(query.state.data?.steps),
  })
}

/**
 * useOpenFixPlanPullRequest opens a pull request for one confirmed step (#47).
 * Nothing is sent until the dialog's confirm button calls mutate, so a user who
 * closes the dialog never creates a branch on GitHub.
 */
export function useOpenFixPlanPullRequest(assetId: number | undefined) {
  return useMutation({
    mutationFn: (input: FixPlanPullRequestRequest) =>
      api.post<FixPlanPullRequestResult>(
        `/api/assets/${String(assetId)}/fix-plan/pull-request`,
        input,
      ),
  })
}

/**
 * useVerifyFixPlanPullRequest scans the recorded pull request's head commit
 * (#207) and rereads the plan, whose step now carries the verification. The
 * endpoint answers 202 with the queued verification; it is written into the
 * cached plan first so the step turns pending at once, then the plan is
 * reread for the outcome.
 */
export function useVerifyFixPlanPullRequest(assetId: number | undefined) {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (input: FixPlanVerificationRequest) =>
      api.post<FixPlanVerification>(
        `/api/assets/${String(assetId)}/fix-plan/verify`,
        input,
      ),
    onSuccess: (verification, input) => {
      queryClient.setQueryData<FixPlan>([...fixPlanKey, assetId], (plan) =>
        withQueuedVerification(plan, input, verification),
      )
      return queryClient.invalidateQueries({
        queryKey: [...fixPlanKey, assetId],
      })
    },
  })
}
