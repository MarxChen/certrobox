/**
 * Navigation helpers shared by the router and the login page. Kept apart from router/index.ts,
 * which imports the views: a view importing it would form an import cycle.
 */

import type { Me } from '@/api/auth'

/**
 * The page of a restricted session's pending step (null when unrestricted). The login page
 * goes straight there, and the navigation guard sends every other route there too. A pending
 * password change comes before TOTP enrolment, as on the server.
 */
export function pendingStepRoute(me: Me): 'account' | 'totp-setup' | null {
  if (me.restriction === 'password_change_required') return 'account'
  if (me.restriction === 'totp_enrollment_required') return 'totp-setup'
  return null
}

const CHUNK_LOAD_ERROR =
  /dynamically imported module|importing a module script failed|unable to preload css/i

/**
 * A lazy route's chunk failed to load: typically a page left open across a deployment, whose
 * old chunk files are gone. Loading the target as a full page fetches the current build.
 */
export function isChunkLoadError(error: unknown): boolean {
  return error instanceof Error && CHUNK_LOAD_ERROR.test(error.message)
}
