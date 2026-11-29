/**
 * Runner-owned delay step (`use: sleep`).
 *
 * Auth-time scenarios need a deterministic gap between two authorizations:
 * several SUTs evaluate `max_age` with a strict `auth_time + max_age < now`
 * comparison, so a zero-second gap can leave a freshly logged-in session
 * valid. The helper waits locally and returns a synthetic 200; it never
 * contacts the SUT, so no SUT-interface capability is required.
 */
import type { HelperContext } from './runner.js';
import type { ActualResponse } from './compare.js';

const MAX_SECONDS = 300;

export async function sleep(context: HelperContext): Promise<ActualResponse> {
  const raw = context.with.seconds;
  const resolved = typeof raw === 'string'
    ? raw.replace(/\{\{([^}]+)\}\}/g, (_match, name: string) => context.scope.get(name) ?? '')
    : raw;
  const seconds = typeof resolved === 'number' ? resolved : Number(resolved);
  if (!Number.isInteger(seconds) || seconds < 1 || seconds > MAX_SECONDS) {
    throw new Error(`sleep: with.seconds must be a whole number of seconds from 1 to ${MAX_SECONDS}`);
  }
  await new Promise<void>((resolve) => setTimeout(resolve, seconds * 1000));
  return { status: 200, headers: {}, body: { slept_seconds: seconds } };
}
