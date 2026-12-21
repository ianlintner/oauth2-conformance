/**
 * Runner helpers for OIDC logout evidence.
 *
 * `read-logout-token` retrieves the form POST captured by the local
 * back-channel receiver; `frontchannel-capture` parses iframe sources from an
 * HTML body captured by a previous scenario step. Both fail closed: a missing
 * capability, missing variable, or malformed evidence raises rather than
 * returning a vacuous success.
 */

import { interpolate } from './scenario.js';
import { parseFrontchannelIframes, type LogoutReceiver } from './logout-receiver.js';
import type { HelperContext, ScenarioHelper } from './runner.js';
import type { ActualResponse } from './compare.js';

export type LogoutHelperContext = HelperContext & {
  logoutReceiver?: LogoutReceiver;
};

function positiveRange(value: unknown, max: number, label: 'waitMs' | 'quietWindowMs'): number {
  const ms = typeof value === 'string' ? Number(value) : value;
  if (typeof ms !== 'number' || !Number.isInteger(ms) || ms < 0 || ms > max) {
    throw new TypeError(`read-logout-token: with.${label} must be an integer between 0 and ${max}`);
  }
  return ms;
}

/** Validate `with.assertNoRequestOnPath`: a single-slash path with no query, fragment or backslash. */
function validateNoRequestPath(value: unknown, scope: ReadonlyMap<string, string>): string {
  if (typeof value !== 'string') throw new TypeError('read-logout-token: with.assertNoRequestOnPath must be a string');
  const path = interpolate(value, scope);
  if (path === '' || !path.startsWith('/') || path.startsWith('//') || path.includes('?') || path.includes('#') || path.includes('\\')) {
    throw new Error('read-logout-token: with.assertNoRequestOnPath must be a nonempty single-slash path without a query or fragment');
  }
  if (path.includes('{{')) throw new Error('read-logout-token: with.assertNoRequestOnPath has an unbound variable');
  return path;
}

/**
 * Resolve the cursor the assertion scopes to: `with.baselineCursor` (an integer
 * captured from an earlier `markOnly` step) or the receiver's current cursor.
 */
function resolveBaselineCursor(value: unknown, scope: ReadonlyMap<string, string>, fallback: number): number {
  if (value === undefined) return fallback;
  if (typeof value !== 'string' && typeof value !== 'number') throw new TypeError('read-logout-token: with.baselineCursor must be an integer');
  const text = interpolate(String(value), scope);
  const cursor = Number(text);
  if (text === '' || !Number.isInteger(cursor) || cursor < 0) throw new Error('read-logout-token: with.baselineCursor must be a nonnegative integer');
  return cursor;
}

/** Wait for a `logout_token` POST and expose it as an assertable JSON response. */
export const readLogoutToken: ScenarioHelper = async (rawContext): Promise<ActualResponse> => {
  const context = rawContext as LogoutHelperContext;
  const receiver = context.logoutReceiver ?? context.sut?.logoutReceiverInstance;
  if (receiver === undefined) throw new Error('read-logout-token: no back-channel logout receiver configured (--sut-config logoutReceiver)');
  // `markOnly` records the scenario baseline cursor without waiting for a token.
  if (context.with.markOnly === true) {
    return { status: 200, headers: { 'content-type': 'application/json' }, body: { cursor: receiver.mark() } };
  }
  const assertNoRequestOnPath = context.with.assertNoRequestOnPath === undefined
    ? undefined
    : validateNoRequestPath(context.with.assertNoRequestOnPath, context.scope);
  const quietWindowMs = assertNoRequestOnPath === undefined ? undefined : positiveRange(context.with.quietWindowMs ?? 500, 10_000, 'quietWindowMs');
  const waitMs = positiveRange(context.with.waitMs ?? 5000, 60_000, 'waitMs');
  // Scope the count to this scenario's window (excluding earlier scenarios).
  const baselineCursor = resolveBaselineCursor(context.with.baselineCursor, context.scope, receiver.mark());
  const captured = await receiver.waitForLogoutToken(waitMs);
  if (assertNoRequestOnPath !== undefined) {
    // Wait so a spurious concurrent idle-client POST has time to arrive, then fail closed.
    await new Promise((resolve) => setTimeout(resolve, quietWindowMs));
    const count = receiver.unexpectedSince(baselineCursor).filter((req) => req.path === assertNoRequestOnPath).length;
    if (count > 0) throw new Error(`read-logout-token: ${count} unexpected request(s) on ${assertNoRequestOnPath}`);
    return {
      status: 200,
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: { logout_token: captured.logout_token, unexpected_path_count: 0 },
    };
  }
  return { status: 200, headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: { logout_token: captured.logout_token } };
};

/** Parse iframe src attributes from a captured HTML response body. */
export const frontchannelCapture: ScenarioHelper = async (context): Promise<ActualResponse> => {
  const raw = context.with.body;
  if (typeof raw !== 'string' || raw === '') throw new TypeError('frontchannel-capture: with.body is required');
  const html = interpolate(raw, context.scope);
  if (html.includes('{{')) throw new Error('frontchannel-capture: unbound variable in with.body');
  return {
    status: 200,
    headers: { 'content-type': 'application/json' },
    body: { iframe_srcs: parseFrontchannelIframes(html) },
  };
};
