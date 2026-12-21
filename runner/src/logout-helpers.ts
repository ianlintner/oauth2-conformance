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

function positiveWait(value: unknown): number {
  const ms = typeof value === 'string' ? Number(value) : value;
  if (typeof ms !== 'number' || !Number.isInteger(ms) || ms < 0 || ms > 60_000) {
    throw new TypeError('read-logout-token: with.waitMs must be an integer between 0 and 60000');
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

/** Validate `with.quietWindowMs`: an integer in 0..10000 (default 500). */
function positiveQuietWindow(value: unknown): number {
  const ms = typeof value === 'string' ? Number(value) : value;
  if (typeof ms !== 'number' || !Number.isInteger(ms) || ms < 0 || ms > 10_000) {
    throw new TypeError('read-logout-token: with.quietWindowMs must be an integer between 0 and 10000');
  }
  return ms;
}

/** Wait for a `logout_token` POST and expose it as an assertable JSON response. */
export const readLogoutToken: ScenarioHelper = async (rawContext): Promise<ActualResponse> => {
  const context = rawContext as LogoutHelperContext;
  const receiver = context.logoutReceiver ?? context.sut?.logoutReceiverInstance;
  if (receiver === undefined) throw new Error('read-logout-token: no back-channel logout receiver configured (--sut-config logoutReceiver)');
  const assertNoRequestOnPath = context.with.assertNoRequestOnPath === undefined
    ? undefined
    : validateNoRequestPath(context.with.assertNoRequestOnPath, context.scope);
  const quietWindowMs = assertNoRequestOnPath === undefined ? undefined : positiveQuietWindow(context.with.quietWindowMs ?? 500);
  const waitMs = positiveWait(context.with.waitMs ?? 5000);
  const captured = await receiver.waitForLogoutToken(waitMs);
  if (assertNoRequestOnPath !== undefined) {
    // Give any spurious concurrent back-channel POST to an idle client time to
    // arrive before counting, so a non-zero unexpected notification fails closed.
    await new Promise((resolve) => setTimeout(resolve, quietWindowMs));
    const count = receiver.unexpectedRequests().filter((req) => req.path === assertNoRequestOnPath).length;
    if (count > 0) {
      throw new Error(`read-logout-token: ${count} unexpected request(s) on ${assertNoRequestOnPath}`);
    }
    return {
      status: 200,
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: { logout_token: captured.logout_token, unexpected_path_count: 0 },
    };
  }
  return {
    status: 200,
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: { logout_token: captured.logout_token },
  };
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
