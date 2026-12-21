/**
 * Local back-channel logout receiver for the conformance runner.
 *
 * The SUT posts a `logout_token` form to a loopback URI seeded in the client
 * registration (seed field `backchannel_logout_uri`). The runner owns this
 * listener, never the SUT: all evidence is observed on the wire. The listener
 * only accepts `application/x-www-form-urlencoded` POSTs carrying a non-empty
 * `logout_token`, and is bound to 127.0.0.1 so no external client can inject
 * evidence into a run.
 */

import { createServer, type IncomingMessage, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';

export interface CapturedLogoutToken {
  logout_token: string;
  content_type: string;
  received_at: string;
  /** Monotonic receiver-wide event sequence (shared with `UnexpectedLogoutRequest`). */
  seq: number;
}

/**
 * A request the receiver answered `404 not found` because it arrived on a
 * path other than the configured back-channel URI. `backchannel-only-logged-in`
 * evidence counts these: a logout token POSTed to an idle client's URI must be
 * observable as an unexpected request, never silently dropped.
 */
export interface UnexpectedLogoutRequest {
  path: string;
  method: string;
  received_at: string;
  /** Monotonic receiver-wide event sequence (shared with `CapturedLogoutToken`). */
  seq: number;
}

/** An opaque cursor into the receiver event stream (see `mark` / `unexpectedSince`). */
export type ReceiverCursor = number;

export interface LogoutReceiver {
  /** Full URI the SUT must POST to (origin + path). */
  url: string;
  waitForLogoutToken(timeoutMs?: number): Promise<CapturedLogoutToken>;
  /** All captures received so far, oldest first. */
  captured(): readonly CapturedLogoutToken[];
  /** All requests answered 404 for hitting a non-configured path, oldest first. */
  unexpectedRequests(): readonly UnexpectedLogoutRequest[];
  /** Current event-stream cursor (captures + unexpected so far). */
  mark(): ReceiverCursor;
  /** Unexpected requests with `seq >= cursor`, oldest first. */
  unexpectedSince(cursor: ReceiverCursor): readonly UnexpectedLogoutRequest[];
  close(): Promise<void>;
}

/**
 * Decode HTML entities in one pass. A single regex match means an entity
 * produced by a replacement (e.g. `&amp;lt;`) is never decoded again.
 */
function decodeEntities(text: string): string {
  const entities: Record<string, string> = {
    '&amp;': '&', '&lt;': '<', '&gt;': '>', '&quot;': '"', '&#39;': "'",
  };
  return text.replace(/&(?:amp|lt|gt|quot|#39);/g, (entity) => entities[entity] ?? entity);
}

/**
 * Start a loopback-only receiver. `port: 0` binds an ephemeral port (used by
 * unit tests); conformance runs supply the fixed port from `--sut-config`,
 * whose origin matches the seeded `backchannel_logout_uri`.
 */
export async function startLogoutReceiver(options: { host?: string; port: number; path?: string } = { port: 0 }): Promise<LogoutReceiver> {
  const host = options.host ?? '127.0.0.1';
  if (host !== '127.0.0.1' && host !== 'localhost') throw new TypeError('logout receiver must bind to 127.0.0.1 or localhost');
  const path = options.path ?? '/backchannel-logout';
  if (!path.startsWith('/') || path.startsWith('//')) throw new TypeError('logout receiver path must start with a single /');

  const captures: CapturedLogoutToken[] = [];
  const unexpected: UnexpectedLogoutRequest[] = [];
  const waiters: Array<(token: CapturedLogoutToken) => void> = [];
  // Monotonic sequence across captures + unexpected requests (see `mark`).
  let eventSeq = 0;

  const server: Server = createServer(async (req: IncomingMessage, res) => {
    // Only the exact configured back-channel URI is evidence. A token POSTed
    // to a different path on the same listener (e.g. an idle client's URI)
    // must not be mistaken for a session participant's logout token.
    const requestPath = new URL(req.url ?? '/', 'http://127.0.0.1').pathname;
    if (requestPath !== path) {
      unexpected.push({
        path: requestPath,
        method: req.method ?? 'UNKNOWN',
        received_at: new Date().toISOString(),
        seq: eventSeq++,
      });
      res.writeHead(404, { 'content-type': 'text/plain' }).end('not found');
      return;
    }
    const contentType = String(req.headers['content-type'] ?? '').toLowerCase();
    if (req.method !== 'POST' || !contentType.startsWith('application/x-www-form-urlencoded')) {
      res.writeHead(415, { 'content-type': 'text/plain' }).end('unsupported media type');
      return;
    }
    const MAX_BODY_BYTES = 64 * 1024;
    let raw = '';
    let bytes = 0;
    try {
      for await (const chunk of req) {
        bytes += Buffer.byteLength(String(chunk));
        if (bytes > MAX_BODY_BYTES) {
          res.writeHead(413, { 'content-type': 'text/plain' }).end('body too large');
          req.destroy();
          return;
        }
        raw += String(chunk);
      }
      const params = new URLSearchParams(raw);
      const logoutToken = params.get('logout_token');
      if (logoutToken === null || logoutToken === '') {
        res.writeHead(400, { 'content-type': 'text/plain' }).end('missing logout_token');
        return;
      }
      const captured: CapturedLogoutToken = {
        // URLSearchParams already form-decoded; keep the JWT verbatim.
        logout_token: logoutToken,
        content_type: contentType,
        received_at: new Date().toISOString(),
        seq: eventSeq++,
      };
      captures.push(captured);
      res.writeHead(200, { 'content-type': 'text/plain' }).end('ok');
      const waiter = waiters.shift();
      if (waiter !== undefined) waiter(captured);
    } catch {
      res.writeHead(400, { 'content-type': 'text/plain' }).end('invalid form body');
    }
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(options.port, host, () => {
      server.off('error', reject);
      resolve();
    });
  });
  const address = server.address() as AddressInfo;
  const url = `http://${host}:${address.port}${path}`;

  return {
    url,
    async waitForLogoutToken(timeoutMs = 5000): Promise<CapturedLogoutToken> {
      const existing = captures.shift();
      if (existing !== undefined) return existing;
      if (!Number.isInteger(timeoutMs) || timeoutMs < 0 || timeoutMs > 60_000) {
        throw new TypeError('logout receiver timeout must be an integer between 0 and 60000 ms');
      }
      return new Promise<CapturedLogoutToken>((resolve, reject) => {
        const timer = setTimeout(() => {
          const index = waiters.indexOf(onToken);
          if (index >= 0) waiters.splice(index, 1);
          reject(new Error(`logout receiver timed out after ${timeoutMs} ms waiting for a logout_token POST`));
        }, timeoutMs);
        const onToken = (token: CapturedLogoutToken): void => { clearTimeout(timer); resolve(token); };
        waiters.push(onToken);
      });
    },
    captured: () => captures,
    unexpectedRequests: () => unexpected,
    mark: () => eventSeq,
    unexpectedSince: (cursor: ReceiverCursor): readonly UnexpectedLogoutRequest[] => {
      if (!Number.isInteger(cursor)) throw new TypeError('logout receiver unexpectedSince cursor must be an integer');
      return unexpected.filter((request) => request.seq >= cursor);
    },
    async close(): Promise<void> {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      server.closeAllConnections();
    },
  };
}

/**
 * Parse front-channel logout iframes out of a rendered logout page.
 * Only `iframe[src]` values are returned; entities are decoded, whitespace
 * trimmed, and empty or non-http(s) sources omitted. Attribute values may be
 * double- or single-quoted.
 */
export function parseFrontchannelIframes(html: string): string[] {
  const sources: string[] = [];
  const iframeTags = /<iframe\b[^>]*>/gi;
  const srcAttr = /\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i;
  for (const tag of html.match(iframeTags) ?? []) {
    const match = srcAttr.exec(tag);
    const raw = match?.[1] ?? match?.[2] ?? match?.[3];
    if (raw === undefined) continue;
    const src = decodeEntities(raw).trim();
    if (src === '') continue;
    try {
      const parsed = new URL(src);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') continue;
    } catch {
      continue;
    }
    sources.push(src);
  }
  return sources;
}
