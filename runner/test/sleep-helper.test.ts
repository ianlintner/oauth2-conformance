/** Runner-owned delay helper: deterministic time gaps for auth_time/max_age scenarios. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { sleep } from '../src/sleep.js';
import type { HelperContext } from '../src/runner.js';
import type { ActualResponse } from '../src/compare.js';

function ctx(with_: Record<string, unknown>, sends = 0): { context: HelperContext; sent: number } {
  let sent = sends;
  return {
    context: {
      with: with_,
      scope: new Map<string, string>(),
      send: async () => {
        sent += 1;
        return { status: 200, headers: {}, body: undefined } satisfies ActualResponse;
      },
    },
    get sent() { return sent; },
  };
}

test('sleep waits the requested whole seconds and returns a synthetic 200 without contacting the SUT', async () => {
  const { context, sent } = ctx({ seconds: 1 });
  const started = Date.now();
  const result = await sleep(context);
  assert.equal(result.status, 200);
  assert.deepEqual(result.body, { slept_seconds: 1 });
  assert.ok(Date.now() - started >= 950, 'the helper really waited ~1 second');
  assert.equal(sent, 0);
});

test('sleep interpolates a bound scenario variable', async () => {
  const { context } = ctx({ seconds: '{{gap}}' });
  context.scope.set('gap', '1');
  const result = await sleep(context);
  assert.deepEqual(result.body, { slept_seconds: 1 });
});

test('sleep rejects missing, negative, fractional, nonnumeric and excessive durations before waiting', async () => {
  for (const seconds of [undefined, -1, 0, 1.5, 'abc', '', ' ', 301, 1e9]) {
    const { context, sent } = ctx(seconds === undefined ? {} : { seconds });
    await assert.rejects(sleep(context), /sleep: with\.seconds/);
    assert.equal(sent, 0);
  }
});
