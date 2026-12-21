import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { RefreshQueue } from '../src/coalesce.js';

describe('RefreshQueue', () => {
  it('runs the task once for concurrent callers with the same key', async () => {
    const queue = new RefreshQueue();
    let calls = 0;
    const task = async () => ++calls;
    const results = await Promise.all([queue.run('a', task), queue.run('a', task), queue.run('a', task)]);
    assert.deepEqual(results, [1, 1, 1]);
    assert.equal(calls, 1);
  });

  it('runs separate tasks for different keys', async () => {
    const queue = new RefreshQueue();
    const results = await Promise.all([queue.run('a', () => 'A'), queue.run('b', () => 'B')]);
    assert.deepEqual(results, ['A', 'B']);
  });

  it('runs the task again once the previous run finished', async () => {
    const queue = new RefreshQueue();
    let calls = 0;
    await queue.run('a', () => ++calls);
    await queue.run('a', () => ++calls);
    assert.equal(calls, 2);
    assert.equal(queue.stats.inflight, 0);
  });

  it('passes the error to every waiter', async () => {
    const queue = new RefreshQueue();
    const boom = () => {
      throw new Error('boom');
    };
    const results = await Promise.allSettled([queue.run('a', boom), queue.run('a', boom)]);
    assert.deepEqual(results.map((r) => r.status), ['rejected', 'rejected']);
  });

  it('times out a waiter when the task does not finish', async () => {
    const queue = new RefreshQueue({ windowMs: 0, timeoutMs: 20 });
    const slow = () => new Promise((resolve) => setTimeout(resolve, 100));
    await assert.rejects(queue.run('slow', slow), { code: 'temporarily_unavailable' });
    assert.equal(queue.stats.timedOut, 1);
  });
});
