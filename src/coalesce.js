import { OAuthError } from './tokens.js';

/**
 * Runs one task per key at a time and hands its result to every caller that
 * asked for the same key while it was running.
 *
 * Clients that share a refresh token (several workers of one service, a
 * browser with many tabs) tend to refresh at the same moment. With rotation
 * only the first refresh wins and the others get invalid_grant. Queueing the
 * callers behind the first refresh gives all of them the same new pair.
 */
export class RefreshQueue {
  #inflight = new Map(); // key -> { waiters }
  #timedOut = []; // waiters that gave up, for the timeout metrics

  constructor({ windowMs = 10, timeoutMs = 5000 } = {}) {
    this.windowMs = windowMs;
    this.timeoutMs = timeoutMs;
  }

  get stats() {
    return { inflight: this.#inflight.size, timedOut: this.#timedOut.length };
  }

  run(key, task) {
    return new Promise((resolve, reject) => {
      const waiter = { key, resolve, reject, enqueuedAt: Date.now() };
      waiter.timer = setTimeout(() => {
        waiter.error = new OAuthError(503, 'temporarily_unavailable', 'timed out waiting for a concurrent token request');
        this.#timedOut.push(waiter);
        reject(waiter.error);
      }, this.timeoutMs);
      // Do not keep the process alive just for a waiter.
      waiter.timer.unref();

      const entry = this.#inflight.get(key);
      if (entry) {
        entry.waiters.push(waiter);
        return;
      }
      const fresh = { waiters: [waiter] };
      this.#inflight.set(key, fresh);
      // Requests from one burst rarely land in the same tick: hold the task
      // for a short window so that the rest of the burst can join it.
      setTimeout(() => this.#settle(key, fresh, task), this.windowMs);
    });
  }

  async #settle(key, entry, task) {
    let result;
    let error;
    try {
      result = await task();
    } catch (err) {
      error = err;
    }
    this.#inflight.delete(key);
    for (const waiter of entry.waiters) {
      if (error) waiter.reject(error);
      else waiter.resolve(result);
    }
  }
}
