import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { createApp } from '../src/server.js';
import { RefreshQueue } from '../src/coalesce.js';
import { TokenService } from '../src/tokens.js';

let server;
let base;

before(async () => {
  const tokens = new TokenService({ clients: [{ id: 'app', secret: 's3cret', scopes: ['read', 'write'] }] });
  server = createApp({ tokens, queue: new RefreshQueue({ windowMs: 50 }) });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${server.address().port}`;
});

after(() => new Promise((resolve) => server.close(resolve)));

const post = (path, body) =>
  fetch(`${base}${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });

const creds = { client_id: 'app', client_secret: 's3cret' };

describe('HTTP API', () => {
  it('GET /health', async () => {
    const res = await fetch(`${base}/health`);
    assert.equal(res.status, 200);
    assert.equal((await res.json()).status, 'ok');
  });

  it('issues a token with client_credentials', async () => {
    const res = await post('/oauth/token', { ...creds, grant_type: 'client_credentials', scope: 'read' });
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('cache-control'), 'no-store');
    const body = await res.json();
    assert.match(body.access_token, /^v1\./);
    assert.equal(body.scope, 'read');
  });

  it('refreshes and rotates the refresh token', async () => {
    const first = await (await post('/oauth/token', { ...creds, grant_type: 'client_credentials' })).json();
    const res = await post('/oauth/token', { ...creds, grant_type: 'refresh_token', refresh_token: first.refresh_token });
    assert.equal(res.status, 200);
    const again = await post('/oauth/token', { ...creds, grant_type: 'refresh_token', refresh_token: first.refresh_token });
    assert.equal(again.status, 400);
    assert.equal((await again.json()).error, 'invalid_grant');
  });

  it('rejects bad credentials and unknown grants', async () => {
    const bad = await post('/oauth/token', { client_id: 'app', client_secret: 'nope', grant_type: 'client_credentials' });
    assert.equal(bad.status, 401);
    const grant = await post('/oauth/token', { ...creds, grant_type: 'password' });
    assert.equal(grant.status, 400);
    assert.equal((await grant.json()).error, 'unsupported_grant_type');
  });

  it('rejects non-JSON bodies', async () => {
    const res = await fetch(`${base}/oauth/token`, { method: 'POST', body: 'grant_type=client_credentials' });
    assert.equal(res.status, 415);
    const broken = await fetch(`${base}/oauth/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{',
    });
    assert.equal(broken.status, 400);
  });

  it('introspects and revokes', async () => {
    const issued = await (await post('/oauth/token', { ...creds, grant_type: 'client_credentials' })).json();
    const info = await (await post('/oauth/introspect', { ...creds, token: issued.access_token })).json();
    assert.equal(info.active, true);
    assert.equal((await post('/oauth/revoke', { ...creds, token: issued.refresh_token })).status, 200);
    const res = await post('/oauth/token', { ...creds, grant_type: 'refresh_token', refresh_token: issued.refresh_token });
    assert.equal(res.status, 400);
  });

  it('gives concurrent refreshes of one token the same new pair', async () => {
    const first = await (await post('/oauth/token', { ...creds, grant_type: 'client_credentials' })).json();
    const body = { ...creds, grant_type: 'refresh_token', refresh_token: first.refresh_token };
    const responses = await Promise.all([post('/oauth/token', body), post('/oauth/token', body), post('/oauth/token', body)]);
    assert.deepEqual(responses.map((r) => r.status), [200, 200, 200]);
    const pairs = await Promise.all(responses.map((r) => r.json()));
    assert.equal(new Set(pairs.map((p) => p.refresh_token)).size, 1);
    assert.notEqual(pairs[0].refresh_token, first.refresh_token);
  });

  it('returns 404 and 405', async () => {
    assert.equal((await fetch(`${base}/nope`)).status, 404);
    assert.equal((await fetch(`${base}/oauth/token`)).status, 405);
  });
});
