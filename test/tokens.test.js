import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { OAuthError, TokenService } from '../src/tokens.js';

function service(opts = {}) {
  return new TokenService({ clients: [{ id: 'app', secret: 's3cret', scopes: ['read', 'write'] }], ...opts });
}

describe('TokenService', () => {
  it('authenticates a client with its secret', () => {
    const tokens = service();
    assert.equal(tokens.authenticate('app', 's3cret').id, 'app');
    assert.throws(() => tokens.authenticate('app', 'wrong'), { code: 'invalid_client' });
    assert.throws(() => tokens.authenticate('nobody', 's3cret'), { code: 'invalid_client' });
  });

  it('issues a token that introspects as active', () => {
    const tokens = service();
    const client = tokens.authenticate('app', 's3cret');
    const issued = tokens.issueForClient(client, 'read');
    assert.equal(issued.token_type, 'Bearer');
    const info = tokens.introspect(issued.access_token);
    assert.equal(info.active, true);
    assert.equal(info.client_id, 'app');
    assert.equal(info.scope, 'read');
  });

  it('rejects scopes the client does not have', () => {
    const tokens = service();
    const client = tokens.authenticate('app', 's3cret');
    assert.equal(tokens.resolveScope(client, undefined), 'read write');
    assert.throws(() => tokens.resolveScope(client, 'admin'), OAuthError);
  });

  it('rotates refresh tokens', () => {
    const tokens = service();
    const client = tokens.authenticate('app', 's3cret');
    const first = tokens.issueForClient(client, 'read');
    const second = tokens.refresh(client, first.refresh_token);
    assert.notEqual(second.refresh_token, first.refresh_token);
    assert.throws(() => tokens.refresh(client, first.refresh_token), { code: 'invalid_grant' });
  });

  it('expires access tokens', () => {
    let now = 1_000_000;
    const tokens = service({ now: () => now, accessTtlSeconds: 60 });
    const client = tokens.authenticate('app', 's3cret');
    const { access_token } = tokens.issueForClient(client, 'read');
    now += 61_000;
    assert.deepEqual(tokens.introspect(access_token), { active: false });
  });

  it('rejects tampered tokens', () => {
    const tokens = service();
    const client = tokens.authenticate('app', 's3cret');
    const { access_token } = tokens.issueForClient(client, 'read');
    const [v, payload, sig] = access_token.split('.');
    const forged = Buffer.from(JSON.stringify({ sub: 'app', scope: 'admin', exp: 9e9 })).toString('base64url');
    assert.equal(tokens.introspect(`${v}.${forged}.${sig}`).active, false);
    assert.equal(tokens.introspect(`${v}.${payload}`).active, false);
    assert.equal(tokens.introspect('garbage').active, false);
  });

  it('keeps a bounded number of refresh tokens per client', () => {
    const tokens = service({ maxRefreshTokensPerClient: 2 });
    const client = tokens.authenticate('app', 's3cret');
    const oldest = tokens.issueForClient(client, 'read');
    tokens.issueForClient(client, 'read');
    tokens.issueForClient(client, 'read');
    assert.throws(() => tokens.refresh(client, oldest.refresh_token), { code: 'invalid_grant' });
  });
});
