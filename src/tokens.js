import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

export class OAuthError extends Error {
  constructor(status, code, description) {
    super(description);
    this.status = status;
    this.code = code;
  }

  toJSON() {
    return { error: this.code, error_description: this.message };
  }
}

const sha256 = (value) => createHash('sha256').update(value).digest();
const b64url = (buf) => Buffer.from(buf).toString('base64url');

export class TokenService {
  #signingKey;
  #clients = new Map();
  // refresh token -> { clientId, scope, expiresAt }
  #refreshTokens = new Map();

  constructor({
    clients = [],
    signingKey = randomBytes(32),
    accessTtlSeconds = 900,
    refreshTtlSeconds = 7 * 24 * 3600,
    maxRefreshTokensPerClient = 100,
    now = () => Date.now(),
  } = {}) {
    this.#signingKey = signingKey;
    this.accessTtlSeconds = accessTtlSeconds;
    this.refreshTtlSeconds = refreshTtlSeconds;
    this.maxRefreshTokensPerClient = maxRefreshTokensPerClient;
    this.now = now;
    for (const client of clients) this.registerClient(client);
  }

  registerClient({ id, secret, scopes = [] }) {
    if (!id || !secret) throw new Error('client id and secret are required');
    this.#clients.set(id, { id, secretHash: sha256(secret), scopes: new Set(scopes), refreshTokens: [] });
  }

  authenticate(clientId, clientSecret) {
    const client = typeof clientId === 'string' ? this.#clients.get(clientId) : undefined;
    if (!client || typeof clientSecret !== 'string' || !timingSafeEqual(client.secretHash, sha256(clientSecret))) {
      throw new OAuthError(401, 'invalid_client', 'client authentication failed');
    }
    return client;
  }

  resolveScope(client, requested) {
    if (requested === undefined || requested === '') return [...client.scopes].join(' ');
    if (typeof requested !== 'string') throw new OAuthError(400, 'invalid_scope', 'scope must be a string');
    const scopes = requested.split(' ').filter(Boolean);
    for (const scope of scopes) {
      if (!client.scopes.has(scope)) throw new OAuthError(400, 'invalid_scope', `scope not allowed: ${scope}`);
    }
    return scopes.join(' ');
  }

  issueForClient(client, scope) {
    return this.#mint(client, scope);
  }

  refresh(client, refreshToken) {
    if (typeof refreshToken !== 'string' || refreshToken === '') {
      throw new OAuthError(400, 'invalid_request', 'refresh_token is required');
    }
    const record = this.#refreshTokens.get(refreshToken);
    if (!record || record.clientId !== client.id || record.expiresAt <= this.now()) {
      throw new OAuthError(400, 'invalid_grant', 'refresh token is invalid or expired');
    }
    // Rotation: a refresh token can be used once.
    this.#forgetRefreshToken(client, refreshToken);
    return this.#mint(client, record.scope);
  }

  introspect(token) {
    const claims = typeof token === 'string' ? this.#verify(token) : null;
    if (!claims || claims.exp * 1000 <= this.now()) return { active: false };
    return { active: true, client_id: claims.sub, scope: claims.scope, exp: claims.exp, jti: claims.jti };
  }

  revoke(client, token) {
    const record = this.#refreshTokens.get(token);
    if (record && record.clientId === client.id) this.#forgetRefreshToken(client, token);
  }

  #mint(client, scope) {
    const nowMs = this.now();
    const claims = {
      sub: client.id,
      scope,
      exp: Math.floor(nowMs / 1000) + this.accessTtlSeconds,
      jti: b64url(randomBytes(12)),
    };
    const refreshToken = b64url(randomBytes(32));
    this.#refreshTokens.set(refreshToken, {
      clientId: client.id,
      scope,
      expiresAt: nowMs + this.refreshTtlSeconds * 1000,
    });
    client.refreshTokens.push(refreshToken);
    // Keep the number of live refresh tokens per client bounded: the oldest go first.
    while (client.refreshTokens.length > this.maxRefreshTokensPerClient) {
      this.#refreshTokens.delete(client.refreshTokens.shift());
    }
    return {
      access_token: this.#sign(claims),
      token_type: 'Bearer',
      expires_in: this.accessTtlSeconds,
      refresh_token: refreshToken,
      scope,
    };
  }

  #forgetRefreshToken(client, token) {
    this.#refreshTokens.delete(token);
    const i = client.refreshTokens.indexOf(token);
    if (i !== -1) client.refreshTokens.splice(i, 1);
  }

  #sign(claims) {
    const payload = b64url(JSON.stringify(claims));
    const sig = createHmac('sha256', this.#signingKey).update(payload).digest('base64url');
    return `v1.${payload}.${sig}`;
  }

  #verify(token) {
    const [version, payload, sig] = token.split('.');
    if (version !== 'v1' || !payload || !sig) return null;
    const expected = createHmac('sha256', this.#signingKey).update(payload).digest();
    const given = Buffer.from(sig, 'base64url');
    if (given.length !== expected.length || !timingSafeEqual(given, expected)) return null;
    try {
      return JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    } catch {
      return null;
    }
  }
}
