import { createServer } from 'node:http';
import { RefreshQueue } from './coalesce.js';
import { OAuthError, TokenService } from './tokens.js';

const MAX_BODY_BYTES = 16 * 1024;

function send(res, status, body, headers = {}) {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    'content-type': 'application/json',
    'content-length': Buffer.byteLength(payload),
    'cache-control': 'no-store',
    ...headers,
  });
  res.end(payload);
}

async function readJson(req) {
  const type = req.headers['content-type'] ?? '';
  if (!type.startsWith('application/json')) {
    throw new OAuthError(415, 'invalid_request', 'content-type must be application/json');
  }
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) throw new OAuthError(413, 'invalid_request', 'request body too large');
    chunks.push(chunk);
  }
  try {
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    if (body === null || typeof body !== 'object' || Array.isArray(body)) throw new Error('not an object');
    return body;
  } catch {
    throw new OAuthError(400, 'invalid_request', 'body must be a JSON object');
  }
}

export function createApp({ tokens = new TokenService(), queue = new RefreshQueue() } = {}) {
  const startedAt = Date.now();

  const routes = {
    'GET /health': async () => [200, { status: 'ok', uptime_s: Math.round((Date.now() - startedAt) / 1000) }],

    'POST /oauth/token': async (req) => {
      const body = await readJson(req);
      const client = tokens.authenticate(body.client_id, body.client_secret);
      switch (body.grant_type) {
        // The client is authenticated above, so only callers with valid
        // credentials share a result.
        case 'client_credentials': {
          const scope = tokens.resolveScope(client, body.scope);
          return [200, await queue.run(`cc:${client.id}:${scope}`, () => tokens.issueForClient(client, scope))];
        }
        case 'refresh_token': {
          const refreshToken = body.refresh_token;
          return [200, await queue.run(`rt:${client.id}:${refreshToken}`, () => tokens.refresh(client, refreshToken))];
        }
        case undefined:
          throw new OAuthError(400, 'invalid_request', 'grant_type is required');
        default:
          throw new OAuthError(400, 'unsupported_grant_type', `unsupported grant_type: ${body.grant_type}`);
      }
    },

    'POST /oauth/introspect': async (req) => {
      const body = await readJson(req);
      tokens.authenticate(body.client_id, body.client_secret);
      return [200, tokens.introspect(body.token)];
    },

    'POST /oauth/revoke': async (req) => {
      const body = await readJson(req);
      const client = tokens.authenticate(body.client_id, body.client_secret);
      tokens.revoke(client, body.token);
      return [200, {}];
    },
  };

  return createServer(async (req, res) => {
    const path = new URL(req.url, 'http://localhost').pathname;
    const handler = routes[`${req.method} ${path}`];
    try {
      if (!handler) {
        const known = Object.keys(routes).some((r) => r.endsWith(` ${path}`));
        throw known
          ? new OAuthError(405, 'invalid_request', 'method not allowed')
          : new OAuthError(404, 'not_found', 'no such route');
      }
      const [status, body] = await handler(req);
      send(res, status, body);
    } catch (err) {
      if (err instanceof OAuthError) {
        send(res, err.status, err, err.status === 401 ? { 'www-authenticate': 'Basic realm="oauth"' } : {});
      } else {
        console.error(err);
        send(res, 500, { error: 'server_error', error_description: 'internal error' });
      }
    }
  });
}
