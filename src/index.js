import { createApp } from './server.js';
import { TokenService } from './tokens.js';

const port = Number(process.env.PORT ?? 8080);

const tokens = new TokenService({
  signingKey: process.env.TOKEN_SIGNING_KEY ? Buffer.from(process.env.TOKEN_SIGNING_KEY) : undefined,
  clients: [
    {
      // Local demo client. Configure real clients outside of the image.
      id: process.env.DEMO_CLIENT_ID ?? 'demo',
      secret: process.env.DEMO_CLIENT_SECRET ?? 'demo-secret',
      scopes: ['read', 'write'],
    },
  ],
});

const server = createApp({ tokens });

server.listen(port, '0.0.0.0', () => {
  console.log(`token service listening on :${server.address().port}`);
});

function shutdown(signal) {
  console.log(`${signal} received, draining connections`);
  server.close(() => process.exit(0));
  server.closeIdleConnections();
  setTimeout(() => process.exit(1), 10_000).unref();
}

process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
