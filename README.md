# clusia-sample-node

A small OAuth-style token service on `node:http`, with no dependencies.

| Route | What it does |
| --- | --- |
| `GET /health` | Liveness check |
| `POST /oauth/token` | `grant_type` `client_credentials` or `refresh_token`; returns an access token and a rotating refresh token |
| `POST /oauth/introspect` | `{ token }` → `{ active, client_id, scope, exp }` |
| `POST /oauth/revoke` | `{ token }` revokes a refresh token |

Every request is JSON and carries `client_id` and `client_secret`. The server starts with one demo client,
`demo` / `demo-secret` (override with `DEMO_CLIENT_ID` and `DEMO_CLIENT_SECRET`).

```sh
PORT=8080 npm start          # or: docker compose up --build
curl -s localhost:8080/oauth/token -H 'content-type: application/json' \
  -d '{"grant_type":"client_credentials","client_id":"demo","client_secret":"demo-secret"}'
npm test                     # node --test
```
