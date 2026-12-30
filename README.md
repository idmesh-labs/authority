# idmesh-authority

The independent identity authority of idmesh: a daemon (`idmeshd`) and a
control CLI (`idmeshctl`), written in V with veb and SQLite.

## Status

v1 core implemented and tested:

- SQLite storage with a `Store` interface, WAL, and one audited SQL-quoting
  boundary
- Ed25519 node key, JWS (EdDSA) access tokens, JWKS
- Password login (Argon2id); second factors are auth-method plugins selected
  by config, with TOTP built in and an out-of-process HTTP plugin contract
  (any language)
- Magic-link login through a pluggable `Notifier` registry: console, SMTP,
  SMS gateway and an out-of-process webhook plugin, several active at once
- OAuth2 authorization code flow with mandatory PKCE (S256), refresh-token
  rotation with reuse detection, revocation, userinfo
- Consent page before a code is issued, bound to the browser session
- Browser sessions with `HttpOnly` cookies
- Layered rate limiting on login and magic-link endpoints
- Admin API: users (including TOTP enrollment), clients (secret returned
  once), peers, peer tokens
- Federation: signed hash-chained event log, peer-token-authenticated pull,
  key publication, account links
- Outbound pull worker (`sync_interval_seconds`) with peer tokens sealed at
  rest under the node encryption key
- Outbound WebSocket push dialer with a per-peer push cursor, ack tracking and
  idempotent retries
- WebSocket push stream (`ws_listen`): peer-token auth per message, per-issuer
  hash-chain verification, ack replies; verified end to end with a WS client
- HTTP event push (`POST /federation/v1/events`), peer-token authenticated,
  idempotent, sharing the same verification as the stream
- JWE end-to-end content encryption (X25519 + HKDF-SHA256 + AES-256-GCM) with the
  X25519 public key published in discovery
- Pluggable user-data projections: operators can override or extend user details
  in `/userinfo`, the admin users API and access-token JWT claims, either
  in-process (`UserDataPlugin`) or through an out-of-process HTTP plugin
  (`user_data_plugin_url`)
- HTTP layer served by veb; verified by `scripts/smoke.ps1`
- Direct HTTPS with `tls_cert`/`tls_key` (verified with a self-signed
  certificate), or TLS terminated at Caddy/Nginx (configs in the parent repo)

Endpoint-level OpenAPI conformance across SDKs is the remaining optional item;
the shared token-validation corpus already runs in all four SDKs.

## Layout

```
idmesh/            the authority module (module idmesh)
  config.v         TOML + env configuration
  models.v         domain models
  store.v          SQLite schema and user/client/session persistence
  store_oauth.v    authorization requests, codes, refresh tokens
  store_federation.v event log and peers
  keys.v           Ed25519 node key (file, 0600 on Unix)
  password.v       Argon2id
  totp.v           TOTP (RFC 6238)
  tokens.v         opaque tokens + hashing
  auth_jwt.v       signing and verifying access tokens
  auth_service.v   authentication and OAuth service layer
  federation.v     event log signing, peer tokens
  user_data.v      pluggable user-data projections (/userinfo, admin, token)
  http.v           veb routes (OAuth, userinfo, admin, federation)
cmd/idmeshd/       daemon
cmd/idmeshctl/     control CLI (health check today, key/trust tools later)
config/example.toml
scripts/smoke.ps1
Dockerfile
```

## Build and run

Requires V 0.5.x.

```sh
v -o idmeshd cmd/idmeshd
v -o idmeshctl cmd/idmeshctl

# set an admin token first
$env:IDMESH_ADMIN_TOKEN = 'change-me'   # Windows
# export IDMESH_ADMIN_TOKEN=change-me    # Linux

./idmeshd --config config/example.toml
```

Then:

```sh
curl http://127.0.0.1:8080/healthz
curl http://127.0.0.1:8080/.well-known/identity-node.json
curl http://127.0.0.1:8080/oauth/jwks.json
```

Create the first user and client:

```sh
curl -X POST -H "X-Admin-Token: change-me" -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"secret12345","display_name":"Alice"}' \
  http://127.0.0.1:8080/admin/v1/users

curl -X POST -H "X-Admin-Token: change-me" -H "Content-Type: application/json" \
  -d '{"client_id":"shop","name":"Shop","redirect_uris":["http://shop.local/cb"]}' \
  http://127.0.0.1:8080/admin/v1/clients
```

The client secret is returned once. Then open `/oauth/authorize` with
`client_id`, `redirect_uri`, `state`, `code_challenge` (S256) and
`code_challenge_method=S256`, sign in, and redeem the code at `/oauth/token`.

## Tests

```sh
v test idmesh        # store, crypto, OAuth service, federation, config, plugins (17 files)
```

The HTTP layer is covered by the smoke script (Windows) and the curl commands
above:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/smoke.ps1
```

## Docker

```sh
docker build -t idmesh/authority .
docker run -p 8080:8080 -v idmesh-data:/data \
  -e IDMESH_ADMIN_TOKEN=change-me idmesh/authority
```

Runtime dependencies: `libsqlite3`, CA certificates. The build downloads the
pinned prebuilt V release (`V_VERSION`, default `weekly.2026.50`); `BASE_IMAGE`
can be pointed at a local mirror when Docker Hub is unreachable. The image has
been built and the container smoke-tested (health, discovery, admin user
creation).

## Data and keys

- SQLite database: `data/idmesh.db` (WAL).
- Node signing key: `data/node.key` (0600 on Unix, separate from the DB).
- Back up both, with separate custody for the key.
- FQIDs are `username@<node_id>` in v1, e.g. `alice@idm:s1.corp`.

## Documentation

- [Architecture](../docs/architecture.md)
- [Protocol](../docs/protocol.md)
- [Transport](../docs/transport.md)
- [Security](../docs/security.md)
- [Deployment](../docs/deployment.md)
- OpenAPI: [idmesh-spec](../idmesh-spec/openapi)
