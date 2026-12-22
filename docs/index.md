# authority documentation

The independent identity authority of idmesh (`idmeshd`) and its control CLI
(`idmeshctl`), written in V with veb and SQLite.

- [API reference](api.md) - HTTP API, WebSocket stream and V module API
- [Repository README](https://github.com/idmesh-labs/authority/blob/main/README.md)
- [Configuration example](https://github.com/idmesh-labs/authority/blob/main/config/example.toml)
- [Smoke script](https://github.com/idmesh-labs/authority/blob/main/scripts/smoke.ps1)

## What it does

- OAuth2 authorization code flow with mandatory PKCE, consent, refresh
  rotation with reuse detection, revocation and userinfo
- Password (Argon2id), TOTP and magic-link login; auth-method plugin host
- Admin API for users, clients, peers and peer tokens
- Federation: signed hash-chained log, HTTP/WS push and pull, peer tokens,
  account links, JWE content encryption
- Direct HTTPS (`tls_cert`/`tls_key`) or TLS at Caddy/Nginx

## Module map

`idmesh/` holds the module: `store*.v` (SQLite), `keys.v`/`auth_jwt.v`
(Ed25519 keys and tokens), `auth_service.v`, `magic.v`, `federation.v`,
`ws.v`, `ws_push.v`, `sync.v`, `plugins.v`, `notifier.v`, `jwe.v`,
`rate_limit.v`, `http.v`. `cmd/idmeshd` and `cmd/idmeshctl` are the entry
points.

## Tests

`v test idmesh` runs the unit suites; `scripts/smoke.ps1` and the parent
repository's `scripts/api_conformance.ps1` exercise the HTTP API end to end.

## Family

Contract: [spec](https://idmesh-labs.github.io/spec/) ·
UI: [console](https://idmesh-labs.github.io/console/) ·
Docs: [idmesh](https://idmesh-labs.github.io/idmesh/).
