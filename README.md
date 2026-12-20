# idmesh-authority

The independent identity authority of idmesh: a daemon (`idmeshd`) and a control
CLI (`idmeshctl`), written in V with veb.

**Status: Phase 1 skeleton.** The daemons parse their arguments and exit; the
HTTP API, storage and federation land in the next phases.

## Layout

```
cmd/idmeshd/          authority daemon
cmd/idmeshctl/        control CLI (keys, certs, trust bundles, peers, backup)
config/example.toml   documented configuration
Dockerfile            multi-stage build (V pinned by tag)
```

## Build and run

```sh
v run cmd/idmeshd
v run cmd/idmeshctl --help

# or build binaries
v -o idmeshd cmd/idmeshd
v -o idmeshctl cmd/idmeshctl
```

The V compiler must be 0.5.x or newer.

## Modes

| Mode | Authenticates users | Own user store | Business data |
| --- | --- | --- | --- |
| `authority` | yes | yes | no |
| `system` | own users only | host system DB | yes |
| `hybrid` | yes | yes | yes |
| `relay` | no | no | no |

An authority can be deployed standalone, as a sidecar, or embedded through the
V SDK. The protocol is identical.

## Storage

SQLite only in v1 (`db.sqlite`), behind a `Store` interface. Data lives in
`/data` in Docker; WAL is enabled. Backup with `idmeshctl backup` once the
command lands.

## Docker

```sh
docker build -t idmesh/authority .
docker run -p 8080:8080 -v idmesh-data:/data idmesh/authority
```

The image builds V at the pinned `V_VERSION` tag, then compiles `idmeshd` and
`idmeshctl` in `-prod` mode. Runtime dependencies: `libsqlite3`, CA
certificates.

## Documentation

- [Architecture](../docs/architecture.md)
- [Protocol](../docs/protocol.md)
- [Transport](../docs/transport.md)
- [Security](../docs/security.md)
- [Plugin development](../docs/plugin-development.md)
- [Deployment](../docs/deployment.md)
- OpenAPI: [idmesh-spec](../idmesh-spec/openapi)

## Roadmap

- Phase 2: storage, users, sessions, password auth, JWKS, OAuth2 code + PKCE.
- Phase 3: MFA, magic link, SMTP notifier, admin API.
- Phase 4: event log, peers, trust bundle, WebSocket push, revocation, JWE.
- Phase 7: full OpenAPI conformance and the demo mesh.
