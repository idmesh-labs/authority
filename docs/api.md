# API reference

Three surfaces: the HTTP API, the WebSocket federation stream, and the V module
used by embedders.

## Pluggable user data

User details are never hard-wired into the responses. Every projection of user
data passes through a `UserDataPlugin` (`idmesh/user_data.v`), selected by
`surface`:

| Surface | Applies to | Default fields |
| --- | --- | --- |
| `userinfo` | `GET /userinfo` | `sub`, `email`, `email_verified`, `avatar`, `additional` |
| `token` | extra claims in the signed access token | `sub`, `email`, `email_verified`, `preferred_username`, `avatar`, `additional` |
| `admin` | `GET/POST/PATCH /admin/v1/users` | `uid`, `fqid`, `username`, `email`, `status`, `mfa_enabled`, `additional` |

### Additional user data

Every user has an `additional` JSON object with two predefined keys, `name`
and `avatar` (both empty strings by default). It can hold any additional JSON
fields chosen by the operator, such as `department`, `locale` or `phone`.
`name` moved from the old top-level `display_name` into `additional.name`;
`display_name` is no longer emitted in user projections, and existing databases
are migrated on startup by copying `display_name` into `additional.name`.

`additional` is editable through `POST /admin/v1/users` and
`PATCH /admin/v1/users/{uid}` and visible in admin responses, `/userinfo`,
access-token JWT claims, and the `user` object passed to a user-data plugin.
The flat `avatar` field mirrors `additional.avatar` for convenience.

The plugin receives the stored `user` record, the `base` claims map, `surface`,
`client_id` (for `token`/`userinfo`) and `node_id`, and returns a JSON object of
claims to emit. It may add, replace or remove any field. Protocol invariants
cannot be forged: `iss`, `sub`, `aud`, `exp`, `iat`, `jti`, `nonce`, `acr` and
`amr` in signed tokens are set by the authority; `sub` in `/userinfo` comes from
the verified token; `uid` and `fqid` in admin responses always identify the
stored user. A failing plugin logs the error and falls back to the base claims,
so an outage never blocks login or administration.

Two ways to plug in:

1. **In-process (embedders):** implement `UserDataPlugin` (`name() string`,
   `project(ctx UserDataContext) !map[string]json2.Any`) and assign it to
   `service.user_data_plugin`.
2. **Out-of-process (operators):** set `user_data_plugin_url` (and optionally
   `user_data_plugin_secret`) in TOML or `IDMESH_USER_DATA_PLUGIN_URL` /
   `IDMESH_USER_DATA_PLUGIN_SECRET`. The authority POSTs
   `{ "surface": "...", "user": {...}, "base": {...}, "client_id": "...", "node_id": "..." }`
   with `X-Plugin-Secret` and expects a JSON object in return. The service can
   be written in any language.

## HTTP API

Base URL `http(s)://<listen>`. JSON errors:

```json
{ "error": "invalid_grant", "error_description": "code expired" }
```

### Discovery and health

| Method | Path | Returns |
| --- | --- | --- |
| GET | `/healthz` | `ok` |
| GET | `/readyz` | `{ "status": "ok", "storage": "sqlite" }` |
| GET | `/.well-known/identity-node.json` | node id, name, signing/encryption JWKs, endpoints |
| GET | `/.well-known/openid-configuration` | OIDC document |
| GET | `/oauth/jwks.json` | `{ "keys": [...] }` |

### Login and token

| Method | Path | Auth | Body |
| --- | --- | --- | --- |
| GET | `/oauth/authorize` | - | query: `client_id`, `redirect_uri`, `response_type=code`, `state`, `nonce`, `code_challenge`, `code_challenge_method=S256`, `scope` |
| POST | `/oauth/login` | - | form: `request_id`, `username`, `password`, `otp` |
| POST | `/oauth/magic` | - | form: `request_id`, `email` |
| GET | `/oauth/magic/verify` | - | query: `token` |
| GET/POST | `/oauth/consent` | session cookie | form: `request_id`, `decision=approve\|deny` |
| POST | `/oauth/token` | client | form: `grant_type`, `code`, `redirect_uri`, `client_id`, `code_verifier` / `refresh_token` |
| GET | `/userinfo` | bearer | - |
| POST | `/oauth/revoke` | client | form: `token`, `client_id` |

Token response:

```json
{ "access_token": "eyJ...", "token_type": "Bearer", "expires_in": 600,
  "refresh_token": "...", "id_token": "eyJ...", "scope": "openid" }
```

Access tokens are EdDSA JWTs: `iss` (node id), `sub` (FQID), `aud` (client),
`exp`, `iat`, `jti`, `nonce`, `acr`, `amr`, `link`.

### Admin API (`X-Admin-Token`)

| Method | Path | Body / notes |
| --- | --- | --- |
| GET | `/admin/v1/users` | list (100) |
| POST | `/admin/v1/users` | `{username, password, email, additional}` (`display_name` accepted for compatibility) |
| GET | `/admin/v1/users/{uid}` | one user |
| PATCH | `/admin/v1/users/{uid}` | `{additional, email, status}` (`active`\|`disabled`) |
| DELETE | `/admin/v1/users/{uid}` | deletes user, sessions, tokens and reset links |
| POST | `/admin/v1/users/{uid}/password` | `{mode: "generate"\|"reset_link"}` or `{"password": "..."}`; `generate` returns `{password}` once, `reset_link` emails a one-time link |
| POST | `/admin/v1/users/{uid}/mfa` | returns `{secret, otpauth_url}` |
| POST | `/admin/v1/users/{uid}/mfa/verify` | form `code` |
| GET/POST | `/admin/v1/clients` | `{client_id, name, redirect_uris, scopes, require_mfa}`; the secret is returned once |
| GET | `/admin/v1/clients/{client_id}` | one client (no secret) |
| PATCH | `/admin/v1/clients/{client_id}` | `{name, redirect_uris, scopes, require_mfa}` |
| DELETE | `/admin/v1/clients/{client_id}` | deletes client and pending codes |
| GET/POST | `/admin/v1/peers` | `{node_id, url, trust, sync_mode, push_transport, outbound_token}` |
| GET | `/admin/v1/peers/{node_id}` | one peer plus `has_token` |
| PATCH | `/admin/v1/peers/{node_id}` | `{url, trust, sync_mode, push_transport, status}` |
| DELETE | `/admin/v1/peers/{node_id}` | deletes peer and revokes its tokens |
| POST | `/admin/v1/peers/{node_id}/token` | returns `{peer_token, expires_at}` |
| POST | `/admin/v1/peers/{node_id}/outbound-token` | form `token` (sealed at rest) |

### Password reset flow

`POST /admin/v1/users/{uid}/password` with `{"mode":"reset_link"}` creates a
hashed one-time token (15-minute TTL) and delivers a link through the
configured notifier:

```
GET  /oauth/password-reset?token=<token>     # form
POST /oauth/password-reset                   # form: token, password (min 8 chars)
```

Setting or generating a password revokes outstanding reset links for that user.

### Federation API (peer token, scoped)

| Method | Path | Scope |
| --- | --- | --- |
| GET | `/federation/v1/events?since=&limit=` | `events:read` |
| POST | `/federation/v1/events` | `events:write` |
| GET | `/federation/v1/links?fqid=` | `links:read` |
| POST | `/federation/v1/links` | `links:write` |
| GET | `/federation/v1/keys` | `keys:read` |

Events: `{seq, prev, type, issuer, iat, payload, sig}`. The receiver checks the
issuer namespace and the per-issuer hash chain; duplicates are idempotent.

## WebSocket stream

`GET /federation/v1/stream` on the `ws_listen` port upgrades to WebSocket.
Text messages:

```json
{ "v": 1, "kind": "hello", "from": "idm:s2.corp", "peer_token": "idmp_...", "msg_id": "h1" }
{ "v": 1, "kind": "event", "from": "idm:s2.corp", "peer_token": "idmp_...", "msg_id": "m1",
  "event": { "seq": 1, "prev": "", "type": "account.link", "issuer": "idm:s2.corp",
             "iat": "2026-01-01T00:00:00Z", "payload": {}, "sig": "..." } }
{ "v": 1, "kind": "ping" }
```

Replies: `{"kind":"hello","node_id":"..."}`, `{"kind":"ack","msg_id":"m1","seq":1}`,
`{"kind":"pong"}`, `{"kind":"error","error":"..."}`.

## V module API

### Store (`idmesh/store*.v`)

`open_store(path) !Store`, `close() !`, `create_user`, `find_user_by_username`,
`find_user_by_fqid`, `find_user_by_id`, `find_user_by_email`, `list_users`,
`set_password_hash`, `set_mfa`, `disable_user`, `create_client`,
`find_client`, `list_clients`, `create_session`, `find_session`,
`revoke_session`, `audit`, `audit_count`, `create_auth_request`,
`find_auth_request`, `consume_auth_request`, `create_auth_code`,
`take_auth_code`, `create_refresh_token`, `find_refresh_token`,
`mark_refresh_rotated`, `revoke_refresh_family`, `revoke_refresh_token`,
`insert_event`, `last_event`, `events_since`, `upsert_peer`, `list_peers`,
`remove_peer`, `create_peer_token`, `find_peer_token`, `revoke_peer_tokens`,
`last_peer_event`, `insert_peer_event`, `peer_event_count`,
`set_peer_outbound_token`, `peer_outbound_token`, `peer_push_cursor`,
`set_peer_push_cursor`, `create_magic_link`, `take_magic_link`, `upsert_link`,
`links_for`, `remove_link`.

### Keys and tokens

- `load_or_create_key(path) !KeyPair`, `key_id(public_key) string`
- `sign_jwt(key, claims) !string`, `issue_access_token(...) !string`,
  `verify_access_token(key, token) !AccessClaims`, `jwks_json(key) string`
- `load_or_create_encryption_key(path) !EncryptionKeyPair`,
  `jwe_encrypt(public, plaintext) !string`, `jwe_decrypt(private, payload) ![]u8`
- `hash_password(password) !string`, `verify_password(password, hash) bool`

### Authentication

- `new_service(store, key, config) Service`
- `UserDataPlugin` interface: `name() string`,
  `project(ctx UserDataContext) !map[string]json2.Any`;
  `DefaultUserDataPlugin`, `HttpUserDataPlugin`
- `project_user_data(ctx UserDataContext) map[string]json2.Any`,
  `project_admin_user(user User) map[string]json2.Any`,
  `base_userinfo_claims`, `base_token_claims`, `base_admin_user_claims`
- `authenticate(username, password, otp) !User`
- `create_session(user, amr) !Session`
- `create_auth_request(...) !AuthRequest`, `issue_code(request, user, session) !string`
- `exchange_code(code, verifier, client_id, redirect_uri) !TokenResponse`
- `refresh(refresh_token, client_id) !TokenResponse`, `revoke(token) !`
- `userinfo(access_token) !map[string]json2.Any`
- `send_magic_link(email, request_id) !string`, `consume_magic_link(token) !MagicResult`
- `enroll_totp(user_id) !string`, `confirm_totp(user_id, code) !`
- `notify(Message)` (all configured notifiers)
- `pkce_challenge(verifier) string`

### Plugins

- `PluginHost`: `register_auth_method(AuthMethod) !`, `auth_method(name) !AuthMethod`,
  `names() []string`
- `AuthMethod` interface: `name() string`, `verify(AuthContext) !AuthResult`
- `TotpMethod` (built in), `HttpAuthMethod` (out-of-process HTTP contract)
- `Notifier` interface with `ConsoleNotifier`, `SmtpNotifier`, `SmsNotifier`,
  `WebhookNotifier`

### Federation and sync

- `append_event(mut store, key, issuer, type, payload) !Event`,
  `verify_event(public_key, event) bool`
- `create_peer_token(mut store, peer_id, scopes, ttl) !string`,
  `verify_peer_token(mut store, token, scope) !PeerToken`
- `propose_link(mut store, key, issuer, peer_id, link) !AccountLink`
- `accept_peer_event(mut store, peer_id, wire) !`
- `pull_peer_events(transport, mut store, peer, token, limit) !int`,
  `push_peer_events(peer, token, node_id, events) !int`, `push_once(...) !int`,
  `sync_once(...) !int`, `start_sync_worker(db_path, encryption, node_id, interval)`

### Rate limiting

`RateLimiter.allow(key, limit, window_seconds) bool`, `reset()`.
