// HTTP layer (veb). Routes parse requests, call the service and render
// responses; all logic lives in auth_service.v and federation.v.
module idmesh

import encoding.base64
import json2
import net.http
import net.urllib
import time
import veb

// App is the veb application state.
pub struct App {
pub mut:
	svc        Service
	started_at i64
	limiter    RateLimiter
}

// Context is the veb request context.
pub struct Context {
	veb.Context
}

// ErrorResponse is the JSON error envelope.
pub struct ErrorResponse {
pub:
	error             string
	error_description string
}

// StatusResponse is the readiness payload.
pub struct StatusResponse {
pub:
	status  string
	storage string
}

// JwkResponse is a public key in JWK form.
pub struct JwkResponse {
pub:
	kty string
	crv string
	x   string
	kid string
	alg string
	use string
}

// JwksResponse is the key set.
pub struct JwksResponse {
pub:
	keys []JwkResponse
}

// NodeMetadataResponse is the discovery document.
pub struct NodeMetadataResponse {
pub:
	node_id               string
	display_name          string
	keys                  []JwkResponse
	encryption_keys       []JwkResponse
	endpoints             map[string]string
	max_staleness_seconds i64
}

// OidcConfigurationResponse is the OIDC discovery document.
pub struct OidcConfigurationResponse {
pub:
	issuer                           string
	authorization_endpoint           string
	token_endpoint                   string
	jwks_uri                         string
	userinfo_endpoint                string
	response_types_supported         []string
	grant_types_supported            []string
	code_challenge_methods_supported []string
	scopes_supported                 []string
}

// CreateUserInput is the admin request body.
pub struct CreateUserInput {
pub:
	username     string
	display_name string
	email        string
	password     string
	additional   map[string]json2.Any
}

// ClientResponse is the public view of a client.
pub struct ClientResponse {
pub:
	client_id     string
	name          string
	redirect_uris []string
	scopes        []string
	require_mfa   bool
	client_secret string
}

// CreateClientInput is the admin request body.
pub struct CreateClientInput {
pub:
	client_id     string
	name          string
	redirect_uris []string
	scopes        []string
	require_mfa   bool
}

// PeerInput is the admin request body.
pub struct PeerInput {
pub:
	node_id        string
	url            string
	trust          string = 'full'
	sync_mode      string = 'both'
	push_transport string = 'ws'
	outbound_token string
}

// PeerTokenResponse returns a credential once.
pub struct PeerTokenResponse {
pub:
	peer_token string
	expires_at i64
}

// public_jwk returns the public part of the node key.
pub fn public_jwk(key KeyPair) JwkResponse {
	return JwkResponse{
		kty: 'OKP'
		crv: 'Ed25519'
		x:   base64.url_encode(key.public_key)
		kid: key.kid
		alg: 'EdDSA'
		use: 'sig'
	}
}

// base_url is the outside URL of this node.
pub fn (app &App) base_url() string {
	if app.svc.config.advertise_url != '' {
		return app.svc.config.advertise_url.trim_right('/')
	}
	return 'http://${app.svc.config.listen}'
}

// encryption_jwk publishes the X25519 key used for peer-to-peer JWE.
pub fn encryption_jwk(pair EncryptionKeyPair) JwkResponse {
	x := base64.url_encode(pair.public_key)
	return JwkResponse{
		kty: 'OKP'
		crv: 'X25519'
		x:   x
		kid: 'enc-${x[..12]}'
		alg: 'ECDH-ES'
		use: 'enc'
	}
}

fn error_result(mut ctx Context, status http.Status, code string, description string) veb.Result {
	ctx.res.set_status(status)
	return ctx.json(ErrorResponse{
		error:             code
		error_description: description
	})
}

fn require_admin(app &App, header string) bool {
	if app.svc.config.admin_token == '' {
		return false
	}
	return constant_time_equals(header, app.svc.config.admin_token)
}

// admin_header is the value handlers pass to require_admin.
fn admin_header(ctx &Context) string {
	return ctx.get_custom_header('X-Admin-Token') or { '' }
}

// --- health and discovery ---

@['/healthz'; get]
pub fn (app &App) healthz(mut ctx Context) veb.Result {
	return ctx.text('ok')
}

@['/readyz'; get]
pub fn (app &App) readyz(mut ctx Context) veb.Result {
	return ctx.json(StatusResponse{
		status:  'ok'
		storage: 'sqlite'
	})
}

@['/.well-known/identity-node.json'; get]
pub fn (app &App) node_metadata(mut ctx Context) veb.Result {
	base := app.base_url()
	encryption_keys := if app.svc.encryption_key.public_key.len == 32 {
		[encryption_jwk(app.svc.encryption_key)]
	} else {
		[]JwkResponse{}
	}
	return ctx.json(NodeMetadataResponse{
		node_id:               app.svc.config.node_id
		display_name:          app.svc.config.node_name
		keys:                  [public_jwk(app.svc.key)]
		encryption_keys:       encryption_keys
		endpoints:             {
			'authorize': '${base}/oauth/authorize'
			'token':     '${base}/oauth/token'
			'jwks':      '${base}/oauth/jwks.json'
			'userinfo':  '${base}/userinfo'
			'events':    '${base}/federation/v1/events'
			'stream':    '${base.replace('http', 'ws')}/federation/v1/stream'
			'links':     '${base}/federation/v1/links'
		}
		max_staleness_seconds: 86400
	})
}

@['/.well-known/openid-configuration'; get]
pub fn (app &App) oidc_configuration(mut ctx Context) veb.Result {
	base := app.base_url()
	return ctx.json(OidcConfigurationResponse{
		issuer:                           app.svc.config.node_id
		authorization_endpoint:           '${base}/oauth/authorize'
		token_endpoint:                   '${base}/oauth/token'
		jwks_uri:                         '${base}/oauth/jwks.json'
		userinfo_endpoint:                '${base}/userinfo'
		response_types_supported:         ['code']
		grant_types_supported:            ['authorization_code', 'refresh_token']
		code_challenge_methods_supported: ['S256']
		scopes_supported:                 ['openid', 'profile', 'email']
	})
}

@['/oauth/jwks.json'; get]
pub fn (app &App) jwks(mut ctx Context) veb.Result {
	return ctx.json(JwksResponse{
		keys: [public_jwk(app.svc.key)]
	})
}

// --- authorization code flow ---

fn login_page(request AuthRequest, error_text string) string {
	error_html := if error_text == '' {
		''
	} else {
		'<p class="error">${error_text}</p>'
	}
	return '<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Sign in</title>
<style>body{font-family:system-ui,sans-serif;max-width:360px;margin:10vh auto;padding:0 1rem}
input,button{width:100%;padding:.6rem;margin:.3rem 0;box-sizing:border-box}
.error{color:#b00020}</style></head><body>
<h1>Sign in</h1>${error_html}
<form method="post" action="/oauth/login">
<input type="hidden" name="request_id" value="${request.id}">
<input name="username" placeholder="Username" autocomplete="username" required>
<input name="password" type="password" placeholder="Password" autocomplete="current-password" required>
<input name="otp" placeholder="One-time code (if MFA)" inputmode="numeric">
<button type="submit">Continue</button>
</form>
<h2>Or use a magic link</h2>
<form method="post" action="/oauth/magic">
<input type="hidden" name="request_id" value="${request.id}">
<input name="email" type="email" placeholder="Email" autocomplete="email" required>
<button type="submit">Email me a sign-in link</button>
</form></body></html>'
}

fn redirect_with_code(mut ctx Context, request AuthRequest, code string) veb.Result {
	target := '${request.redirect_uri}?code=${urllib.query_escape(code)}&state=${urllib.query_escape(request.state)}'
	return ctx.redirect(target, veb.RedirectParams{
		typ: .found
	})
}

@['/oauth/authorize'; get]
pub fn (mut app App) authorize(mut ctx Context) veb.Result {
	client_id := ctx.query['client_id'] or { '' }
	redirect_uri := ctx.query['redirect_uri'] or { '' }
	state := ctx.query['state'] or { '' }
	nonce := ctx.query['nonce'] or { '' }
	challenge := ctx.query['code_challenge'] or { '' }
	scope := ctx.query['scope'] or { 'openid' }
	response_type := ctx.query['response_type'] or { 'code' }
	if client_id == '' || redirect_uri == '' || response_type != 'code' {
		return error_result(mut ctx, .bad_request, 'invalid_request', 'client_id, redirect_uri and response_type=code are required')
	}
	request := app.svc.create_auth_request(client_id, redirect_uri, state, nonce, challenge, scope) or {
		return error_result(mut ctx, .bad_request, 'invalid_request', err.msg())
	}
	// Existing authority session: issue the code without asking again.
	if cookie := ctx.get_cookie('idmesh_session') {
		if session := app.svc.store.find_session(cookie) {
			if user := app.svc.store.find_user_by_id(session.user_id) {
				code := app.svc.issue_code(request, user, session) or {
					return error_result(mut ctx, .internal_server_error, 'server_error', err.msg())
				}
				app.svc.store.consume_auth_request(request.id) or {}
				return redirect_with_code(mut ctx, request, code)
			}
		}
	}
	ctx.set_content_type('text/html; charset=utf-8')
	return ctx.html(login_page(request, ''))
}

@['/oauth/login'; post]
pub fn (mut app App) login(mut ctx Context) veb.Result {
	if !app.limiter.allow('login:${ctx.ip()}', app.svc.config.login_rate_limit, 60) {
		return error_result(mut ctx, .too_many_requests, 'rate_limited', 'too many attempts, retry later')
	}
	request_id := ctx.form['request_id'] or { '' }
	request := app.svc.store.find_auth_request(request_id) or {
		return error_result(mut ctx, .bad_request, 'invalid_request', 'authorization request expired')
	}
	username := ctx.form['username'] or { '' }
	password := ctx.form['password'] or { '' }
	otp := ctx.form['otp'] or { '' }
	user := app.svc.authenticate(username, password, otp) or {
		ctx.set_content_type('text/html; charset=utf-8')
		return ctx.html(login_page(request, err.msg()))
	}
	amr := if user.mfa_enabled { ['pwd', 'otp'] } else { ['pwd'] }
	session := app.svc.create_session(user, amr) or {
		return error_result(mut ctx, .internal_server_error, 'server_error', err.msg())
	}
	ctx.set_cookie(http.Cookie{
		name:      'idmesh_session'
		value:     session.id
		path:      '/'
		http_only: true
		same_site: .same_site_lax_mode
	})
	app.svc.store.audit(AuditRecord{
		actor:   user.fqid
		action:  'login'
		target:  request.client_id
		ip:      ctx.ip()
		outcome: 'success'
	}) or {}
	// Consent is collected before a code is issued.
	return ctx.redirect('/oauth/consent?request_id=${urllib.query_escape(request.id)}',
		veb.RedirectParams{
			typ: .see_other
		})
}

fn consent_page_html(request AuthRequest, client Client, username string) string {
	scopes := if request.scope == '' { []string{} } else { request.scope.split(' ') }
	mut scope_items := ''
	for scope in scopes {
		scope_items += '<li><code>${html_escape_text(scope)}</code></li>'
	}
	if scope_items == '' {
		scope_items = '<li><code>openid</code></li>'
	}
	return '<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Authorize ${html_escape_text(client.name)}</title>
<style>body{font-family:system-ui,sans-serif;max-width:420px;margin:10vh auto;padding:0 1rem}
button{padding:.6rem 1rem;margin:.3rem .3rem .3rem 0}</style></head><body>
<h1>Continue to ${html_escape_text(client.name)}</h1>
<p>Signed in as <strong>${html_escape_text(username)}</strong>.</p>
<p><code>${html_escape_text(client.client_id)}</code> is asking for:</p>
<ul>${scope_items}</ul>
<form method="post" action="/oauth/consent">
<input type="hidden" name="request_id" value="${request.id}">
<button name="decision" value="approve" type="submit">Approve</button>
<button name="decision" value="deny" type="submit">Deny</button>
</form></body></html>'
}

fn html_escape_text(value string) string {
	return value.replace_each(['&', '&amp;', '<', '&lt;', '>', '&gt;', '"', '&quot;', "'", '&#39;'])
}

fn session_from_cookie(mut app App, cookie string) ?Session {
	return app.svc.store.find_session(cookie) or { return none }
}

@['/oauth/consent'; get]
pub fn (mut app App) consent(mut ctx Context) veb.Result {
	request_id := ctx.query['request_id'] or { '' }
	request := app.svc.store.find_auth_request(request_id) or {
		return error_result(mut ctx, .bad_request, 'invalid_request', 'authorization request expired')
	}
	cookie := ctx.get_cookie('idmesh_session') or {
		return error_result(mut ctx, .unauthorized, 'login_required', 'sign in first')
	}
	session := session_from_cookie(mut app, cookie) or {
		return error_result(mut ctx, .unauthorized, 'login_required', 'session expired')
	}
	user := app.svc.store.find_user_by_id(session.user_id) or {
		return error_result(mut ctx, .unauthorized, 'login_required', 'unknown session user')
	}
	client := app.svc.store.find_client(request.client_id) or {
		return error_result(mut ctx, .bad_request, 'invalid_client', 'unknown client')
	}
	ctx.set_content_type('text/html; charset=utf-8')
	return ctx.html(consent_page_html(request, client, user.username))
}

@['/oauth/consent'; post]
pub fn (mut app App) consent_submit(mut ctx Context) veb.Result {
	request_id := ctx.form['request_id'] or { '' }
	decision := ctx.form['decision'] or { 'deny' }
	request := app.svc.store.find_auth_request(request_id) or {
		return error_result(mut ctx, .bad_request, 'invalid_request', 'authorization request expired')
	}
	cookie := ctx.get_cookie('idmesh_session') or {
		return error_result(mut ctx, .unauthorized, 'login_required', 'sign in first')
	}
	session := session_from_cookie(mut app, cookie) or {
		return error_result(mut ctx, .unauthorized, 'login_required', 'session expired')
	}
	user := app.svc.store.find_user_by_id(session.user_id) or {
		return error_result(mut ctx, .unauthorized, 'login_required', 'unknown session user')
	}
	if decision != 'approve' {
		app.svc.store.consume_auth_request(request.id) or {}
		return ctx.redirect('${request.redirect_uri}?error=access_denied&state=${urllib.query_escape(request.state)}',
			veb.RedirectParams{
				typ: .found
			})
	}
	code := app.svc.issue_code(request, user, session) or {
		return error_result(mut ctx, .internal_server_error, 'server_error', err.msg())
	}
	app.svc.store.consume_auth_request(request.id) or {}
	return redirect_with_code(mut ctx, request, code)
}

@['/oauth/magic'; post]
pub fn (mut app App) magic_request(mut ctx Context) veb.Result {
	if !app.limiter.allow('magic:${ctx.ip()}', app.svc.config.magic_rate_limit, 60) {
		return error_result(mut ctx, .too_many_requests, 'rate_limited', 'too many attempts, retry later')
	}
	request_id := ctx.form['request_id'] or { '' }
	email := ctx.form['email'] or { '' }
	if _ := app.svc.store.find_auth_request(request_id) {
		app.svc.send_magic_link(email, request_id) or {
			eprintln('idmesh: magic link delivery failed: ${err.msg()}')
		}
	}
	// Always the same answer, whether or not the address exists.
	return ctx.html('<p>If the address exists, a sign-in link has been sent.</p>')
}

@['/oauth/magic/verify'; get]
pub fn (mut app App) magic_verify(mut ctx Context) veb.Result {
	token := ctx.query['token'] or { '' }
	result := app.svc.consume_magic_link(token) or {
		return error_result(mut ctx, .bad_request, 'invalid_token', 'magic link is invalid, expired or already used')
	}
	target := '${result.redirect_uri}?code=${urllib.query_escape(result.code)}&state=${urllib.query_escape(result.state)}'
	return ctx.redirect(target, veb.RedirectParams{
		typ: .found
	})
}

@['/oauth/token'; post]
pub fn (mut app App) token(mut ctx Context) veb.Result {
	grant_type := ctx.form['grant_type'] or { '' }
	client_id := ctx.form['client_id'] or { '' }
	match grant_type {
		'authorization_code' {
			code := ctx.form['code'] or { '' }
			verifier := ctx.form['code_verifier'] or { '' }
			redirect_uri := ctx.form['redirect_uri'] or { '' }
			tokens := app.svc.exchange_code(code, verifier, client_id, redirect_uri) or {
				ctx.res.set_status(.bad_request)
				return ctx.json(ErrorResponse{
					error:             'invalid_grant'
					error_description: err.msg()
				})
			}
			return ctx.json(tokens)
		}
		'refresh_token' {
			refresh_token := ctx.form['refresh_token'] or { '' }
			tokens := app.svc.refresh(refresh_token, client_id) or {
				ctx.res.set_status(.bad_request)
				return ctx.json(ErrorResponse{
					error:             'invalid_grant'
					error_description: err.msg()
				})
			}
			return ctx.json(tokens)
		}
		else {
			ctx.res.set_status(.bad_request)
			return ctx.json(ErrorResponse{
				error:             'unsupported_grant_type'
				error_description: 'expected authorization_code or refresh_token'
			})
		}
	}
}

@['/userinfo'; get]
pub fn (mut app App) userinfo(mut ctx Context) veb.Result {
	header := ctx.get_header(.authorization) or { '' }
	token := bearer_value(header) or {
		return error_result(mut ctx, .unauthorized, 'invalid_token', 'missing bearer token')
	}
	info := app.svc.userinfo(token) or {
		return error_result(mut ctx, .unauthorized, 'invalid_token', err.msg())
	}
	return ctx.json(info)
}

@['/oauth/revoke'; post]
pub fn (mut app App) revoke(mut ctx Context) veb.Result {
	token := ctx.form['token'] or { '' }
	app.svc.revoke(token) or {
		return error_result(mut ctx, .internal_server_error, 'server_error', err.msg())
	}
	return ctx.text('')
}

// --- admin API ---

@['/admin/v1/users'; get]
pub fn (mut app App) admin_list_users(mut ctx Context) veb.Result {
	if !require_admin(app, admin_header(ctx)) {
		return error_result(mut ctx, .unauthorized, 'unauthorized', 'X-Admin-Token required')
	}
	users := app.svc.store.list_users(100) or {
		return error_result(mut ctx, .internal_server_error, 'server_error', err.msg())
	}
	mut projected := []map[string]json2.Any{}
	for user in users {
		projected << app.svc.project_admin_user(user)
	}
	return ctx.send_response_to_client('application/json', json2.encode(projected, json2.EncoderOptions{}))
}

@['/admin/v1/users'; post]
pub fn (mut app App) admin_create_user(mut ctx Context) veb.Result {
	if !require_admin(app, admin_header(ctx)) {
		return error_result(mut ctx, .unauthorized, 'unauthorized', 'X-Admin-Token required')
	}
	input := ctx.bind[CreateUserInput]() or {
		return error_result(mut ctx, .bad_request, 'invalid_request', err.msg())
	}
	if input.username == '' || input.password == '' {
		return error_result(mut ctx, .bad_request, 'invalid_request', 'username and password are required')
	}
	hash := hash_password(input.password) or {
		return error_result(mut ctx, .internal_server_error, 'server_error', err.msg())
	}
	mut additional := default_additional(input.additional)
	name_val := additional['name'] or { json2.Any('') }
	if name_val.str() == '' && input.display_name != '' {
		additional['name'] = json2.Any(input.display_name)
	}
	user := app.svc.store.create_user(User{
		id:            random_token() or { '' }
		fqid:          '${input.username}@${app.svc.config.node_id}'
		username:      input.username
		display_name:  input.display_name
		email:         input.email
		status:        'active'
		password_hash: hash
		created_at:    time.unix_now()
		additional:    additional
	}) or {
		return error_result(mut ctx, .conflict, 'conflict', err.msg())
	}
	append_event(mut app.svc.store, app.svc.key, app.svc.config.node_id, 'user.create', '{"fqid":"${user.fqid}"}') or {}
	app.svc.store.audit(AuditRecord{
		actor:   'admin'
		action:  'user.create'
		target:  user.fqid
		outcome: 'success'
	}) or {}
	return ctx.send_response_to_client('application/json', json2.encode(app.svc.project_admin_user(user), json2.EncoderOptions{}))
}

struct UpdateUserInput {
	display_name string
	email        string
	status       string
	additional   map[string]json2.Any
}

struct PasswordInput {
	mode     string
	password string
}

struct GeneratedPasswordResponse {
	password string
}

struct ResetLinkResponse {
	sent bool
}

@['/admin/v1/users/:uid'; get]
pub fn (mut app App) admin_get_user(mut ctx Context, uid string) veb.Result {
	if !require_admin(app, admin_header(ctx)) {
		return error_result(mut ctx, .unauthorized, 'unauthorized', 'X-Admin-Token required')
	}
	user := app.svc.store.find_user_by_id(uid) or {
		return error_result(mut ctx, .not_found, 'not_found', err.msg())
	}
	return ctx.send_response_to_client('application/json', json2.encode(app.svc.project_admin_user(user), json2.EncoderOptions{}))
}

@['/admin/v1/users/:uid'; patch]
pub fn (mut app App) admin_update_user(mut ctx Context, uid string) veb.Result {
	if !require_admin(app, admin_header(ctx)) {
		return error_result(mut ctx, .unauthorized, 'unauthorized', 'X-Admin-Token required')
	}
	mut user := app.svc.store.find_user_by_id(uid) or {
		return error_result(mut ctx, .not_found, 'not_found', err.msg())
	}
	input := ctx.bind[UpdateUserInput]() or {
		return error_result(mut ctx, .bad_request, 'invalid_request', err.msg())
	}
	mut additional := default_additional(input.additional)
	name_val := additional['name'] or { json2.Any('') }
	if name_val.str() == '' && input.display_name != '' {
		additional['name'] = json2.Any(input.display_name)
	}
	user.additional = additional
	user.display_name = input.display_name
	user.email = input.email
	if input.status in ['active', 'disabled'] {
		user.status = input.status
	}
	updated := app.svc.store.update_user(user) or {
		return error_result(mut ctx, .internal_server_error, 'server_error', err.msg())
	}
	app.svc.store.audit(AuditRecord{
		actor:   'admin'
		action:  'user.update'
		target:  updated.fqid
		outcome: 'success'
	}) or {}
	return ctx.send_response_to_client('application/json', json2.encode(app.svc.project_admin_user(updated), json2.EncoderOptions{}))
}

@['/admin/v1/users/:uid'; delete]
pub fn (mut app App) admin_delete_user(mut ctx Context, uid string) veb.Result {
	if !require_admin(app, admin_header(ctx)) {
		return error_result(mut ctx, .unauthorized, 'unauthorized', 'X-Admin-Token required')
	}
	user := app.svc.store.find_user_by_id(uid) or {
		return error_result(mut ctx, .not_found, 'not_found', err.msg())
	}
	app.svc.store.delete_user(uid) or {
		return error_result(mut ctx, .internal_server_error, 'server_error', err.msg())
	}
	payload := '{"fqid":"${user.fqid}"}'
	append_event(mut app.svc.store, app.svc.key, app.svc.config.node_id, 'user.delete', payload) or {}
	app.svc.store.audit(AuditRecord{
		actor:   'admin'
		action:  'user.delete'
		target:  user.fqid
		outcome: 'success'
	}) or {}
	return ctx.json(StatusResponse{ status: 'ok', storage: 'sqlite' })
}

@['/admin/v1/users/:uid/password'; post]
pub fn (mut app App) admin_user_password(mut ctx Context, uid string) veb.Result {
	if !require_admin(app, admin_header(ctx)) {
		return error_result(mut ctx, .unauthorized, 'unauthorized', 'X-Admin-Token required')
	}
	input := ctx.bind[PasswordInput]() or {
		return error_result(mut ctx, .bad_request, 'invalid_request', err.msg())
	}
	match input.mode {
		'generate' {
			password := app.svc.generate_user_password(uid) or {
				return error_result(mut ctx, .not_found, 'not_found', err.msg())
			}
			app.svc.store.audit(AuditRecord{
				actor:   'admin'
				action:  'user.password.generate'
				target:  uid
				outcome: 'success'
			}) or {}
			return ctx.json(GeneratedPasswordResponse{ password: password })
		}
		'reset_link' {
			sent := app.svc.send_password_reset(uid) or {
				return error_result(mut ctx, .not_found, 'not_found', err.msg())
			}
			return ctx.json(ResetLinkResponse{ sent: sent })
		}
		'', 'set' {
			app.svc.set_user_password(uid, input.password) or {
				return error_result(mut ctx, .bad_request, 'invalid_request', err.msg())
			}
			app.svc.store.audit(AuditRecord{
				actor:   'admin'
				action:  'user.password.set'
				target:  uid
				outcome: 'success'
			}) or {}
			return ctx.json(StatusResponse{ status: 'ok', storage: 'sqlite' })
		}
		else {
			return error_result(mut ctx, .bad_request, 'invalid_request', 'unknown password mode')
		}
	}
}

fn password_reset_page(token string, error_text string) string {
	error_html := if error_text == '' {
		''
	} else {
		'<p class="error">${html_escape_text(error_text)}</p>'
	}
	return '<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Set a new password</title>
<style>body{font-family:system-ui,sans-serif;max-width:360px;margin:10vh auto;padding:0 1rem}
input,button{width:100%;padding:.6rem;margin:.3rem 0;box-sizing:border-box}.error{color:#b00020}</style></head><body>
<h1>Set a new password</h1>${error_html}
<form method="post" action="/oauth/password-reset">
<input type="hidden" name="token" value="${html_escape_text(token)}">
<input name="password" type="password" placeholder="New password (min 8 characters)" required>
<button type="submit">Update password</button>
</form></body></html>'
}

@['/oauth/password-reset'; get]
pub fn (mut app App) password_reset_form(mut ctx Context) veb.Result {
	ctx.set_content_type('text/html; charset=utf-8')
	return ctx.html(password_reset_page(ctx.query['token'] or { '' }, ''))
}

@['/oauth/password-reset'; post]
pub fn (mut app App) password_reset_submit(mut ctx Context) veb.Result {
	token := ctx.form['token'] or { '' }
	password := ctx.form['password'] or { '' }
	app.svc.consume_password_reset(token, password) or {
		ctx.set_content_type('text/html; charset=utf-8')
		return ctx.html(password_reset_page(token, err.msg()))
	}
	ctx.set_content_type('text/html; charset=utf-8')
	return ctx.html('<p>Password updated. <a href="/oauth/authorize">Sign in</a></p>')
}

@['/admin/v1/clients'; get]
pub fn (mut app App) admin_list_clients(mut ctx Context) veb.Result {
	if !require_admin(app, admin_header(ctx)) {
		return error_result(mut ctx, .unauthorized, 'unauthorized', 'X-Admin-Token required')
	}
	clients := app.svc.store.list_clients() or {
		return error_result(mut ctx, .internal_server_error, 'server_error', err.msg())
	}
	return ctx.json(clients.map(ClientResponse{
		client_id:     it.client_id
		name:          it.name
		redirect_uris: it.redirect_uris
		scopes:        it.scopes
		require_mfa:   it.require_mfa
	}))
}

@['/admin/v1/clients'; post]
pub fn (mut app App) admin_create_client(mut ctx Context) veb.Result {
	if !require_admin(app, admin_header(ctx)) {
		return error_result(mut ctx, .unauthorized, 'unauthorized', 'X-Admin-Token required')
	}
	input := ctx.bind[CreateClientInput]() or {
		return error_result(mut ctx, .bad_request, 'invalid_request', err.msg())
	}
	if input.client_id == '' || input.redirect_uris.len == 0 {
		return error_result(mut ctx, .bad_request, 'invalid_request', 'client_id and redirect_uris are required')
	}
	secret := random_token() or { '' }
	client := app.svc.store.create_client(Client{
		client_id:     input.client_id
		name:          input.name
		secret_hash:   hash_token(secret)
		redirect_uris: input.redirect_uris
		scopes:        input.scopes
		require_mfa:   input.require_mfa
	}) or {
		return error_result(mut ctx, .conflict, 'conflict', err.msg())
	}
	return ctx.json(ClientResponse{
		client_id:     client.client_id
		name:          client.name
		redirect_uris: client.redirect_uris
		scopes:        client.scopes
		require_mfa:   client.require_mfa
		client_secret: secret
	})
}

struct UpdateClientInput {
	name          string
	redirect_uris []string
	scopes        []string
	require_mfa   bool
}

fn client_response_no_secret(client Client) ClientResponse {
	return ClientResponse{
		client_id:     client.client_id
		name:          client.name
		redirect_uris: client.redirect_uris
		scopes:        client.scopes
		require_mfa:   client.require_mfa
	}
}

@['/admin/v1/clients/:client_id'; get]
pub fn (mut app App) admin_get_client(mut ctx Context, client_id string) veb.Result {
	if !require_admin(app, admin_header(ctx)) {
		return error_result(mut ctx, .unauthorized, 'unauthorized', 'X-Admin-Token required')
	}
	client := app.svc.store.find_client(client_id) or {
		return error_result(mut ctx, .not_found, 'not_found', err.msg())
	}
	return ctx.json(client_response_no_secret(client))
}

@['/admin/v1/clients/:client_id'; patch]
pub fn (mut app App) admin_update_client(mut ctx Context, client_id string) veb.Result {
	if !require_admin(app, admin_header(ctx)) {
		return error_result(mut ctx, .unauthorized, 'unauthorized', 'X-Admin-Token required')
	}
	mut client := app.svc.store.find_client(client_id) or {
		return error_result(mut ctx, .not_found, 'not_found', err.msg())
	}
	input := ctx.bind[UpdateClientInput]() or {
		return error_result(mut ctx, .bad_request, 'invalid_request', err.msg())
	}
	client.name = input.name
	client.redirect_uris = input.redirect_uris
	client.scopes = input.scopes
	client.require_mfa = input.require_mfa
	updated := app.svc.store.update_client(client) or {
		return error_result(mut ctx, .internal_server_error, 'server_error', err.msg())
	}
	return ctx.json(client_response_no_secret(updated))
}

@['/admin/v1/clients/:client_id'; delete]
pub fn (mut app App) admin_delete_client(mut ctx Context, client_id string) veb.Result {
	if !require_admin(app, admin_header(ctx)) {
		return error_result(mut ctx, .unauthorized, 'unauthorized', 'X-Admin-Token required')
	}
	app.svc.store.delete_client(client_id) or {
		return error_result(mut ctx, .not_found, 'not_found', err.msg())
	}
	app.svc.store.audit(AuditRecord{
		actor:   'admin'
		action:  'client.delete'
		target:  client_id
		outcome: 'success'
	}) or {}
	return ctx.json(StatusResponse{ status: 'ok', storage: 'sqlite' })
}

@['/admin/v1/peers'; get]
pub fn (mut app App) admin_list_peers(mut ctx Context) veb.Result {
	if !require_admin(app, admin_header(ctx)) {
		return error_result(mut ctx, .unauthorized, 'unauthorized', 'X-Admin-Token required')
	}
	peers := app.svc.store.list_peers() or {
		return error_result(mut ctx, .internal_server_error, 'server_error', err.msg())
	}
	return ctx.json(peers)
}

@['/admin/v1/peers'; post]
pub fn (mut app App) admin_add_peer(mut ctx Context) veb.Result {
	if !require_admin(app, admin_header(ctx)) {
		return error_result(mut ctx, .unauthorized, 'unauthorized', 'X-Admin-Token required')
	}
	input := ctx.bind[PeerInput]() or {
		return error_result(mut ctx, .bad_request, 'invalid_request', err.msg())
	}
	if input.node_id == '' || input.url == '' {
		return error_result(mut ctx, .bad_request, 'invalid_request', 'node_id and url are required')
	}
	app.svc.store.upsert_peer(Peer{
		node_id:        input.node_id
		url:            input.url
		trust:          input.trust
		sync_mode:      input.sync_mode
		push_transport: input.push_transport
	}) or {
		return error_result(mut ctx, .internal_server_error, 'server_error', err.msg())
	}
	if input.outbound_token != '' {
		if app.svc.encryption_key.public_key.len != 32 {
			return error_result(mut ctx, .bad_request, 'invalid_request', 'encryption key is not configured')
		}
		encrypted := encrypt_peer_token(app.svc.encryption_key, input.outbound_token) or {
			return error_result(mut ctx, .internal_server_error, 'server_error', err.msg())
		}
		app.svc.store.set_peer_outbound_token(input.node_id, encrypted) or {
			return error_result(mut ctx, .internal_server_error, 'server_error', err.msg())
		}
	}
	return ctx.json(StatusResponse{
		status:  'ok'
		storage: 'sqlite'
	})
}

struct PeerResponseRow {
	node_id        string
	url            string
	trust          string
	sync_mode      string
	push_transport string
	status         string
	last_seen      i64
	has_token      bool
}

fn peer_response_row(mut store Store, peer Peer) PeerResponseRow {
	has_token := if _ := store.peer_outbound_token(peer.node_id) { true } else { false }
	return PeerResponseRow{
		node_id:        peer.node_id
		url:            peer.url
		trust:          peer.trust
		sync_mode:      peer.sync_mode
		push_transport: peer.push_transport
		status:         peer.status
		last_seen:      peer.last_seen
		has_token:      has_token
	}
}

@['/admin/v1/peers/:node_id'; get]
pub fn (mut app App) admin_get_peer(mut ctx Context, node_id string) veb.Result {
	if !require_admin(app, admin_header(ctx)) {
		return error_result(mut ctx, .unauthorized, 'unauthorized', 'X-Admin-Token required')
	}
	peer := app.svc.store.find_peer(node_id) or {
		return error_result(mut ctx, .not_found, 'not_found', err.msg())
	}
	return ctx.json(peer_response_row(mut app.svc.store, peer))
}

struct UpdatePeerInput {
	url            string
	trust          string
	sync_mode      string
	push_transport string
	status         string
}

@['/admin/v1/peers/:node_id'; patch]
pub fn (mut app App) admin_update_peer(mut ctx Context, node_id string) veb.Result {
	if !require_admin(app, admin_header(ctx)) {
		return error_result(mut ctx, .unauthorized, 'unauthorized', 'X-Admin-Token required')
	}
	input := ctx.bind[UpdatePeerInput]() or {
		return error_result(mut ctx, .bad_request, 'invalid_request', err.msg())
	}
	current := app.svc.store.find_peer(node_id) or {
		return error_result(mut ctx, .not_found, 'not_found', err.msg())
	}
	mut peer := Peer{
		node_id:        node_id
		url:            if input.url == '' { current.url } else { input.url }
		trust:          if input.trust == '' { current.trust } else { input.trust }
		sync_mode:      if input.sync_mode == '' { current.sync_mode } else { input.sync_mode }
		push_transport: if input.push_transport == '' {
			current.push_transport
		} else {
			input.push_transport
		}
		status:         current.status
	}
	if input.status in ['pending', 'active', 'disabled'] {
		peer.status = input.status
	}
	app.svc.store.update_peer(peer) or {
		return error_result(mut ctx, .internal_server_error, 'server_error', err.msg())
	}
	return ctx.json(peer_response_row(mut app.svc.store, peer))
}

@['/admin/v1/peers/:node_id'; delete]
pub fn (mut app App) admin_delete_peer(mut ctx Context, node_id string) veb.Result {
	if !require_admin(app, admin_header(ctx)) {
		return error_result(mut ctx, .unauthorized, 'unauthorized', 'X-Admin-Token required')
	}
	app.svc.store.remove_peer(node_id) or {
		return error_result(mut ctx, .internal_server_error, 'server_error', err.msg())
	}
	app.svc.store.audit(AuditRecord{
		actor:   'admin'
		action:  'peer.delete'
		target:  node_id
		outcome: 'success'
	}) or {}
	return ctx.json(StatusResponse{ status: 'ok', storage: 'sqlite' })
}

@['/admin/v1/peers/:node_id/token'; post]
pub fn (mut app App) admin_peer_token(mut ctx Context, node_id string) veb.Result {
	if !require_admin(app, admin_header(ctx)) {
		return error_result(mut ctx, .unauthorized, 'unauthorized', 'X-Admin-Token required')
	}
	token := create_peer_token(mut app.svc.store, node_id, [
		'events:read',
		'events:write',
		'links:read',
		'keys:read',
	], 3600) or {
		return error_result(mut ctx, .internal_server_error, 'server_error', err.msg())
	}
	return ctx.json(PeerTokenResponse{
		peer_token: token
		expires_at: time.unix_now() + 3600
	})
}

// TotpEnrollment is the enrollment answer; the secret is shown once.
pub struct TotpEnrollment {
pub:
	secret      string
	otpauth_url string
}

@['/admin/v1/users/:uid/mfa'; post]
pub fn (mut app App) admin_enroll_mfa(mut ctx Context, uid string) veb.Result {
	if !require_admin(app, admin_header(ctx)) {
		return error_result(mut ctx, .unauthorized, 'unauthorized', 'X-Admin-Token required')
	}
	user := app.svc.store.find_user_by_id(uid) or {
		return error_result(mut ctx, .not_found, 'not_found', err.msg())
	}
	secret := app.svc.enroll_totp(uid) or {
		return error_result(mut ctx, .internal_server_error, 'server_error', err.msg())
	}
	label := urllib.query_escape('idmesh:${user.username}')
	return ctx.json(TotpEnrollment{
		secret:      secret
		otpauth_url: 'otpauth://totp/${label}?secret=${secret}&issuer=idmesh'
	})
}

@['/admin/v1/users/:uid/mfa/verify'; post]
pub fn (mut app App) admin_confirm_mfa(mut ctx Context, uid string) veb.Result {
	if !require_admin(app, admin_header(ctx)) {
		return error_result(mut ctx, .unauthorized, 'unauthorized', 'X-Admin-Token required')
	}
	code := ctx.form['code'] or { '' }
	app.svc.confirm_totp(uid, code) or {
		return error_result(mut ctx, .bad_request, 'invalid_code', err.msg())
	}
	return ctx.json(StatusResponse{
		status:  'ok'
		storage: 'sqlite'
	})
}

@['/admin/v1/peers/:node_id/outbound-token'; post]
pub fn (mut app App) admin_peer_outbound_token(mut ctx Context, node_id string) veb.Result {
	if !require_admin(app, admin_header(ctx)) {
		return error_result(mut ctx, .unauthorized, 'unauthorized', 'X-Admin-Token required')
	}
	token := ctx.form['token'] or { '' }
	if token == '' {
		return error_result(mut ctx, .bad_request, 'invalid_request', 'token is required')
	}
	if app.svc.encryption_key.public_key.len != 32 {
		return error_result(mut ctx, .bad_request, 'invalid_request', 'encryption key is not configured')
	}
	encrypted := encrypt_peer_token(app.svc.encryption_key, token) or {
		return error_result(mut ctx, .internal_server_error, 'server_error', err.msg())
	}
	app.svc.store.set_peer_outbound_token(node_id, encrypted) or {
		return error_result(mut ctx, .internal_server_error, 'server_error', err.msg())
	}
	return ctx.json(StatusResponse{
		status:  'ok'
		storage: 'sqlite'
	})
}

// --- federation ---

fn peer_from_header(mut app App, header string, scope string) ?PeerToken {
	token := bearer_value(header) or { return none }
	return verify_peer_token(mut app.svc.store, token, scope) or { return none }
}

@['/federation/v1/events'; get]
pub fn (mut app App) federation_events(mut ctx Context) veb.Result {
	if _ := peer_from_header(mut app, ctx.get_header(.authorization) or { '' }, 'events:read') {
	} else {
		return error_result(mut ctx, .unauthorized, 'unauthorized', 'valid peer token required')
	}
	since := (ctx.query['since'] or { '0' }).i64()
	limit := (ctx.query['limit'] or { '100' }).int()
	events := app.svc.store.events_since(since, limit) or {
		return error_result(mut ctx, .internal_server_error, 'server_error', err.msg())
	}
	mut items := []string{}
	for event in events {
		items << event_json(event)
	}
	next := if events.len > 0 { events[events.len - 1].seq } else { since }
	has_more := events.len == limit
	body := '{"events":[${items.join(',')}],"next":${next},"has_more":${has_more}}'
	return ctx.send_response_to_client('application/json', body)
}

// PushAck confirms a stored peer event.
pub struct PushAck {
pub:
	seq i64
}

@['/federation/v1/events'; post]
pub fn (mut app App) federation_push(mut ctx Context) veb.Result {
	peer := peer_from_header(mut app, ctx.get_header(.authorization) or { '' }, 'events:write') or {
		return error_result(mut ctx, .unauthorized, 'unauthorized', 'valid peer token required')
	}
	wire := json2.decode[WireEvent](ctx.req.data, json2.DecoderOptions{}) or {
		return error_result(mut ctx, .bad_request, 'invalid_request', err.msg())
	}
	accept_peer_event(mut app.svc.store, peer.peer_id, wire) or {
		return error_result(mut ctx, .bad_request, 'invalid_event', err.msg())
	}
	return ctx.json(PushAck{
		seq: wire.seq
	})
}

fn event_json(event Event) string {
	return '{"seq":${event.seq},"prev":"${event.prev}","type":"${event.typ}","issuer":"${event.issuer}","iat":"${event.iat}","payload":${event.payload},"sig":"${event.sig}"}'
}

@['/federation/v1/keys'; get]
pub fn (mut app App) federation_keys(mut ctx Context) veb.Result {
	if _ := peer_from_header(mut app, ctx.get_header(.authorization) or { '' }, 'keys:read') {
	} else {
		return error_result(mut ctx, .unauthorized, 'unauthorized', 'valid peer token required')
	}
	return ctx.json(NodeKeysResponse{
		node_id:    app.svc.config.node_id
		signing:    [public_jwk(app.svc.key)]
		encryption: []
	})
}

// NodeKeysResponse is the peer key document.
pub struct NodeKeysResponse {
pub:
	node_id    string
	signing    []JwkResponse
	encryption []JwkResponse
}

// AccountLinkInput is the federation request body.
pub struct AccountLinkInput {
pub:
	a     string
	b     string
	iat   string
	sig_a string
	sig_b string
}

@['/federation/v1/links'; get]
pub fn (mut app App) federation_links(mut ctx Context) veb.Result {
	if _ := peer_from_header(mut app, ctx.get_header(.authorization) or { '' }, 'links:read') {
	} else {
		return error_result(mut ctx, .unauthorized, 'unauthorized', 'valid peer token required')
	}
	fqid := ctx.query['fqid'] or { '' }
	if fqid == '' {
		return error_result(mut ctx, .bad_request, 'invalid_request', 'fqid is required')
	}
	links := app.svc.store.links_for(fqid) or {
		return error_result(mut ctx, .internal_server_error, 'server_error', err.msg())
	}
	return ctx.json(links)
}

@['/federation/v1/links'; post]
pub fn (mut app App) federation_propose_link(mut ctx Context) veb.Result {
	peer := peer_from_header(mut app, ctx.get_header(.authorization) or { '' }, 'links:write') or {
		return error_result(mut ctx, .unauthorized, 'unauthorized', 'valid peer token required')
	}
	input := ctx.bind[AccountLinkInput]() or {
		return error_result(mut ctx, .bad_request, 'invalid_request', err.msg())
	}
	link := propose_link(mut app.svc.store, app.svc.key, app.svc.config.node_id, peer.peer_id, AccountLink{
		a:     input.a
		b:     input.b
		iat:   input.iat
		sig_a: input.sig_a
		sig_b: input.sig_b
	}) or {
		return error_result(mut ctx, .bad_request, 'invalid_request', err.msg())
	}
	return ctx.json(link)
}
