// Authentication and OAuth2 service layer.
//
// The service owns the logic; the HTTP layer (http.v) only parses requests,
// calls these methods and renders responses.
module idmesh

import crypto.sha256
import encoding.base64
import json2
import net.urllib
import time

// Service bundles the store, the node key and the configuration.
pub struct Service {
pub mut:
	store            Store
	key              KeyPair
	config           Config
	notifiers        []Notifier
	plugins          PluginHost
	user_data_plugin UserDataPlugin
	encryption_key   EncryptionKeyPair
}

// new_service builds a service with the console notifier and the built-in
// auth methods registered.
pub fn new_service(store Store, key KeyPair, config Config) Service {
	mut plugins := new_plugin_host()
	plugins.register_auth_method(TotpMethod{}) or {}
	return Service{
		store:            store
		key:              key
		config:           config
		notifiers:        [ConsoleNotifier{}]
		plugins:          plugins
		user_data_plugin: DefaultUserDataPlugin{}
	}
}

// notify delivers a message through every configured notifier. A failing
// notifier does not stop the others; failures are logged.
pub fn (svc &Service) notify(msg Message) {
	for notifier in svc.notifiers {
		notifier.send(msg) or {
			eprintln('idmesh: notifier ${notifier.name()} failed: ${err.msg()}')
		}
	}
}

// TokenResponse is an OAuth token endpoint answer.
pub struct TokenResponse {
pub:
	access_token  string
	token_type    string
	expires_in    i64
	refresh_token string
	id_token      string
	scope         string
}

// pkce_challenge is the S256 challenge of a verifier.
pub fn pkce_challenge(verifier string) string {
	return base64.url_encode(sha256.sum(verifier.bytes()))
}

// authenticate verifies password (and TOTP when enabled).
pub fn (mut svc Service) authenticate(username string, password string, otp string) !User {
	user := svc.store.find_user_by_username(username) or {
		return error('idmesh: invalid credentials')
	}
	if user.status != 'active' {
		return error('idmesh: account disabled')
	}
	if !verify_password(password, user.password_hash) {
		return error('idmesh: invalid credentials')
	}
	if user.mfa_enabled {
		if otp == '' {
			return error('idmesh: second factor required')
		}
		method := svc.plugins.auth_method(svc.config.second_factor) or {
			return error('idmesh: second factor method unavailable')
		}
		result := method.verify(AuthContext{
			user:     user
			response: AuthResponse{
				code: otp
			}
		}) or {
			return error('idmesh: invalid second factor')
		}
		if !result.ok {
			return error('idmesh: invalid second factor')
		}
	}
	return user
}

// enroll_totp generates a TOTP secret for a user and stores it disabled until
// the first valid code confirms it. Returns the secret for the otpauth URL.
pub fn (mut svc Service) enroll_totp(user_id string) !string {
	user := svc.store.find_user_by_id(user_id)!
	secret := generate_totp_secret()!
	svc.store.set_mfa(user.id, secret, false)!
	return secret
}

// confirm_totp enables MFA after the user proves possession of the secret.
pub fn (mut svc Service) confirm_totp(user_id string, code string) ! {
	user := svc.store.find_user_by_id(user_id)!
	if user.totp_secret == '' {
		return error('idmesh: no TOTP enrollment in progress')
	}
	if !verify_totp(user.totp_secret, code, 1) {
		return error('idmesh: invalid TOTP code')
	}
	svc.store.set_mfa(user.id, user.totp_secret, true)!
}

// create_session records a browser session for a user.
pub fn (mut svc Service) create_session(user User, amr []string) !Session {
	acr := if 'otp' in amr || 'totp' in amr { 'aal2' } else { 'aal1' }
	now := time.unix_now()
	return svc.store.create_session(Session{
		id:         random_token()!
		user_id:    user.id
		acr:        acr
		amr:        amr
		auth_time:  now
		expires_at: now + svc.config.session_ttl_seconds
	})
}

// create_auth_request validates the client and redirect URI and stores the
// pending authorization request.
pub fn (mut svc Service) create_auth_request(client_id string, redirect_uri string, state string, nonce string, code_challenge string, scope string) !AuthRequest {
	client := svc.store.find_client(client_id)!
	if !(redirect_uri in client.redirect_uris) {
		return error('idmesh: invalid redirect_uri')
	}
	if code_challenge == '' {
		return error('idmesh: code_challenge is required')
	}
	return svc.store.create_auth_request(AuthRequest{
		id:             random_token()!
		client_id:      client_id
		redirect_uri:   redirect_uri
		state:          state
		nonce:          nonce
		code_challenge: code_challenge
		scope:          scope
		expires_at:     time.unix_now() + svc.config.auth_request_ttl_seconds
	})
}

// issue_code stores a one-time code bound to the request and the session and
// returns the plaintext code for the redirect.
pub fn (mut svc Service) issue_code(req AuthRequest, user User, session Session) !string {
	code := random_token()!
	svc.store.create_auth_code(AuthCode{
		code_hash:       hash_token(code)
		user_id:         user.id
		auth_request_id: req.id
		client_id:       req.client_id
		redirect_uri:    req.redirect_uri
		code_challenge:  req.code_challenge
		session_id:      session.id
		nonce:           req.nonce
		scope:           req.scope
		expires_at:      time.unix_now() + svc.config.code_ttl_seconds
	})!
	return code
}

// exchange_code validates a code, its PKCE verifier, client and redirect URI,
// consumes the code and issues tokens.
pub fn (mut svc Service) exchange_code(code string, verifier string, client_id string, redirect_uri string) !TokenResponse {
	stored := svc.store.take_auth_code(hash_token(code))!
	if stored.client_id != client_id {
		return error('idmesh: client mismatch')
	}
	if stored.redirect_uri != redirect_uri {
		return error('idmesh: redirect_uri mismatch')
	}
	if !constant_time_equals(stored.code_challenge, pkce_challenge(verifier)) {
		return error('idmesh: invalid code_verifier')
	}
	session := svc.store.find_session(stored.session_id)!
	user := svc.store.find_user_by_id(stored.user_id)!
	client := svc.store.find_client(stored.client_id)!
	return svc.token_response(user, client, session.acr, session.amr, stored.nonce, stored.scope, '')
}

fn (mut svc Service) token_response(user User, client Client, acr string, amr []string, nonce string, scope string, family_id string) !TokenResponse {
	extra := svc.project_user_data(UserDataContext{
		surface:   surface_token
		user:      user
		base:      base_token_claims(user)
		client_id: client.client_id
	})
	access_token := issue_access_token(svc.key, svc.config.node_id, user.fqid, client.client_id, nonce, acr, amr, svc.config.access_token_ttl_seconds, extra)!
	refresh_token := random_token()!
	family := if family_id == '' { random_token()! } else { family_id }
	svc.store.create_refresh_token(RefreshToken{
		token_hash: hash_token(refresh_token)
		user_id:    user.id
		client_id:  client.client_id
		family_id:  family
		acr:        acr
		amr:        amr
		expires_at: time.unix_now() + svc.config.refresh_token_ttl_seconds
	})!
	return TokenResponse{
		access_token:  access_token
		token_type:    'Bearer'
		expires_in:    svc.config.access_token_ttl_seconds
		refresh_token: refresh_token
		id_token:      access_token
		scope:         scope
	}
}

// refresh rotates a refresh token. Reusing an already rotated token revokes
// the whole family.
pub fn (mut svc Service) refresh(refresh_token string, client_id string) !TokenResponse {
	stored := svc.store.find_refresh_token(hash_token(refresh_token))!
	if stored.revoked {
		return error('idmesh: refresh token revoked')
	}
	if stored.expires_at < time.unix_now() {
		return error('idmesh: refresh token expired')
	}
	if stored.client_id != client_id {
		return error('idmesh: client mismatch')
	}
	if stored.rotated_to != '' {
		svc.store.revoke_refresh_family(stored.family_id)!
		return error('idmesh: refresh token reuse detected')
	}
	user := svc.store.find_user_by_id(stored.user_id)!
	client := svc.store.find_client(stored.client_id)!
	response := svc.token_response(user, client, stored.acr, stored.amr, '', '', stored.family_id)!
	svc.store.mark_refresh_rotated(stored.token_hash, hash_token(response.refresh_token))!
	return response
}

// revoke invalidates a refresh token. Access tokens are short-lived JWTs and
// expire on their own; unknown values are ignored as RFC 7009 allows.
pub fn (mut svc Service) revoke(token string) ! {
	hash := hash_token(token)
	svc.store.find_refresh_token(hash) or { return }
	svc.store.revoke_refresh_token(hash)!
}

// PasswordResetResult is returned by send_password_reset.
pub struct PasswordResetResult {
pub:
	sent bool
}

// set_user_password sets an explicit password for a user, revoking any
// outstanding password reset links and refresh tokens.
pub fn (mut svc Service) set_user_password(user_id string, password string) ! {
	if password.len < 8 {
		return error('idmesh: password must be at least 8 characters')
	}
	user := svc.store.find_user_by_id(user_id)!
	hash := hash_password(password)!
	svc.store.set_password_hash(user.id, hash)!
	svc.store.revoke_password_resets(user.id)!
}

// generate_user_password creates a strong temporary password, stores its hash
// and returns the plaintext once.
pub fn (mut svc Service) generate_user_password(user_id string) !string {
	user := svc.store.find_user_by_id(user_id)!
	password, hash := generate_password_hash()!
	svc.store.set_password_hash(user.id, hash)!
	svc.store.revoke_password_resets(user.id)!
	return password
}

// send_password_reset issues a one-time reset link through the configured
// notifier. Returns false when the user has no email address.
pub fn (mut svc Service) send_password_reset(user_id string) !bool {
	user := svc.store.find_user_by_id(user_id)!
	if user.email == '' {
		return false
	}
	token := random_token()!
	svc.store.create_password_reset(hash_token(token), user.id, time.unix_now() + 900)!
	link := '${svc.base_url()}/oauth/password-reset?token=${urllib.query_escape(token)}'
	svc.notify(Message{
		channel: 'email'
		to:      user.email
		subject: 'Reset your idmesh password'
		body:    'Open this link to set a new password (valid for 15 minutes): ${link}'
	})
	return true
}

// consume_password_reset consumes a reset token and sets the new password.
pub fn (mut svc Service) consume_password_reset(token string, password string) ! {
	if password.len < 8 {
		return error('idmesh: password must be at least 8 characters')
	}
	user_id := svc.store.take_password_reset(hash_token(token))!
	hash := hash_password(password)!
	svc.store.set_password_hash(user_id, hash)!
	svc.store.revoke_password_resets(user_id)!
}

// userinfo verifies an access token and returns the projected user claims.
// The sub is always taken from the verified token, never from a plugin.
pub fn (mut svc Service) userinfo(access_token string) !map[string]json2.Any {
	claims := verify_access_token(svc.key, access_token)!
	user := svc.store.find_user_by_fqid(claims.sub)!
	mut out := svc.project_user_data(UserDataContext{
		surface:   surface_userinfo
		user:      user
		base:      base_userinfo_claims(user)
		client_id: claims.aud
	})
	out['sub'] = json2.Any(claims.sub)
	return out
}

// project_admin_user returns the projected claims for the admin users API.
// uid and fqid always identify the stored record.
pub fn (mut svc Service) project_admin_user(user User) map[string]json2.Any {
	mut out := svc.project_user_data(UserDataContext{
		surface: surface_admin
		user:    user
		base:    base_admin_user_claims(user)
	})
	out['uid'] = json2.Any(user.id)
	out['fqid'] = json2.Any(user.fqid)
	return out
}
