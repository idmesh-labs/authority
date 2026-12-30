// Pluggable user-data projections.
//
// Every place where an authority exposes user details (/userinfo, the admin
// users API, and access-token JWT claims) passes the default claims through
// the configured UserDataPlugin. Operators can add, replace or remove fields
// per surface, in-process (by implementing UserDataPlugin) or out-of-process
// via an HTTP plugin configured with user_data_plugin_url.
module idmesh

import json2
import net.http

pub const surface_userinfo = 'userinfo'
pub const surface_token = 'token'
pub const surface_admin = 'admin'

// UserDataContext is the input to a user-data plugin. base contains the
// authority's default claims for the surface; user contains the stored user
// record; client_id is non-empty for token and userinfo projections.
pub struct UserDataContext {
pub mut:
	surface   string
	user      User
	base      map[string]json2.Any
	client_id string
	node_id   string
}

// UserDataPlugin transforms the default user claims for a surface. Returning
// an empty map removes all claims; returning none falls back to the defaults.
pub interface UserDataPlugin {
	name() string
	project(ctx UserDataContext) !map[string]json2.Any
}

// DefaultUserDataPlugin returns the base claims unchanged.
pub struct DefaultUserDataPlugin {}

pub fn (p DefaultUserDataPlugin) name() string {
	return 'default'
}

pub fn (p DefaultUserDataPlugin) project(ctx UserDataContext) !map[string]json2.Any {
	return ctx.base
}

// UserDataPluginTransport is the HTTP seam of the HTTP user-data plugin
// (mockable in tests).
pub interface UserDataPluginTransport {
	post(url string, headers map[string]string, body string) !UserDataPluginResponse
}

// UserDataPluginResponse is a transport-neutral plugin response.
pub struct UserDataPluginResponse {
pub:
	status int
	body   string
}

// NetUserDataPluginTransport posts with net.http.
pub struct NetUserDataPluginTransport {}

// post sends the request and returns status and body.
pub fn (t NetUserDataPluginTransport) post(url string, headers map[string]string, body string) !UserDataPluginResponse {
	header := http.new_custom_header_from_map(headers)!
	resp := http.fetch(http.FetchConfig{
		url:    url
		method: .post
		header: header
		data:   body
	})!
	return UserDataPluginResponse{
		status: resp.status_code
		body:   resp.body
	}
}

// HttpUserDataPlugin delegates claim projection to an external HTTP service.
//
// Contract: POST <url> with
//   { "surface": "userinfo"|"token"|"admin", "user": {...}, "base": {...},
//     "client_id": "...", "node_id": "..." }
// and header X-Plugin-Secret (when configured). The service answers with a
// JSON object of claims to emit. A non-200 response or non-object body is an
// error.
pub struct HttpUserDataPlugin {
pub:
	url           string
	shared_secret string
	transport     UserDataPluginTransport
}

// name identifies the plugin.
pub fn (p HttpUserDataPlugin) name() string {
	return 'http-user-data'
}

// project calls the external service and parses the returned claims object.
pub fn (p HttpUserDataPlugin) project(ctx UserDataContext) !map[string]json2.Any {
	body := json2.encode(ctx, json2.EncoderOptions{})
	mut headers := {
		'Content-Type': 'application/json'
	}
	if p.shared_secret != '' {
		headers['X-Plugin-Secret'] = p.shared_secret
	}
	mut transport := p.transport
	if isnil(transport) {
		transport = NetUserDataPluginTransport{}
	}
	response := transport.post(p.url, headers, body)!
	if response.status < 200 || response.status >= 300 {
		return error('idmesh: user data plugin returned HTTP ${response.status}')
	}
	trimmed := response.body.trim_space()
	if trimmed.len == 0 || trimmed[0] != `{` {
		return error('idmesh: user data plugin returned a non-object body')
	}
	return json2.decode[map[string]json2.Any](trimmed, json2.DecoderOptions{})!
}

// project_user_data applies the service's plugin (if any) to base claims.
// A failing plugin falls back to base claims and logs the error, so a plugin
// outage never blocks login or administration.
pub fn (svc &Service) project_user_data(ctx UserDataContext) map[string]json2.Any {
	if isnil(svc.user_data_plugin) || svc.user_data_plugin.name() == 'default' {
		return ctx.base
	}
	mut full := ctx
	full.node_id = svc.config.node_id
	result := svc.user_data_plugin.project(full) or {
		eprintln('idmesh: user data plugin failed: ${err.msg()}')
		return ctx.base
	}
	return result
}

// base_userinfo_claims builds the default /userinfo claims for a user.
// `name` and arbitrary attributes live inside `additional`; `avatar` is also
// exposed flat for convenience.
pub fn base_userinfo_claims(user User) map[string]json2.Any {
	return {
		'sub':            json2.Any(user.fqid)
		'email':          json2.Any(user.email)
		'email_verified': json2.Any(user.email != '')
		'avatar':         json2.Any(user.additional_avatar())
		'additional':     json2.Any(user_additional_response(user))
	}
}

// base_admin_user_claims builds the default admin API projection for a user.
pub fn base_admin_user_claims(user User) map[string]json2.Any {
	return {
		'uid':         json2.Any(user.id)
		'fqid':        json2.Any(user.fqid)
		'username':    json2.Any(user.username)
		'email':       json2.Any(user.email)
		'status':      json2.Any(user.status)
		'mfa_enabled': json2.Any(user.mfa_enabled)
		'additional':  json2.Any(user_additional_response(user))
	}
}

// base_token_claims builds the default custom JWT claims for a user. Protocol
// fields (iss, sub, aud, exp, iat, jti, nonce, acr, amr) are always set by
// issue_access_token and cannot be overridden.
pub fn base_token_claims(user User) map[string]json2.Any {
	return {
		'sub':                json2.Any(user.fqid)
		'email':              json2.Any(user.email)
		'email_verified':     json2.Any(user.email != '')
		'preferred_username': json2.Any(user.username)
		'avatar':             json2.Any(user.additional_avatar())
		'additional':         json2.Any(user_additional_response(user))
	}
}
