// Out-of-process auth-method plugin: an AuthMethod backed by an HTTP service
// that can be written in any language and deployed separately.
module idmesh

import json2
import net.http

// AuthPluginResponse is a transport-neutral plugin response.
pub struct AuthPluginResponse {
pub:
	status int
	body   string
}

// AuthPluginTransport is the HTTP seam of the auth plugin (mockable).
pub interface AuthPluginTransport {
	post(url string, headers map[string]string, body string) !AuthPluginResponse
}

// NetAuthPluginTransport posts with net.http.
pub struct NetAuthPluginTransport {}

// post sends the request and returns status and body.
pub fn (t NetAuthPluginTransport) post(url string, headers map[string]string, body string) !AuthPluginResponse {
	header := http.new_custom_header_from_map(headers)!
	resp := http.fetch(http.FetchConfig{
		url:    url
		method: .post
		header: header
		data:   body
	})!
	return AuthPluginResponse{
		status: resp.status_code
		body:   resp.body
	}
}

// AuthPluginRequest is the JSON sent to the plugin.
pub struct AuthPluginRequest {
pub:
	fqid string
	code string
}

// AuthPluginDecision is the JSON the plugin returns.
pub struct AuthPluginDecision {
pub:
	ok  bool
	amr []string
}

// HttpAuthMethod calls an external auth service for a decision.
//
// Contract: POST <url> with
//   { "fqid": "alice@s1.corp", "code": "123456" }
// and header X-Plugin-Secret. The plugin answers
//   { "ok": true, "amr": ["http"] }
pub struct HttpAuthMethod {
pub:
	plugin_name   string = 'http'
	url           string
	shared_secret string
	transport     AuthPluginTransport
}

// name identifies the method (registered as "http" by default).
pub fn (m HttpAuthMethod) name() string {
	return m.plugin_name
}

// verify delegates the decision to the external service.
pub fn (m HttpAuthMethod) verify(ctx AuthContext) !AuthResult {
	body := json2.encode(AuthPluginRequest{
		fqid: ctx.user.fqid
		code: ctx.response.code
	}, json2.EncoderOptions{})
	response := m.transport.post(m.url, {
		'Content-Type':    'application/json'
		'X-Plugin-Secret': m.shared_secret
	}, body)!
	if response.status != 200 {
		return error('idmesh: auth plugin returned HTTP ${response.status}')
	}
	decision := json2.decode[AuthPluginDecision](response.body, json2.DecoderOptions{})!
	return AuthResult{
		ok:  decision.ok
		amr: decision.amr
	}
}
