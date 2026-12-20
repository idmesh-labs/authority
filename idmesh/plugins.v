// Auth-method plugin host. In-process plugins are trusted V code; they are
// registered at startup and selected by configuration.
module idmesh

// AuthResponse is what a user submitted for a challenge.
pub struct AuthResponse {
pub:
	code string
}

// AuthContext is what a method sees while verifying a response.
// It carries the user record, so in-process plugins are trusted code.
pub struct AuthContext {
pub:
	user     User
	response AuthResponse
}

// AuthResult is the decision of a method.
pub struct AuthResult {
pub:
	ok  bool
	amr []string
}

// AuthMethod is the plugin contract for an authentication method.
pub interface AuthMethod {
	name() string
	verify(ctx AuthContext) !AuthResult
}

// PluginHost holds the registered auth methods.
pub struct PluginHost {
mut:
	auth_methods map[string]AuthMethod
}

// new_plugin_host returns an empty host.
pub fn new_plugin_host() PluginHost {
	return PluginHost{
		auth_methods: map[string]AuthMethod{}
	}
}

// register_auth_method adds a method; duplicate names are rejected.
pub fn (mut h PluginHost) register_auth_method(method AuthMethod) ! {
	if method.name() in h.auth_methods.keys() {
		return error('idmesh: auth method "${method.name()}" is already registered')
	}
	h.auth_methods[method.name()] = method
}

// auth_method finds a registered method by name.
pub fn (h &PluginHost) auth_method(name string) !AuthMethod {
	return h.auth_methods[name] or { return error('idmesh: unknown auth method "${name}"') }
}

// names lists registered methods (sorted for stable output).
pub fn (h &PluginHost) names() []string {
	mut names := h.auth_methods.keys()
	names.sort()
	return names
}

// TotpMethod is the built-in second factor (RFC 6238).
pub struct TotpMethod {}

// name identifies the method.
pub fn (m TotpMethod) name() string {
	return 'totp'
}

// verify checks a 6-digit code with a one-step window.
pub fn (m TotpMethod) verify(ctx AuthContext) !AuthResult {
	if verify_totp(ctx.user.totp_secret, ctx.response.code, 1) {
		return AuthResult{
			ok:  true
			amr: ['otp']
		}
	}
	return AuthResult{ ok: false }
}
