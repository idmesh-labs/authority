// Domain models of an idmesh authority.
module idmesh

import json2

// User is a local account. FQID is `username@node_id`.
// additional is a JSON object of user-defined attributes. It always contains
// the predefined keys "name" and "avatar" (empty string when unset).
pub struct User {
pub mut:
	id            string
	fqid          string
	username      string
	display_name  string // legacy column, kept for DB compatibility
	email         string
	status        string // active | disabled
	password_hash string
	totp_secret   string
	mfa_enabled   bool
	created_at    i64
	additional    map[string]json2.Any
}

// Client is a relying system registered on this authority.
pub struct Client {
pub mut:
	client_id     string
	name          string
	secret_hash   string
	redirect_uris []string
	scopes        []string
	require_mfa   bool
}

// Session is a browser session at this authority.
pub struct Session {
pub:
	id         string
	user_id    string
	acr        string
	amr        []string
	auth_time  i64
	expires_at i64
	revoked    bool
}

// AuthRequest is a pending authorization code request.
pub struct AuthRequest {
pub:
	id             string
	client_id      string
	redirect_uri   string
	state          string
	nonce          string
	code_challenge string
	scope          string
	expires_at     i64
	consumed       bool
}

// AuthCode is a one-time authorization code (stored hashed).
pub struct AuthCode {
pub:
	code_hash       string
	user_id         string
	auth_request_id string
	client_id       string
	redirect_uri    string
	code_challenge  string
	session_id      string
	nonce           string
	scope           string
	expires_at      i64
	consumed        bool
}

// RefreshToken is a rotating refresh token family member (stored hashed).
pub struct RefreshToken {
pub:
	token_hash string
	user_id    string
	client_id  string
	family_id  string
	acr        string
	amr        []string
	expires_at i64
	revoked    bool
	rotated_to string
}

// MagicLink is a one-time email login link (stored hashed).
pub struct MagicLink {
pub:
	token_hash      string
	user_id         string
	auth_request_id string
	expires_at      i64
	consumed        bool
}

// AccountLink associates two FQIDs. Both sides sign; status is `pending`
// until both signatures are present.
pub struct AccountLink {
pub mut:
	a      string
	b      string
	iat    string
	sig_a  string
	sig_b  string
	status string
}

// Event is one entry of the signed, hash-chained federation log.
pub struct Event {
pub mut:
	seq     i64
	issuer  string
	typ     string
	iat     string
	payload string
	prev    string
	hash    string
	sig     string
}

// Peer is another authority this node trusts.
pub struct Peer {
pub mut:
	node_id        string
	url            string
	trust          string = 'full' // full | limited
	sync_mode      string = 'both' // pull | push | both
	push_transport string = 'ws'   // ws | http | relay | none
	status         string = 'pending'
	last_seen      i64
}

// PeerToken authorizes a peer's connection (stored hashed).
pub struct PeerToken {
pub:
	token_hash string
	peer_id    string
	scopes     []string
	expires_at i64
	revoked    bool
}

// AuditRecord is a security or admin action.
pub struct AuditRecord {
pub:
	actor   string
	action  string
	target  string
	ip      string
	outcome string
	detail  string
}
