// Federation log and peer credentials.
module idmesh

import crypto.ed25519
import crypto.rand
import crypto.sha256
import encoding.base64
import time

// event_hash_input is the canonical string covered by the hash and signature.
pub fn event_hash_input(event Event) string {
	return '${event.issuer}|${event.typ}|${event.iat}|${event.payload}|${event.prev}'
}

// append_event adds a signed event to this node's hash-chained log.
pub fn append_event(mut store Store, key KeyPair, issuer string, typ string, payload string) !Event {
	previous := store.last_event() or { Event{} }
	iat := time.now().format_rfc3339()
	mut event := Event{
		issuer:  issuer
		typ:     typ
		iat:     iat
		payload: payload
		prev:    previous.hash
	}
	event.hash = sha256.hexhash(event_hash_input(event))
	event.sig = base64.url_encode(key.private_key.sign(event.hash.bytes())!)
	return store.insert_event(event)
}

// verify_event checks the hash chain input and the Ed25519 signature of an
// event against a peer's public key.
pub fn verify_event(public_key ed25519.PublicKey, event Event) bool {
	if sha256.hexhash(event_hash_input(event)) != event.hash {
		return false
	}
	signature := base64.url_decode(event.sig)
	return ed25519.verify(public_key, event.hash.bytes(), signature) or { false }
}

// create_peer_token issues a scoped credential for a peer and returns the
// plaintext once; only its hash is stored.
pub fn create_peer_token(mut store Store, peer_id string, scopes []string, ttl_seconds i64) !string {
	secret := base64.url_encode(rand.bytes(32)!)
	token := 'idmp_${secret}'
	store.create_peer_token(PeerToken{
		token_hash: hash_token(token)
		peer_id:    peer_id
		scopes:     scopes
		expires_at: time.unix_now() + ttl_seconds
	})!
	return token
}

// verify_peer_token checks a peer credential and its required scope.
pub fn verify_peer_token(mut store Store, token string, required_scope string) !PeerToken {
	stored := store.find_peer_token(hash_token(token))!
	if stored.revoked {
		return error('idmesh: peer token revoked')
	}
	if stored.expires_at < time.unix_now() {
		return error('idmesh: peer token expired')
	}
	if required_scope != '' && required_scope !in stored.scopes {
		return error('idmesh: peer token lacks scope ${required_scope}')
	}
	return stored
}

// propose_link validates and stores a link proposed by an authenticated peer,
// then records it in the event log. The peer must own one side of the link.
// v1 requires both signature fields for an active link but does not verify
// them yet; that lands with the trust bundle and peer keys.
pub fn propose_link(mut store Store, key KeyPair, issuer string, peer_id string, link AccountLink) !AccountLink {
	if link.a == '' || link.b == '' {
		return error('idmesh: link sides are required')
	}
	if link.a == link.b {
		return error('idmesh: cannot link an account to itself')
	}
	a_owner := link.a.all_after('@')
	b_owner := link.b.all_after('@')
	if peer_id != a_owner && peer_id != b_owner {
		return error('idmesh: peer ${peer_id} does not own a side of the link')
	}
	if link.sig_a == '' {
		return error('idmesh: sig_a is required')
	}
	mut stored := link
	stored.iat = if link.iat == '' { time.now().format_rfc3339() } else { link.iat }
	stored.status = if link.sig_b != '' { 'active' } else { 'pending' }
	store.upsert_link(stored)!
	payload := '{"a":"${stored.a}","b":"${stored.b}","status":"${stored.status}"}'
	append_event(mut store, key, issuer, 'account.link', payload)!
	return stored
}

// bearer_value extracts the token from an Authorization header.
pub fn bearer_value(header string) ?string {
	value := header.trim_space()
	if value.len < 8 || !value[..7].to_lower().starts_with('bearer ') {
		return none
	}
	token := value[7..].trim_space()
	if token == '' {
		return none
	}
	return token
}
