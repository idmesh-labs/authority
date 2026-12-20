// Outbound synchronization: pull peer event logs over HTTP and run the
// periodic worker. Push over WebSocket is the inbound stream (ws.v); the
// outbound WS dialer is a later increment.
module idmesh

import json2
import net.http
import time

// PeerResponse is a transport-neutral peer HTTP response.
pub struct PeerResponse {
pub:
	status int
	body   string
}

// PeerTransport is the outbound HTTP seam (mockable in tests).
pub interface PeerTransport {
	get(url string, headers map[string]string) !PeerResponse
}

// NetPeerTransport talks to peers with net.http.
pub struct NetPeerTransport {
pub:
	timeout_seconds int = 15
}

// get performs a GET request against a peer.
pub fn (t NetPeerTransport) get(url string, headers map[string]string) !PeerResponse {
	header := http.new_custom_header_from_map(headers)!
	resp := http.fetch(http.FetchConfig{
		url:          url
		method:       .get
		header:       header
		read_timeout: t.timeout_seconds * time.second
	})!
	return PeerResponse{
		status: resp.status_code
		body:   resp.body
	}
}

struct WireEventPage {
	events   []WireEvent
	next     i64
	has_more bool
}

// pull_peer_events fetches events after the last stored one and verifies each.
pub fn pull_peer_events(transport PeerTransport, mut store Store, peer Peer, token string, limit int) !int {
	last := store.last_peer_event(peer.node_id) or { Event{} }
	url := '${peer.url.trim_right('/')}/federation/v1/events?since=${last.seq}&limit=${limit}'
	resp := transport.get(url, {
		'Authorization': 'Bearer ${token}'
		'Accept':        'application/json'
	})!
	if resp.status != 200 {
		return error('idmesh: peer ${peer.node_id} returned HTTP ${resp.status}')
	}
	page := json2.decode[WireEventPage](resp.body, json2.DecoderOptions{})!
	mut count := 0
	for event in page.events {
		accept_peer_event(mut store, peer.node_id, event)!
		count++
	}
	return count
}

// encrypt_peer_token seals an outbound peer token with the node encryption key
// before it is stored in the database.
pub fn encrypt_peer_token(encryption EncryptionKeyPair, token string) !string {
	return jwe_encrypt(encryption.public_key, token.bytes())
}

// decrypt_peer_token opens a stored outbound peer token.
pub fn decrypt_peer_token(encryption EncryptionKeyPair, stored string) !string {
	return jwe_decrypt(encryption.private_key, stored)!.bytestr()
}

// sync_once pulls from every peer that allows pull and has an outbound token.
// Failures of one peer do not stop the others.
pub fn sync_once(transport PeerTransport, mut store Store, encryption EncryptionKeyPair) !int {
	peers := store.list_peers()!
	mut total := 0
	for peer in peers {
		if peer.sync_mode == 'push' {
			continue
		}
		stored := store.peer_outbound_token(peer.node_id) or { continue }
		token := decrypt_peer_token(encryption, stored) or { continue }
		pulled := pull_peer_events(transport, mut store, peer, token, 100) or { continue }
		total += pulled
	}
	return total
}

// start_sync_worker runs one pull and one push round every interval in a
// background thread. It opens its own database connection (never shares a
// sqlite handle across threads) and is disabled when interval_seconds is 0.
pub fn start_sync_worker(db_path string, encryption EncryptionKeyPair, node_id string, interval_seconds i64) {
	if interval_seconds <= 0 {
		return
	}
	spawn sync_loop(db_path, encryption, node_id, interval_seconds)
}

fn sync_loop(db_path string, encryption EncryptionKeyPair, node_id string, interval_seconds i64) {
	mut store := open_store(db_path) or {
		eprintln('idmesh sync: ${err.msg()}')
		return
	}
	defer {
		store.close() or {}
	}
	for {
		time.sleep(interval_seconds * time.second)
		pulled := sync_once(NetPeerTransport{}, mut store, encryption) or {
			eprintln('idmesh sync: ${err.msg()}')
			0
		}
		pushed := push_once(mut store, encryption, node_id) or {
			eprintln('idmesh sync: ${err.msg()}')
			0
		}
		if pulled > 0 || pushed > 0 {
			println('idmesh sync: pulled ${pulled}, pushed ${pushed} events')
		}
	}
}
