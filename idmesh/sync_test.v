module idmesh

import crypto.sha256

struct MockPeerTransport {
	responses map[string]PeerResponse
}

fn (m MockPeerTransport) get(url string, _headers map[string]string) !PeerResponse {
	return m.responses[url] or { error('mock: no response for ${url}') }
}

const peer_base = 'http://peer.local'
const peer_node = 'idm:s2.corp'

fn peer_event_json(issuer string, seq i64, prev string, typ string) string {
	return '{"seq":${seq},"prev":"${prev}","type":"${typ}","issuer":"${issuer}","iat":"2026-01-01T00:00:00Z","payload":{"a":"alice@s2.corp"},"sig":"sig-${seq}"}'
}

fn event_hash(prev string) string {
	return sha256.hexhash('${peer_node}|account.link|2026-01-01T00:00:00Z|{"a":"alice@s2.corp"}|${prev}')
}

fn test_outbound_token_sealing() ! {
	mut store := open_store(':memory:')!
	defer {
		store.close() or {}
	}
	store.upsert_peer(Peer{
		node_id: peer_node
		url:     peer_base
	})!
	encryption := generate_encryption_key()!
	sealed := encrypt_peer_token(encryption, 'idmp_secret')!
	assert sealed.starts_with('idm1.')
	store.set_peer_outbound_token(peer_node, sealed)!
	stored := store.peer_outbound_token(peer_node)!
	assert decrypt_peer_token(encryption, stored)! == 'idmp_secret'
}

fn test_sync_once_and_cursor() ! {
	mut store := open_store(':memory:')!
	defer {
		store.close() or {}
	}
	peer := Peer{
		node_id: peer_node
		url:     peer_base
	}
	store.upsert_peer(peer)!
	encryption := generate_encryption_key()!
	store.set_peer_outbound_token(peer_node, encrypt_peer_token(encryption, 'tok')!)!
	first_hash := event_hash('')
	transport := MockPeerTransport{
		responses: {
			'${peer_base}/federation/v1/events?since=0&limit=100': PeerResponse{
				status: 200
				body:   '{"events":[${peer_event_json(peer_node, 1, '', 'account.link')},${peer_event_json(peer_node, 2, first_hash, 'account.link')}],"next":2,"has_more":false}'
			}
			'${peer_base}/federation/v1/events?since=2&limit=100': PeerResponse{
				status: 200
				body:   '{"events":[],"next":2,"has_more":false}'
			}
		}
	}
	assert sync_once(transport, mut store, encryption)! == 2
	assert store.peer_event_count(peer_node)! == 2
	// The next pull starts at the stored cursor: if it used since=0 the mock
	// would replay seq 1 and the chain check would fail.
	assert pull_peer_events(transport, mut store, peer, 'tok', 100)! == 0
}

fn test_reject_broken_chain() ! {
	mut store := open_store(':memory:')!
	defer {
		store.close() or {}
	}
	peer := Peer{
		node_id: peer_node
		url:     peer_base
	}
	store.upsert_peer(peer)!
	first := MockPeerTransport{
		responses: {
			'${peer_base}/federation/v1/events?since=0&limit=100': PeerResponse{
				status: 200
				body:   '{"events":[${peer_event_json(peer_node, 1, '', 'account.link')}],"next":1,"has_more":true}'
			}
		}
	}
	assert pull_peer_events(first, mut store, peer, 'tok', 100)! == 1
	broken := MockPeerTransport{
		responses: {
			'${peer_base}/federation/v1/events?since=1&limit=100': PeerResponse{
				status: 200
				body:   '{"events":[${peer_event_json(peer_node, 2, 'wrong-prev', 'account.link')}],"next":2,"has_more":false}'
			}
		}
	}
	pull_peer_events(broken, mut store, peer, 'tok', 100) or {
		assert err.msg().contains('chain')
		return
	}
	assert false
}

fn test_reject_foreign_issuer() ! {
	mut store := open_store(':memory:')!
	defer {
		store.close() or {}
	}
	peer := Peer{
		node_id: peer_node
		url:     peer_base
	}
	store.upsert_peer(peer)!
	transport := MockPeerTransport{
		responses: {
			'${peer_base}/federation/v1/events?since=0&limit=100': PeerResponse{
				status: 200
				body:   '{"events":[${peer_event_json('idm:s9.corp', 1, '', 'account.link')}],"next":1,"has_more":false}'
			}
		}
	}
	pull_peer_events(transport, mut store, peer, 'tok', 100) or {
		assert err.msg().contains('not this peer')
		return
	}
	assert false
}
