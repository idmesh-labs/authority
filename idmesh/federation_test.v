module idmesh

import os

fn test_event_hash_chain() ! {
	mut store := open_store(':memory:')!
	defer {
		store.close() or {}
	}
	path := os.join_path(os.temp_dir(), 'idmesh_fed_key_${os.getpid()}.txt')
	os.rm(path) or {}
	key := load_or_create_key(path)!
	first := append_event(mut store, key, 'idm:s1.corp', 'user.create', '{"uid":"u1"}')!
	second := append_event(mut store, key, 'idm:s1.corp', 'account.link', '{"a":"alice@s1.corp"}')!
	assert first.seq == 1
	assert second.seq == 2
	assert first.prev == ''
	assert second.prev == first.hash
	assert verify_event(key.public_key, first)
	assert verify_event(key.public_key, second)
	events := store.events_since(1, 10)!
	assert events.len == 1
	assert events[0].seq == 2
	os.rm(path)!
}

fn test_tampered_event_is_rejected() ! {
	mut store := open_store(':memory:')!
	defer {
		store.close() or {}
	}
	path := os.join_path(os.temp_dir(), 'idmesh_fed_tamper_${os.getpid()}.txt')
	os.rm(path) or {}
	key := load_or_create_key(path)!
	event := append_event(mut store, key, 'idm:s1.corp', 'user.create', '{"uid":"u1"}')!
	assert verify_event(key.public_key, event)
	mut tampered := event
	tampered.payload = '{"uid":"admin"}'
	assert !verify_event(key.public_key, tampered)
	os.rm(path)!
}

fn test_peer_token_lifecycle() ! {
	mut store := open_store(':memory:')!
	defer {
		store.close() or {}
	}
	store.upsert_peer(Peer{
		node_id: 'idm:s2.corp'
		url:     'http://10.20.30.41:8080'
		trust:   'full'
	})!
	peers := store.list_peers()!
	assert peers.len == 1
	assert peers[0].url == 'http://10.20.30.41:8080'
	assert peers[0].sync_mode == 'both'

	token := create_peer_token(mut store, 'idm:s2.corp', ['events:read', 'events:write'], 3600)!
	assert token.starts_with('idmp_')
	stored := verify_peer_token(mut store, token, 'events:read')!
	assert stored.peer_id == 'idm:s2.corp'

	verify_peer_token(mut store, token, 'admin') or {
		assert err.msg().contains('lacks scope')
		return
	}
	assert false
}

fn test_peer_token_revocation_and_expiry() ! {
	mut store := open_store(':memory:')!
	defer {
		store.close() or {}
	}
	token := create_peer_token(mut store, 'idm:s2.corp', ['events:read'], 3600)!
	store.revoke_peer_tokens('idm:s2.corp')!
	verify_peer_token(mut store, token, '') or {
		assert err.msg().contains('revoked')
		return
	}
	assert false
}

fn test_peer_token_expiry() ! {
	mut store := open_store(':memory:')!
	defer {
		store.close() or {}
	}
	token := create_peer_token(mut store, 'idm:s2.corp', [], -1)!
	verify_peer_token(mut store, token, '') or {
		assert err.msg().contains('expired')
		return
	}
	assert false
}

fn test_propose_link() ! {
	mut store := open_store(':memory:')!
	defer {
		store.close() or {}
	}
	path := os.join_path(os.temp_dir(), 'idmesh_link_key_${os.getpid()}.txt')
	os.rm(path) or {}
	key := load_or_create_key(path)!
	pending := propose_link(mut store, key, 'idm:s1.corp', 'idm:s1.corp', AccountLink{
		a:     'alice@idm:s1.corp'
		b:     'alice@idm:s2.corp'
		sig_a: 'sig-a'
	})!
	assert pending.status == 'pending'
	active := propose_link(mut store, key, 'idm:s1.corp', 'idm:s1.corp', AccountLink{
		a:     'alice@idm:s1.corp'
		b:     'alice@idm:s2.corp'
		sig_a: 'sig-a'
		sig_b: 'sig-b'
	})!
	assert active.status == 'active'
	// Queryable from either side.
	assert store.links_for('alice@idm:s2.corp')!.len == 1
	assert store.links_for('alice@idm:s2.corp')![0].status == 'active'
	// The link is in the signed event log.
	events := store.events_since(0, 10)!
	assert events.any(it.typ == 'account.link')
	// A peer cannot propose a link it does not own a side of.
	propose_link(mut store, key, 'idm:s1.corp', 'idm:s9.corp', AccountLink{
		a:     'alice@idm:s1.corp'
		b:     'bob@idm:s2.corp'
		sig_a: 'sig-a'
	}) or {
		assert err.msg().contains('does not own')
		os.rm(path)!
		return
	}
	assert false
}

fn test_bearer_value() {
	value := bearer_value('Bearer abc') or { '' }
	assert value == 'abc'
	if _ := bearer_value('Basic abc') {
		assert false
	}
}
