module idmesh

import crypto.sha256

fn ws_hello(from string, token string) string {
	return '{"v":1,"kind":"hello","from":"${from}","peer_token":"${token}","msg_id":"h-1"}'
}

fn ws_event(issuer string, token string, seq i64, prev string) string {
	return '{"v":1,"kind":"event","from":"${issuer}","msg_id":"m-${seq}","peer_token":"${token}","event":{"seq":${seq},"prev":"${prev}","type":"account.link","issuer":"${issuer}","iat":"2026-01-01T00:00:00Z","payload":{"a":"alice@s2.corp"},"sig":"sig-${seq}"}}'
}

struct WsFixture {
mut:
	hub   WsHub
	token string
}

fn ws_test_hub() !WsFixture {
	mut store := open_store(':memory:')!
	mut svc := new_service(store, KeyPair{}, Config{ node_id: 'idm:s1.corp' })
	token := create_peer_token(mut svc.store, 'idm:s2.corp', ['events:read', 'events:write'], 3600)!
	return WsFixture{
		hub:   WsHub{ svc: svc }
		token: token
	}
}

fn test_ws_rejects_bad_token() ! {
	mut fixture := ws_test_hub()!
	handle_ws_text(mut fixture.hub, ws_hello('idm:s2.corp', 'idmp_bogus')) or {
		assert err.msg().contains('unknown peer token')
		return
	}
	assert false
}

fn test_ws_hello_and_event_chain() ! {
	mut fixture := ws_test_hub()!
	token := fixture.token
	hello_replies := handle_ws_text(mut fixture.hub, ws_hello('idm:s2.corp', token))!
	assert hello_replies[0].contains('idm:s1.corp')

	first := handle_ws_text(mut fixture.hub, ws_event('idm:s2.corp', token, 1, ''))!
	assert first[0].contains('"kind":"ack"')
	assert first[0].contains('"seq":1')
	assert fixture.hub.svc.store.peer_event_count('idm:s2.corp')! == 1

	// Chain: the second event must reference the first hash.
	expected := sha256.hexhash('idm:s2.corp|account.link|2026-01-01T00:00:00Z|{"a":"alice@s2.corp"}|')
	second := handle_ws_text(mut fixture.hub, ws_event('idm:s2.corp', token, 2, expected))!
	assert second[0].contains('"seq":2')
	assert fixture.hub.svc.store.peer_event_count('idm:s2.corp')! == 2

	// A gap is rejected.
	handle_ws_text(mut fixture.hub, ws_event('idm:s2.corp', token, 9, expected)) or {
		assert err.msg().contains('sequence gap')
		return
	}
	assert false
}

fn test_ws_rejects_foreign_namespace() ! {
	mut fixture := ws_test_hub()!
	handle_ws_text(mut fixture.hub, ws_hello('idm:s2.corp', fixture.token))!
	handle_ws_text(mut fixture.hub, ws_event('idm:s1.corp', fixture.token, 1, '')) or {
		assert err.msg().contains('issuer is not this peer')
		return
	}
	assert false
}

fn test_ws_event_requires_token() ! {
	mut fixture := ws_test_hub()!
	handle_ws_text(mut fixture.hub, ws_event('idm:s2.corp', '', 1, '')) or {
		assert err.msg().contains('unknown peer token')
		return
	}
	assert false
}

fn test_ws_ping() ! {
	mut fixture := ws_test_hub()!
	replies := handle_ws_text(mut fixture.hub, '{"v":1,"kind":"ping"}')!
	assert replies[0] == '{"kind":"pong"}'
}
