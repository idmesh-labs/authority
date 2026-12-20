module idmesh

import os
import time

fn test_ws_stream_url() {
	assert ws_stream_url('http://10.20.30.40:8080/') == 'ws://10.20.30.40:8080/federation/v1/stream'
	assert ws_stream_url('https://s1.corp') == 'wss://s1.corp/federation/v1/stream'
}

fn test_push_envelope() {
	event := Event{
		seq:     i64(7)
		issuer:  'idm:s1.corp'
		typ:     'key.rotate'
		iat:     '2026-01-01T00:00:00Z'
		payload: '{}'
		prev:    'p'
		hash:    'h'
		sig:     's'
	}
	envelope := push_envelope('idm:s1.corp', 'tok', 'm-1', event)
	assert envelope.contains('"kind":"event"')
	assert envelope.contains('"msg_id":"m-1"')
	assert envelope.contains('"type":"key.rotate"')
	assert envelope.contains('"seq":7')
}

fn test_push_integration() ! {
	mut receiver_side := open_store(':memory:')!
	mut svc := new_service(receiver_side, KeyPair{}, Config{ node_id: 'idm:s1.corp' })
	token := create_peer_token(mut svc.store, 'idm:s2.corp', ['events:read', 'events:write'], 3600)!
	hub := new_ws_hub(svc)
	port := 20000 + (os.getpid() % 10000)
	_ := start_ws_server(hub, '127.0.0.1', port)!
	peer := Peer{
		node_id: 'idm:s1.corp'
		url:     'http://127.0.0.1:${port}'
	}
	event := Event{
		seq:     i64(1)
		issuer:  'idm:s2.corp'
		typ:     'account.link'
		iat:     '2026-01-01T00:00:00Z'
		payload: '{"a":"x"}'
		prev:    ''
		sig:     'sig'
	}
	mut pushed := 0
	for _ in 0 .. 10 {
		pushed = push_peer_events(peer, token, 'idm:s2.corp', [event]) or {
			time.sleep(200 * time.millisecond)
			0
		}
		if pushed == 1 {
			break
		}
	}
	assert pushed == 1
	assert svc.store.peer_event_count('idm:s2.corp')! == 1
	// Idempotent retry: the same event is acked again but stored once.
	retried := push_peer_events(peer, token, 'idm:s2.corp', [event])!
	assert retried == 1
	assert svc.store.peer_event_count('idm:s2.corp')! == 1
}
