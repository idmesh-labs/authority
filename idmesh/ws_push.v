// Outbound WebSocket push: dial a peer stream and send pending log events.
module idmesh

import net.websocket
import time

// ws_stream_url converts a peer base URL into its WebSocket stream URL.
pub fn ws_stream_url(peer_url string) string {
	mut base := peer_url.trim_right('/')
	if base.starts_with('https://') {
		base = 'wss://${base[8..]}'
	} else if base.starts_with('http://') {
		base = 'ws://${base[7..]}'
	}
	return '${base}/federation/v1/stream'
}

// push_envelope builds one event envelope for the stream.
pub fn push_envelope(from string, peer_token string, msg_id string, event Event) string {
	return '{"v":1,"kind":"event","from":"${from}","msg_id":"${msg_id}","peer_token":"${peer_token}","event":${event_json(event)}}'
}

// push_peer_events dials a peer and pushes events, waiting for one ack per
// event. Returns the number of acknowledged events; stops at the first
// refusal.
pub fn push_peer_events(peer Peer, token string, node_id string, events []Event) !int {
	mut ws := websocket.new_client(ws_stream_url(peer.url))!
	ws.connect()!
	defer {
		ws.close(1000, 'done') or {}
	}
	hello := '{"v":1,"kind":"hello","from":"${node_id}","peer_token":"${token}","msg_id":"hello-${time.unix_now()}"}'
	ws.write_string(hello)!
	hello_reply := ws.read_next_message()!
	if !hello_reply.payload.bytestr().contains('"kind":"hello"') {
		return error('idmesh: peer did not accept the hello')
	}
	mut acked := 0
	for event in events {
		ws.write_string(push_envelope(node_id, token, 'evt-${event.seq}', event))!
		reply := ws.read_next_message()!
		if reply.payload.bytestr().contains('"kind":"ack"') {
			acked++
		} else {
			break
		}
	}
	return acked
}

// push_once pushes new local events to every peer that allows push and has a
// sealed outbound token. The cursor advances only over acknowledged events.
pub fn push_once(mut store Store, encryption EncryptionKeyPair, node_id string) !int {
	peers := store.list_peers()!
	mut total := 0
	for peer in peers {
		if peer.sync_mode == 'pull' {
			continue
		}
		stored := store.peer_outbound_token(peer.node_id) or { continue }
		token := decrypt_peer_token(encryption, stored) or { continue }
		cursor := store.peer_push_cursor(peer.node_id) or { 0 }
		events := store.events_since(cursor, 50)!
		if events.len == 0 {
			continue
		}
		sent := push_peer_events(peer, token, node_id, events) or { continue }
		if sent > 0 {
			store.set_peer_push_cursor(peer.node_id, events[sent - 1].seq)!
			total += sent
		}
	}
	return total
}
