// WebSocket push stream: a peer connects and pushes signed events of its own
// namespace. Every message carries the peer token, so the stream is stateless
// per connection and survives reconnects. The receiver verifies the issuer
// namespace and the hash chain, and stores the events.
//
// The socket callback is a thin shell; handle_ws_text is the tested core.
module idmesh

import crypto.sha256
import json2
import net.websocket

// WsHub carries the authority state the socket callbacks need.
pub struct WsHub {
pub:
	svc Service
}

// new_ws_hub builds the callback state. The caller keeps it alive for the
// lifetime of the process (main never returns while the server runs).
pub fn new_ws_hub(svc Service) &WsHub {
	return &WsHub{
		svc: svc
	}
}

// WsEnvelope is the wire format of the stream.
struct WsEnvelope {
	v          int
	kind       string
	from       string
	to         string
	msg_id     string
	peer_token string
	event      WireEvent
}

// WireEvent is one event as it travels between peers.
pub struct WireEvent {
	seq     i64
	prev    string
	typ     string @[json: 'type']
	issuer  string
	iat     string
	payload json2.Any
	sig     string
}

// start_ws_server binds the stream endpoint and serves it in the background.
pub fn start_ws_server(hub &WsHub, host string, port int) !&websocket.Server {
	mut server := websocket.new_server(.ip, port, '/federation/v1/stream', host: host)
	server.on_connect(fn (mut c websocket.ServerClient) !bool {
		return true
	})!
	server.on_message_ref(ws_on_message, voidptr(hub))
	spawn ws_serve(mut server)
	return server
}

fn ws_serve(mut server websocket.Server) {
	server.listen() or {}
}

fn ws_on_message(mut c websocket.Client, msg &websocket.Message, state voidptr) ! {
	if msg.opcode != .text_frame {
		return
	}
	mut hub := unsafe { &WsHub(state) }
	replies := handle_ws_text(mut hub, msg.payload.bytestr()) or {
		c.write_string('{"kind":"error","error":"${escape_ws(err.msg())}"}') or { return }
		return
	}
	for reply in replies {
		c.write_string(reply) or { return }
	}
}

fn escape_ws(value string) string {
	return value.replace_each(['\\', '\\\\', '"', '\\"', '\n', ' '])
}

// handle_ws_text processes one peer message and returns the replies.
pub fn handle_ws_text(mut hub WsHub, text string) ![]string {
	envelope := json2.decode[WsEnvelope](text, json2.DecoderOptions{})!
	match envelope.kind {
		'hello' {
			stored := verify_peer_token(mut hub.svc.store, envelope.peer_token, 'events:write')!
			if envelope.from != stored.peer_id {
				return error('idmesh: from does not match the peer token')
			}
			return ['{"kind":"hello","node_id":"${hub.svc.config.node_id}"}']
		}
		'event' {
			stored := verify_peer_token(mut hub.svc.store, envelope.peer_token, 'events:write')!
			accept_peer_event(mut hub.svc.store, stored.peer_id, envelope.event)!
			return ['{"kind":"ack","msg_id":"${envelope.msg_id}","seq":${envelope.event.seq}}']
		}
		'ping' {
			return ['{"kind":"pong"}']
		}
		else {
			return error('idmesh: unknown message kind "${envelope.kind}"')
		}
	}
}

// accept_peer_event checks that the event belongs to the peer namespace and
// enforces the per-issuer hash chain before inserting. Re-sending an already
// stored event is an idempotent success; a conflicting one is an error.
pub fn accept_peer_event(mut store Store, peer_id string, wire WireEvent) ! {
	if wire.issuer != peer_id {
		return error('idmesh: issuer is not this peer')
	}
	payload := json2.encode(wire.payload, json2.EncoderOptions{})
	hash := sha256.hexhash('${wire.issuer}|${wire.typ}|${wire.iat}|${payload}|${wire.prev}')
	previous := store.last_peer_event(wire.issuer) or { Event{} }
	if wire.seq == previous.seq {
		if hash == previous.hash {
			return
		}
		return error('idmesh: conflicting event at seq ${wire.seq}')
	}
	if wire.seq != previous.seq + 1 {
		return error('idmesh: event sequence gap (got ${wire.seq}, expected ${previous.seq + 1})')
	}
	if wire.prev != previous.hash {
		return error('idmesh: event chain mismatch')
	}
	store.insert_peer_event(Event{
		seq:     wire.seq
		issuer:  wire.issuer
		typ:     wire.typ
		iat:     wire.iat
		payload: payload
		prev:    wire.prev
		hash:    hash
		sig:     wire.sig
	})!
}
