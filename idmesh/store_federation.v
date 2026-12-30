// Persistence for the federation log and peers.
module idmesh

import db.sqlite
import time

// insert_event appends a row and returns it with the assigned seq.
pub fn (mut s Store) insert_event(event Event) !Event {
	s.db.exec('INSERT INTO events (issuer, type, iat, payload, prev, hash, sig)
		VALUES (${q(event.issuer)}, ${q(event.typ)}, ${q(event.iat)}, ${q(event.payload)}, ${q(event.prev)}, ${q(event.hash)}, ${q(event.sig)});')!
	mut inserted := event
	inserted.seq = s.db.last_id()
	return inserted
}

fn event_from_row(row sqlite.Row) Event {
	return Event{
		seq:     row_int(row, 0)
		issuer:  row_str(row, 1)
		typ:     row_str(row, 2)
		iat:     row_str(row, 3)
		payload: row_str(row, 4)
		prev:    row_str(row, 5)
		hash:    row_str(row, 6)
		sig:     row_str(row, 7)
	}
}

// last_event returns the newest event, or an error when the log is empty.
pub fn (mut s Store) last_event() !Event {
	rows := s.db.exec('SELECT seq, issuer, type, iat, payload, prev, hash, sig FROM events ORDER BY seq DESC LIMIT 1;')!
	if rows.len == 0 {
		return error('idmesh: empty event log')
	}
	return event_from_row(rows[0])
}

// events_since returns up to `limit` events after a cursor.
pub fn (mut s Store) events_since(cursor i64, limit int) ![]Event {
	rows := s.db.exec('SELECT seq, issuer, type, iat, payload, prev, hash, sig FROM events
		WHERE seq > ${cursor} ORDER BY seq LIMIT ${limit};')!
	return rows.map(event_from_row(it))
}

// upsert_peer inserts or updates a trusted peer.
pub fn (mut s Store) upsert_peer(peer Peer) ! {
	s.db.exec('INSERT INTO peers (node_id, url, trust, sync_mode, push_transport, status, last_seen)
		VALUES (${q(peer.node_id)}, ${q(peer.url)}, ${q(peer.trust)}, ${q(peer.sync_mode)}, ${q(peer.push_transport)}, ${q(peer.status)}, ${peer.last_seen})
		ON CONFLICT(node_id) DO UPDATE SET url = excluded.url, trust = excluded.trust,
		sync_mode = excluded.sync_mode, push_transport = excluded.push_transport, status = excluded.status;')!
}

fn peer_from_row(row sqlite.Row) Peer {
	return Peer{
		node_id:        row_str(row, 0)
		url:            row_str(row, 1)
		trust:          row_str(row, 2)
		sync_mode:      row_str(row, 3)
		push_transport: row_str(row, 4)
		status:         row_str(row, 5)
		last_seen:      row_int(row, 6)
	}
}

// list_peers returns all peers.
pub fn (mut s Store) list_peers() ![]Peer {
	rows := s.db.exec('SELECT node_id, url, trust, sync_mode, push_transport, status, last_seen FROM peers ORDER BY node_id;')!
	return rows.map(peer_from_row(it))
}

// find_peer returns one peer by node id.
pub fn (mut s Store) find_peer(node_id string) !Peer {
	rows := s.db.exec('SELECT node_id, url, trust, sync_mode, push_transport, status, last_seen FROM peers WHERE node_id = ${q(node_id)} LIMIT 1;')!
	if rows.len == 0 {
		return error('idmesh: peer not found')
	}
	return peer_from_row(rows[0])
}

// update_peer updates the mutable fields of an existing peer.
pub fn (mut s Store) update_peer(peer Peer) !Peer {
	s.db.exec('UPDATE peers SET url = ${q(peer.url)}, trust = ${q(peer.trust)},
		sync_mode = ${q(peer.sync_mode)}, push_transport = ${q(peer.push_transport)},
		status = ${q(peer.status)} WHERE node_id = ${q(peer.node_id)};')!
	return s.find_peer(peer.node_id)
}

// remove_peer deletes a peer and revokes its tokens.
pub fn (mut s Store) remove_peer(node_id string) ! {
	s.db.exec('DELETE FROM peers WHERE node_id = ${q(node_id)};')!
	s.db.exec('UPDATE peer_tokens SET revoked = 1 WHERE peer_id = ${q(node_id)};')!
}

// create_peer_token stores a hashed peer credential.
pub fn (mut s Store) create_peer_token(token PeerToken) ! {
	s.db.exec('INSERT INTO peer_tokens (token_hash, peer_id, scopes, expires_at, revoked)
		VALUES (${q(token.token_hash)}, ${q(token.peer_id)}, ${q(token.scopes.join(' '))}, ${token.expires_at}, ${int(token.revoked)});')!
}

// find_peer_token returns a stored peer credential.
pub fn (mut s Store) find_peer_token(token_hash string) !PeerToken {
	rows := s.db.exec('SELECT token_hash, peer_id, scopes, expires_at, revoked FROM peer_tokens
		WHERE token_hash = ${q(token_hash)} LIMIT 1;')!
	if rows.len == 0 {
		return error('idmesh: unknown peer token')
	}
	row := rows[0]
	scopes := row_str(row, 2)
	return PeerToken{
		token_hash: row_str(row, 0)
		peer_id:    row_str(row, 1)
		scopes:     if scopes == '' { []string{} } else { scopes.split(' ') }
		expires_at: row_int(row, 3)
		revoked:    row_str(row, 4) == '1'
	}
}

// revoke_peer_tokens revokes every token of a peer.
pub fn (mut s Store) revoke_peer_tokens(peer_id string) ! {
	s.db.exec('UPDATE peer_tokens SET revoked = 1 WHERE peer_id = ${q(peer_id)};')!
}

// last_peer_event returns the newest event received from an issuer.
pub fn (mut s Store) last_peer_event(issuer string) !Event {
	rows := s.db.exec('SELECT seq, issuer, type, iat, payload, prev, hash, sig FROM peer_events
		WHERE issuer = ${q(issuer)} ORDER BY seq DESC LIMIT 1;')!
	if rows.len == 0 {
		return error('idmesh: no peer events')
	}
	return event_from_row(rows[0])
}

// insert_peer_event stores a verified remote event.
pub fn (mut s Store) insert_peer_event(event Event) ! {
	s.db.exec('INSERT INTO peer_events (issuer, seq, type, iat, payload, prev, hash, sig, received_at)
		VALUES (${q(event.issuer)}, ${event.seq}, ${q(event.typ)}, ${q(event.iat)}, ${q(event.payload)}, ${q(event.prev)}, ${q(event.hash)}, ${q(event.sig)}, ${time.unix_now()});')!
}

// peer_event_count returns how many events were received from an issuer.
pub fn (mut s Store) peer_event_count(issuer string) !i64 {
	rows := s.db.exec('SELECT COUNT(*) FROM peer_events WHERE issuer = ${q(issuer)};')!
	return row_int(rows[0], 0)
}

// set_peer_outbound_token stores the sealed token used to call a peer.
pub fn (mut s Store) set_peer_outbound_token(node_id string, encrypted_token string) ! {
	s.db.exec('UPDATE peers SET outbound_token = ${q(encrypted_token)} WHERE node_id = ${q(node_id)};')!
}

// peer_outbound_token returns the sealed outbound token of a peer.
pub fn (mut s Store) peer_outbound_token(node_id string) !string {
	rows := s.db.exec('SELECT outbound_token FROM peers WHERE node_id = ${q(node_id)} LIMIT 1;')!
	if rows.len == 0 || row_str(rows[0], 0) == '' {
		return error('idmesh: no outbound token for peer ${node_id}')
	}
	return row_str(rows[0], 0)
}

// peer_push_cursor is the last local event seq pushed to a peer.
pub fn (mut s Store) peer_push_cursor(node_id string) !i64 {
	rows := s.db.exec('SELECT push_cursor FROM peers WHERE node_id = ${q(node_id)} LIMIT 1;')!
	if rows.len == 0 {
		return 0
	}
	return row_int(rows[0], 0)
}

// set_peer_push_cursor records how far a peer has been pushed.
pub fn (mut s Store) set_peer_push_cursor(node_id string, seq i64) ! {
	s.db.exec('UPDATE peers SET push_cursor = ${seq} WHERE node_id = ${q(node_id)};')!
}

// upsert_link inserts or updates an account link (ordered pair).
pub fn (mut s Store) upsert_link(link AccountLink) ! {
	s.db.exec('INSERT INTO links (a, b, iat, sig_a, sig_b, status)
		VALUES (${q(link.a)}, ${q(link.b)}, ${q(link.iat)}, ${q(link.sig_a)}, ${q(link.sig_b)}, ${q(link.status)})
		ON CONFLICT(a, b) DO UPDATE SET iat = excluded.iat, sig_a = excluded.sig_a,
		sig_b = excluded.sig_b, status = excluded.status;')!
}

fn link_from_row(row sqlite.Row) AccountLink {
	return AccountLink{
		a:      row_str(row, 0)
		b:      row_str(row, 1)
		iat:    row_str(row, 2)
		sig_a:  row_str(row, 3)
		sig_b:  row_str(row, 4)
		status: row_str(row, 5)
	}
}

// links_for returns every link where the FQID is on either side.
pub fn (mut s Store) links_for(fqid string) ![]AccountLink {
	rows := s.db.exec('SELECT a, b, iat, sig_a, sig_b, status FROM links
		WHERE a = ${q(fqid)} OR b = ${q(fqid)} ORDER BY iat;')!
	return rows.map(link_from_row(it))
}

// remove_link deletes a link in either direction.
pub fn (mut s Store) remove_link(a string, b string) ! {
	s.db.exec('DELETE FROM links WHERE (a = ${q(a)} AND b = ${q(b)}) OR (a = ${q(b)} AND b = ${q(a)});')!
}
