// Persistence for the authorization code flow and refresh tokens.
module idmesh

import db.sqlite
import time

// create_auth_request stores a pending authorization request.
pub fn (mut s Store) create_auth_request(req AuthRequest) !AuthRequest {
	s.db.exec('INSERT INTO auth_requests (id, client_id, redirect_uri, state, nonce, code_challenge, scope, expires_at, consumed)
		VALUES (${q(req.id)}, ${q(req.client_id)}, ${q(req.redirect_uri)}, ${q(req.state)}, ${q(req.nonce)}, ${q(req.code_challenge)}, ${q(req.scope)}, ${req.expires_at}, ${int(req.consumed)});')!
	return req
}

fn auth_request_from_row(row sqlite.Row) AuthRequest {
	return AuthRequest{
		id:             row_str(row, 0)
		client_id:      row_str(row, 1)
		redirect_uri:   row_str(row, 2)
		state:          row_str(row, 3)
		nonce:          row_str(row, 4)
		code_challenge: row_str(row, 5)
		scope:          row_str(row, 6)
		expires_at:     row_int(row, 7)
		consumed:       row_str(row, 8) == '1'
	}
}

// find_auth_request returns a pending, unexpired request.
pub fn (mut s Store) find_auth_request(id string) !AuthRequest {
	rows := s.db.exec('SELECT id, client_id, redirect_uri, state, nonce, code_challenge, scope, expires_at, consumed
		FROM auth_requests WHERE id = ${q(id)} LIMIT 1;')!
	if rows.len == 0 {
		return error('idmesh: authorization request not found')
	}
	req := auth_request_from_row(rows[0])
	if req.consumed || req.expires_at < time.unix_now() {
		return error('idmesh: authorization request expired')
	}
	return req
}

// consume_auth_request marks a request as used.
pub fn (mut s Store) consume_auth_request(id string) ! {
	s.db.exec('UPDATE auth_requests SET consumed = 1 WHERE id = ${q(id)};')!
}

// create_auth_code stores a hashed one-time code.
pub fn (mut s Store) create_auth_code(code AuthCode) ! {
	s.db.exec('INSERT INTO auth_codes (code_hash, user_id, auth_request_id, client_id, redirect_uri, code_challenge, session_id, nonce, scope, expires_at, consumed)
		VALUES (${q(code.code_hash)}, ${q(code.user_id)}, ${q(code.auth_request_id)}, ${q(code.client_id)}, ${q(code.redirect_uri)}, ${q(code.code_challenge)}, ${q(code.session_id)}, ${q(code.nonce)}, ${q(code.scope)}, ${code.expires_at}, ${int(code.consumed)});')!
}

// take_auth_code returns an unused, unexpired code and consumes it atomically
// in the sense that the UPDATE runs before the caller acts on it.
pub fn (mut s Store) take_auth_code(code_hash string) !AuthCode {
	rows := s.db.exec('SELECT code_hash, user_id, auth_request_id, client_id, redirect_uri, code_challenge, session_id, nonce, scope, expires_at, consumed
		FROM auth_codes WHERE code_hash = ${q(code_hash)} LIMIT 1;')!
	if rows.len == 0 {
		return error('idmesh: invalid authorization code')
	}
	row := rows[0]
	code := AuthCode{
		code_hash:       row_str(row, 0)
		user_id:         row_str(row, 1)
		auth_request_id: row_str(row, 2)
		client_id:       row_str(row, 3)
		redirect_uri:    row_str(row, 4)
		code_challenge:  row_str(row, 5)
		session_id:      row_str(row, 6)
		nonce:           row_str(row, 7)
		scope:           row_str(row, 8)
		expires_at:      row_int(row, 9)
		consumed:        row_str(row, 10) == '1'
	}
	if code.consumed {
		return error('idmesh: authorization code already used')
	}
	if code.expires_at < time.unix_now() {
		return error('idmesh: authorization code expired')
	}
	s.db.exec('UPDATE auth_codes SET consumed = 1 WHERE code_hash = ${q(code_hash)};')!
	return code
}

// create_refresh_token stores a hashed refresh token.
pub fn (mut s Store) create_refresh_token(token RefreshToken) ! {
	s.db.exec('INSERT INTO refresh_tokens (token_hash, user_id, client_id, family_id, acr, amr, expires_at, revoked, rotated_to)
		VALUES (${q(token.token_hash)}, ${q(token.user_id)}, ${q(token.client_id)}, ${q(token.family_id)}, ${q(token.acr)}, ${q(token.amr.join(' '))}, ${token.expires_at}, ${int(token.revoked)}, ${q(token.rotated_to)});')!
}

// find_refresh_token returns a stored refresh token.
pub fn (mut s Store) find_refresh_token(token_hash string) !RefreshToken {
	rows := s.db.exec('SELECT token_hash, user_id, client_id, family_id, acr, amr, expires_at, revoked, rotated_to
		FROM refresh_tokens WHERE token_hash = ${q(token_hash)} LIMIT 1;')!
	if rows.len == 0 {
		return error('idmesh: unknown refresh token')
	}
	row := rows[0]
	amr := row_str(row, 5)
	return RefreshToken{
		token_hash: row_str(row, 0)
		user_id:    row_str(row, 1)
		client_id:  row_str(row, 2)
		family_id:  row_str(row, 3)
		acr:        row_str(row, 4)
		amr:        if amr == '' { []string{} } else { amr.split(' ') }
		expires_at: row_int(row, 6)
		revoked:    row_str(row, 7) == '1'
		rotated_to: row_str(row, 8)
	}
}

// mark_refresh_rotated records that a token was replaced by another one.
pub fn (mut s Store) mark_refresh_rotated(old_hash string, new_hash string) ! {
	s.db.exec('UPDATE refresh_tokens SET rotated_to = ${q(new_hash)} WHERE token_hash = ${q(old_hash)};')!
}

// revoke_refresh_family revokes every token of a family (reuse detection).
pub fn (mut s Store) revoke_refresh_family(family_id string) ! {
	s.db.exec('UPDATE refresh_tokens SET revoked = 1 WHERE family_id = ${q(family_id)};')!
}

// revoke_refresh_token revokes one refresh token.
pub fn (mut s Store) revoke_refresh_token(token_hash string) ! {
	s.db.exec('UPDATE refresh_tokens SET revoked = 1 WHERE token_hash = ${q(token_hash)};')!
}
