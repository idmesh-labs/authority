// Persistence for admin-initiated password resets.
module idmesh

import time

// create_password_reset stores a hashed one-time password reset token.
pub fn (mut s Store) create_password_reset(token_hash string, user_id string, expires_at i64) ! {
	s.db.exec('INSERT INTO password_resets (token_hash, user_id, expires_at, consumed)
		VALUES (${q(token_hash)}, ${q(user_id)}, ${expires_at}, 0);')!
}

// take_password_reset atomically consumes an unused, unexpired reset token and
// returns the user id it belongs to.
pub fn (mut s Store) take_password_reset(token_hash string) !string {
	rows := s.db.exec('SELECT user_id, expires_at, consumed FROM password_resets WHERE token_hash = ${q(token_hash)} LIMIT 1;')!
	if rows.len == 0 {
		return error('idmesh: password reset not found')
	}
	user_id := row_str(rows[0], 0)
	expires_at := row_int(rows[0], 1)
	consumed := row_str(rows[0], 2) == '1'
	if consumed {
		return error('idmesh: password reset already used')
	}
	if expires_at < time.unix_now() {
		return error('idmesh: password reset expired')
	}
	s.db.exec('UPDATE password_resets SET consumed = 1 WHERE token_hash = ${q(token_hash)};')!
	return user_id
}

// revoke_password_resets invalidates all outstanding resets for a user.
pub fn (mut s Store) revoke_password_resets(user_id string) ! {
	s.db.exec('UPDATE password_resets SET consumed = 1 WHERE user_id = ${q(user_id)};')!
}
