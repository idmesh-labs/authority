// Persistence for magic-link logins.
module idmesh

import time

// find_user_by_email returns the user owning an email address.
pub fn (mut s Store) find_user_by_email(email string) !User {
	rows := s.db.exec('SELECT ${user_columns} FROM users WHERE email = ${q(email)} LIMIT 1;')!
	if rows.len == 0 {
		return error('idmesh: user not found')
	}
	return user_from_row(rows[0])
}

// create_magic_link stores a hashed one-time login link.
pub fn (mut s Store) create_magic_link(link MagicLink) ! {
	s.db.exec('INSERT INTO magic_links (token_hash, user_id, auth_request_id, expires_at, consumed)
		VALUES (${q(link.token_hash)}, ${q(link.user_id)}, ${q(link.auth_request_id)}, ${link.expires_at}, ${int(link.consumed)});')!
}

// take_magic_link returns an unused, unexpired link and consumes it.
pub fn (mut s Store) take_magic_link(token_hash string) !MagicLink {
	rows := s.db.exec('SELECT token_hash, user_id, auth_request_id, expires_at, consumed
		FROM magic_links WHERE token_hash = ${q(token_hash)} LIMIT 1;')!
	if rows.len == 0 {
		return error('idmesh: magic link not found')
	}
	row := rows[0]
	link := MagicLink{
		token_hash:      row_str(row, 0)
		user_id:         row_str(row, 1)
		auth_request_id: row_str(row, 2)
		expires_at:      row_int(row, 3)
		consumed:        row_str(row, 4) == '1'
	}
	if link.consumed {
		return error('idmesh: magic link already used')
	}
	if link.expires_at < time.unix_now() {
		return error('idmesh: magic link expired')
	}
	s.db.exec('UPDATE magic_links SET consumed = 1 WHERE token_hash = ${q(token_hash)};')!
	return link
}
