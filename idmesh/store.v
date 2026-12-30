// SQLite persistence. Every value that comes from outside is quoted by
// q() before it reaches SQL: V's simple sqlite API takes a full query string,
// so one audited quoting helper is the injection boundary.
module idmesh

import db.sqlite
import json2
import time

// Store wraps the SQLite connection.
pub struct Store {
mut:
	db sqlite.DB
}

// q quotes a string as an SQL literal (single quotes doubled).
pub fn q(value string) string {
	return "'" + value.replace("'", "''") + "'"
}

fn row_str(row sqlite.Row, index int) string {
	if index < row.vals.len {
		return row.vals[index]
	}
	return ''
}

fn row_int(row sqlite.Row, index int) i64 {
	return row_str(row, index).i64()
}

// open_store opens (or creates) the database and applies the schema.
pub fn open_store(path string) !Store {
	db := sqlite.connect(path)!
	mut store := Store{ db: db }
	store.migrate()!
	return store
}

// close closes the database.
pub fn (mut s Store) close() ! {
	s.db.close()!
}

fn (mut s Store) migrate() ! {
	s.db.exec('PRAGMA journal_mode = WAL;')!
	s.db.exec('PRAGMA foreign_keys = ON;')!
	s.db.exec('PRAGMA busy_timeout = 5000;')!
	s.db.exec('CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL);')!
	statements := [
		"CREATE TABLE IF NOT EXISTS users (
			id TEXT PRIMARY KEY, fqid TEXT NOT NULL UNIQUE, username TEXT NOT NULL UNIQUE,
			display_name TEXT NOT NULL DEFAULT '', email TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'active', password_hash TEXT NOT NULL DEFAULT '',
			totp_secret TEXT NOT NULL DEFAULT '', mfa_enabled INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL, additional TEXT NOT NULL DEFAULT '{}')",
		"CREATE TABLE IF NOT EXISTS clients (
			client_id TEXT PRIMARY KEY, name TEXT NOT NULL, secret_hash TEXT NOT NULL DEFAULT '',
			redirect_uris TEXT NOT NULL DEFAULT '', scopes TEXT NOT NULL DEFAULT '',
			require_mfa INTEGER NOT NULL DEFAULT 0)",
		"CREATE TABLE IF NOT EXISTS sessions (
			id TEXT PRIMARY KEY, user_id TEXT NOT NULL, acr TEXT NOT NULL DEFAULT 'aal1',
			amr TEXT NOT NULL DEFAULT '', auth_time INTEGER NOT NULL, expires_at INTEGER NOT NULL,
			revoked INTEGER NOT NULL DEFAULT 0)",
		"CREATE TABLE IF NOT EXISTS auth_requests (
			id TEXT PRIMARY KEY, client_id TEXT NOT NULL, redirect_uri TEXT NOT NULL,
			state TEXT NOT NULL DEFAULT '', nonce TEXT NOT NULL DEFAULT '',
			code_challenge TEXT NOT NULL DEFAULT '', scope TEXT NOT NULL DEFAULT '',
			expires_at INTEGER NOT NULL, consumed INTEGER NOT NULL DEFAULT 0)",
		"CREATE TABLE IF NOT EXISTS auth_codes (
			code_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, auth_request_id TEXT NOT NULL,
			client_id TEXT NOT NULL, redirect_uri TEXT NOT NULL,
			code_challenge TEXT NOT NULL DEFAULT '', session_id TEXT NOT NULL DEFAULT '',
			nonce TEXT NOT NULL DEFAULT '', scope TEXT NOT NULL DEFAULT '',
			expires_at INTEGER NOT NULL, consumed INTEGER NOT NULL DEFAULT 0)",
		"CREATE TABLE IF NOT EXISTS refresh_tokens (
			token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, client_id TEXT NOT NULL,
			family_id TEXT NOT NULL, acr TEXT NOT NULL DEFAULT 'aal1',
			amr TEXT NOT NULL DEFAULT '', expires_at INTEGER NOT NULL,
			revoked INTEGER NOT NULL DEFAULT 0, rotated_to TEXT NOT NULL DEFAULT '')",
		"CREATE TABLE IF NOT EXISTS links (
			a TEXT NOT NULL, b TEXT NOT NULL, iat TEXT NOT NULL,
			sig_a TEXT NOT NULL DEFAULT '', sig_b TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'pending', PRIMARY KEY (a, b))",
		'CREATE TABLE IF NOT EXISTS magic_links (
			token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, auth_request_id TEXT NOT NULL,
			expires_at INTEGER NOT NULL, consumed INTEGER NOT NULL DEFAULT 0)',
		'CREATE TABLE IF NOT EXISTS password_resets (
			token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL,
			expires_at INTEGER NOT NULL, consumed INTEGER NOT NULL DEFAULT 0)',
		'CREATE TABLE IF NOT EXISTS events (
			seq INTEGER PRIMARY KEY AUTOINCREMENT, issuer TEXT NOT NULL, type TEXT NOT NULL,
			iat TEXT NOT NULL, payload TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL,
			sig TEXT NOT NULL)',
		"CREATE TABLE IF NOT EXISTS peers (
			node_id TEXT PRIMARY KEY, url TEXT NOT NULL, trust TEXT NOT NULL DEFAULT 'full',
			sync_mode TEXT NOT NULL DEFAULT 'both', push_transport TEXT NOT NULL DEFAULT 'ws',
			status TEXT NOT NULL DEFAULT 'pending', last_seen INTEGER NOT NULL DEFAULT 0,
			outbound_token TEXT NOT NULL DEFAULT '', push_cursor INTEGER NOT NULL DEFAULT 0)",
		'CREATE TABLE IF NOT EXISTS peer_events (
			issuer TEXT NOT NULL, seq INTEGER NOT NULL, type TEXT NOT NULL, iat TEXT NOT NULL,
			payload TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL, sig TEXT NOT NULL,
			received_at INTEGER NOT NULL, PRIMARY KEY (issuer, seq))',
		"CREATE TABLE IF NOT EXISTS peer_tokens (
			token_hash TEXT PRIMARY KEY, peer_id TEXT NOT NULL, scopes TEXT NOT NULL DEFAULT '',
			expires_at INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0)",
		"CREATE TABLE IF NOT EXISTS audit_log (
			id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, actor TEXT NOT NULL,
			action TEXT NOT NULL, target TEXT NOT NULL DEFAULT '', ip TEXT NOT NULL DEFAULT '',
			outcome TEXT NOT NULL DEFAULT 'success', detail TEXT NOT NULL DEFAULT '')",
	]
	for statement in statements {
		s.db.exec(statement)!
	}
	// Forward-only column migrations for databases created before the column.
	user_columns_info := s.db.exec('PRAGMA table_info(users);')!
	if !user_columns_info.any(row_str(it, 1) == 'additional') {
		s.db.exec("ALTER TABLE users ADD COLUMN additional TEXT NOT NULL DEFAULT '{}';")!
		s.db.exec("UPDATE users SET additional = json_object('name', display_name, 'avatar', '') WHERE additional = '' OR additional IS NULL;")!
	}
	peer_columns := s.db.exec('PRAGMA table_info(peers);')!
	if !peer_columns.any(row_str(it, 1) == 'outbound_token') {
		s.db.exec("ALTER TABLE peers ADD COLUMN outbound_token TEXT NOT NULL DEFAULT '';")!
	}
	if !peer_columns.any(row_str(it, 1) == 'push_cursor') {
		s.db.exec('ALTER TABLE peers ADD COLUMN push_cursor INTEGER NOT NULL DEFAULT 0;')!
	}
	rows := s.db.exec('SELECT version FROM schema_version LIMIT 1;')!
	if rows.len == 0 {
		s.db.exec('INSERT INTO schema_version (version) VALUES (1);')!
	}
}

// --- users ---

// create_user inserts a user, storing the additional attributes JSON object.
pub fn (mut s Store) create_user(user User) !User {
	mut stored := user
	mut additional := default_additional(user.additional)
	name_val := additional['name'] or { json2.Any('') }
	if name_val.str() == '' && user.display_name != '' {
		additional['name'] = json2.Any(user.display_name)
	}
	stored.additional = additional
	stored.display_name = stored.additional_name()
	s.db.exec('INSERT INTO users (id, fqid, username, display_name, email, status, password_hash, totp_secret, mfa_enabled, created_at, additional)
		VALUES (${q(stored.id)}, ${q(stored.fqid)}, ${q(stored.username)}, ${q(stored.display_name)}, ${q(stored.email)}, ${q(stored.status)}, ${q(stored.password_hash)}, ${q(stored.totp_secret)}, ${int(stored.mfa_enabled)}, ${stored.created_at}, ${q(encode_additional(additional))});')!
	return stored
}

fn user_from_row(row sqlite.Row) User {
	additional := parse_additional(row_str(row, 10))
	mut u := User{
		id:            row_str(row, 0)
		fqid:          row_str(row, 1)
		username:      row_str(row, 2)
		display_name:  row_str(row, 3)
		email:         row_str(row, 4)
		status:        row_str(row, 5)
		password_hash: row_str(row, 6)
		totp_secret:   row_str(row, 7)
		mfa_enabled:   row_str(row, 8) == '1'
		created_at:    row_int(row, 9)
		additional:    additional
	}
	u.display_name = u.additional_name()
	return u
}

const user_columns = additional_columns

// find_user_by_username returns a user or an error when absent.
pub fn (mut s Store) find_user_by_username(username string) !User {
	rows := s.db.exec('SELECT ${user_columns} FROM users WHERE username = ${q(username)} LIMIT 1;')!
	if rows.len == 0 {
		return error('idmesh: user not found')
	}
	return user_from_row(rows[0])
}

// find_user_by_fqid returns a user or an error when absent.
pub fn (mut s Store) find_user_by_fqid(fqid string) !User {
	rows := s.db.exec('SELECT ${user_columns} FROM users WHERE fqid = ${q(fqid)} LIMIT 1;')!
	if rows.len == 0 {
		return error('idmesh: user not found')
	}
	return user_from_row(rows[0])
}

// find_user_by_id returns a user or an error when absent.
pub fn (mut s Store) find_user_by_id(id string) !User {
	rows := s.db.exec('SELECT ${user_columns} FROM users WHERE id = ${q(id)} LIMIT 1;')!
	if rows.len == 0 {
		return error('idmesh: user not found')
	}
	return user_from_row(rows[0])
}

// list_users returns users ordered by creation time.
pub fn (mut s Store) list_users(limit int) ![]User {
	rows := s.db.exec('SELECT ${user_columns} FROM users ORDER BY created_at DESC LIMIT ${limit};')!
	return rows.map(user_from_row(it))
}

// set_password_hash updates the password hash of a user.
pub fn (mut s Store) set_password_hash(user_id string, hash string) ! {
	s.db.exec('UPDATE users SET password_hash = ${q(hash)} WHERE id = ${q(user_id)};')!
}

// set_mfa updates the TOTP secret and enabled flag.
pub fn (mut s Store) set_mfa(user_id string, secret string, enabled bool) ! {
	s.db.exec('UPDATE users SET totp_secret = ${q(secret)}, mfa_enabled = ${int(enabled)} WHERE id = ${q(user_id)};')!
}

// disable_user sets a user's status to disabled.
pub fn (mut s Store) disable_user(user_id string) ! {
	s.db.exec("UPDATE users SET status = 'disabled' WHERE id = ${q(user_id)};")!
}

// update_user updates the mutable profile fields and status of a user.
pub fn (mut s Store) update_user(user User) !User {
	mut additional := default_additional(user.additional)
	name_val := additional['name'] or { json2.Any('') }
	if name_val.str() == '' {
		additional['name'] = json2.Any(user.display_name)
	}
	tmp := User{ display_name: user.display_name, additional: additional }
	additional_name_str := tmp.additional_name()
	s.db.exec('UPDATE users SET display_name = ${q(additional_name_str)}, email = ${q(user.email)},
		status = ${q(user.status)}, additional = ${q(encode_additional(additional))} WHERE id = ${q(user.id)};')!
	return s.find_user_by_id(user.id)
}

// delete_user removes a user and revokes their sessions and tokens.
pub fn (mut s Store) delete_user(user_id string) ! {
	s.db.exec('DELETE FROM sessions WHERE user_id = ${q(user_id)};')!
	s.db.exec('DELETE FROM refresh_tokens WHERE user_id = ${q(user_id)};')!
	s.db.exec('DELETE FROM magic_links WHERE user_id = ${q(user_id)};')!
	s.db.exec('DELETE FROM password_resets WHERE user_id = ${q(user_id)};')!
	s.db.exec('DELETE FROM users WHERE id = ${q(user_id)};')!
}

// --- clients ---

// create_client inserts a relying system.
pub fn (mut s Store) create_client(client Client) !Client {
	s.db.exec('INSERT INTO clients (client_id, name, secret_hash, redirect_uris, scopes, require_mfa)
		VALUES (${q(client.client_id)}, ${q(client.name)}, ${q(client.secret_hash)}, ${q(client.redirect_uris.join(' '))}, ${q(client.scopes.join(' '))}, ${int(client.require_mfa)});')!
	return client
}

fn client_from_row(row sqlite.Row) Client {
	redirects := row_str(row, 3)
	scopes := row_str(row, 4)
	return Client{
		client_id:     row_str(row, 0)
		name:          row_str(row, 1)
		secret_hash:   row_str(row, 2)
		redirect_uris: if redirects == '' { []string{} } else { redirects.split(' ') }
		scopes:        if scopes == '' { []string{} } else { scopes.split(' ') }
		require_mfa:   row_str(row, 5) == '1'
	}
}

// find_client returns a registered client.
pub fn (mut s Store) find_client(client_id string) !Client {
	rows := s.db.exec('SELECT client_id, name, secret_hash, redirect_uris, scopes, require_mfa FROM clients WHERE client_id = ${q(client_id)} LIMIT 1;')!
	if rows.len == 0 {
		return error('idmesh: unknown client')
	}
	return client_from_row(rows[0])
}

// list_clients returns all clients.
pub fn (mut s Store) list_clients() ![]Client {
	rows := s.db.exec('SELECT client_id, name, secret_hash, redirect_uris, scopes, require_mfa FROM clients ORDER BY client_id;')!
	return rows.map(client_from_row(it))
}

// update_client updates the mutable fields of a client. The secret is unchanged.
pub fn (mut s Store) update_client(client Client) !Client {
	s.db.exec('UPDATE clients SET name = ${q(client.name)}, redirect_uris = ${q(client.redirect_uris.join(' '))},
		scopes = ${q(client.scopes.join(' '))}, require_mfa = ${int(client.require_mfa)} WHERE client_id = ${q(client.client_id)};')!
	return s.find_client(client.client_id)
}

// delete_client removes a client and its pending authorization codes.
pub fn (mut s Store) delete_client(client_id string) ! {
	s.db.exec('DELETE FROM auth_requests WHERE client_id = ${q(client_id)};')!
	s.db.exec('DELETE FROM auth_codes WHERE client_id = ${q(client_id)};')!
	s.db.exec('DELETE FROM clients WHERE client_id = ${q(client_id)};')!
}

// --- sessions ---

// create_session inserts a session.
pub fn (mut s Store) create_session(session Session) !Session {
	s.db.exec('INSERT INTO sessions (id, user_id, acr, amr, auth_time, expires_at, revoked)
		VALUES (${q(session.id)}, ${q(session.user_id)}, ${q(session.acr)}, ${q(session.amr.join(' '))}, ${session.auth_time}, ${session.expires_at}, ${int(session.revoked)});')!
	return session
}

fn session_from_row(row sqlite.Row) Session {
	amr := row_str(row, 3)
	return Session{
		id:         row_str(row, 0)
		user_id:    row_str(row, 1)
		acr:        row_str(row, 2)
		amr:        if amr == '' { []string{} } else { amr.split(' ') }
		auth_time:  row_int(row, 4)
		expires_at: row_int(row, 5)
		revoked:    row_str(row, 6) == '1'
	}
}

// find_session returns a session if it exists, is not revoked and not expired.
pub fn (mut s Store) find_session(id string) !Session {
	rows := s.db.exec('SELECT id, user_id, acr, amr, auth_time, expires_at, revoked FROM sessions WHERE id = ${q(id)} LIMIT 1;')!
	if rows.len == 0 {
		return error('idmesh: session not found')
	}
	session := session_from_row(rows[0])
	if session.revoked || session.expires_at < time.unix_now() {
		return error('idmesh: session expired')
	}
	return session
}

// revoke_session revokes a session.
pub fn (mut s Store) revoke_session(id string) ! {
	s.db.exec('UPDATE sessions SET revoked = 1 WHERE id = ${q(id)};')!
}

// --- audit ---

// audit appends an audit record.
pub fn (mut s Store) audit(record AuditRecord) ! {
	s.db.exec('INSERT INTO audit_log (at, actor, action, target, ip, outcome, detail)
		VALUES (${time.unix_now()}, ${q(record.actor)}, ${q(record.action)}, ${q(record.target)}, ${q(record.ip)}, ${q(record.outcome)}, ${q(record.detail)});')!
}

// audit_count returns the number of audit records (used by tests and metrics).
pub fn (mut s Store) audit_count() !i64 {
	rows := s.db.exec('SELECT COUNT(*) FROM audit_log;')!
	return row_int(rows[0], 0)
}
