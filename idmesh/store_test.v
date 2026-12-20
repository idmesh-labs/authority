module idmesh

import time

fn test_user_roundtrip() ! {
	mut store := open_store(':memory:')!
	defer {
		store.close() or {}
	}
	user := store.create_user(User{
		id:           'u1'
		fqid:         'alice@s1.corp'
		username:     'alice'
		display_name: 'Alice'
		email:        'alice@corp.local'
		status:       'active'
		created_at:   1
	})!
	assert user.id == 'u1'
	by_name := store.find_user_by_username('alice')!
	assert by_name.fqid == 'alice@s1.corp'
	assert by_name.email == 'alice@corp.local'
	by_fqid := store.find_user_by_fqid('alice@s1.corp')!
	assert by_fqid.username == 'alice'
	store.set_password_hash('u1', 'hash-1')!
	assert store.find_user_by_id('u1')!.password_hash == 'hash-1'
	store.set_mfa('u1', 'secret', true)!
	with_mfa := store.find_user_by_id('u1')!
	assert with_mfa.mfa_enabled
	assert with_mfa.totp_secret == 'secret'
}

fn test_unknown_user_errors() ! {
	mut store := open_store(':memory:')!
	defer {
		store.close() or {}
	}
	store.find_user_by_username('nobody') or {
		assert err.msg().contains('not found')
		return
	}
	assert false
}

fn test_quoting_blocks_injection() ! {
	mut store := open_store(':memory:')!
	defer {
		store.close() or {}
	}
	store.create_user(User{
		id:         'u1'
		fqid:       'alice@s1.corp'
		username:   'alice'
		status:     'active'
		created_at: 1
	})!
	injected := "alice' OR '1'='1"
	store.find_user_by_username(injected) or {
		assert err.msg().contains('not found')
		return
	}
	assert false, 'injection must not match a user'
}

fn test_client_roundtrip() ! {
	mut store := open_store(':memory:')!
	defer {
		store.close() or {}
	}
	store.create_client(Client{
		client_id:     'shop'
		name:          'Shop'
		secret_hash:   'h'
		redirect_uris: ['http://shop/cb', 'http://shop/cb2']
		scopes:        ['openid', 'profile']
	})!
	client := store.find_client('shop')!
	assert client.name == 'Shop'
	assert client.redirect_uris.len == 2
	assert client.redirect_uris[1] == 'http://shop/cb2'
	assert client.scopes == ['openid', 'profile']
	assert store.list_clients()!.len == 1
}

fn test_session_lifecycle() ! {
	mut store := open_store(':memory:')!
	defer {
		store.close() or {}
	}
	now := time.unix_now()
	store.create_session(Session{
		id:         's1'
		user_id:    'u1'
		acr:        'aal2'
		amr:        ['pwd', 'otp']
		auth_time:  now
		expires_at: now + 3600
	})!
	session := store.find_session('s1')!
	assert session.acr == 'aal2'
	assert session.amr == ['pwd', 'otp']
	store.revoke_session('s1')!
	store.find_session('s1') or {
		assert err.msg().contains('expired')
		return
	}
	assert false
}

fn test_expired_session() ! {
	mut store := open_store(':memory:')!
	defer {
		store.close() or {}
	}
	now := time.unix_now()
	store.create_session(Session{
		id:         'old'
		user_id:    'u1'
		auth_time:  now - 7200
		expires_at: now - 3600
	})!
	store.find_session('old') or {
		assert err.msg().contains('expired')
		return
	}
	assert false
}

fn test_audit() ! {
	mut store := open_store(':memory:')!
	defer {
		store.close() or {}
	}
	store.audit(AuditRecord{
		actor:   'admin@s1.corp'
		action:  'user.create'
		target:  'u1'
		outcome: 'success'
	})!
	assert store.audit_count()! == 1
}
