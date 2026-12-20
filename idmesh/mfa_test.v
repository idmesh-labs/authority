module idmesh

import time

fn test_totp_enrollment_and_login() ! {
	mut store := open_store(':memory:')!
	defer {
		store.close() or {}
	}
	mut svc := new_service(store, KeyPair{}, Config{})
	user := svc.store.create_user(User{
		id:            'u1'
		fqid:          'alice@idm:s1.corp'
		username:      'alice'
		status:        'active'
		password_hash: hash_password('pw')!
		created_at:    1
	})!
	secret := svc.enroll_totp(user.id)!
	assert secret != ''
	// Not enabled yet: password alone is enough.
	_ := svc.authenticate('alice', 'pw', '')!
	svc.confirm_totp(user.id, '000000') or {
		assert err.msg().contains('invalid TOTP')
	}
	code := totp_code(secret, time.unix_now())!
	svc.confirm_totp(user.id, code)!
	// Now the second factor is required.
	svc.authenticate('alice', 'pw', '') or {
		assert err.msg().contains('second factor required')
		return
	}
	assert false
}

fn test_totp_login_with_valid_code() ! {
	mut store := open_store(':memory:')!
	defer {
		store.close() or {}
	}
	mut svc := new_service(store, KeyPair{}, Config{})
	user := svc.store.create_user(User{
		id:            'u1'
		fqid:          'alice@idm:s1.corp'
		username:      'alice'
		status:        'active'
		password_hash: hash_password('pw')!
		created_at:    1
	})!
	secret := svc.enroll_totp(user.id)!
	svc.confirm_totp(user.id, totp_code(secret, time.unix_now())!)!
	authenticated := svc.authenticate('alice', 'pw', totp_code(secret, time.unix_now())!)!
	assert authenticated.id == 'u1'
}
