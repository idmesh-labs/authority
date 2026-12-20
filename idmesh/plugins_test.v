module idmesh

struct AlwaysMethod {}

fn (m AlwaysMethod) name() string {
	return 'always'
}

fn (m AlwaysMethod) verify(ctx AuthContext) !AuthResult {
	return AuthResult{
		ok:  ctx.response.code == 'letmein'
		amr: ['custom']
	}
}

fn test_registry_register_and_find() ! {
	mut host := new_plugin_host()
	host.register_auth_method(TotpMethod{})!
	host.register_auth_method(AlwaysMethod{})!
	assert host.names() == ['always', 'totp']
	found := host.auth_method('always')!
	assert found.name() == 'always'
	host.register_auth_method(AlwaysMethod{}) or {
		assert err.msg().contains('already registered')
		return
	}
	assert false
}

fn test_registry_unknown_method() ! {
	host := new_plugin_host()
	host.auth_method('missing') or {
		assert err.msg().contains('unknown auth method')
		return
	}
	assert false
}

fn test_authenticate_uses_registered_method() ! {
	mut store := open_store(':memory:')!
	defer {
		store.close() or {}
	}
	mut config := Config{}
	config.second_factor = 'always'
	mut svc := new_service(store, KeyPair{}, config)
	svc.plugins.register_auth_method(AlwaysMethod{})!
	svc.store.create_user(User{
		id:            'u1'
		fqid:          'alice@idm:s1.corp'
		username:      'alice'
		status:        'active'
		password_hash: hash_password('pw')!
		mfa_enabled:   true
		created_at:    1
	})!
	user := svc.authenticate('alice', 'pw', 'letmein')!
	assert user.id == 'u1'
	svc.authenticate('alice', 'pw', 'wrong') or {
		assert err.msg().contains('invalid second factor')
		return
	}
	assert false
}

fn test_authenticate_rejects_unknown_method() ! {
	mut store := open_store(':memory:')!
	defer {
		store.close() or {}
	}
	mut config := Config{}
	config.second_factor = 'missing'
	mut svc := new_service(store, KeyPair{}, config)
	svc.store.create_user(User{
		id:            'u1'
		fqid:          'alice@idm:s1.corp'
		username:      'alice'
		status:        'active'
		password_hash: hash_password('pw')!
		mfa_enabled:   true
		created_at:    1
	})!
	svc.authenticate('alice', 'pw', '123456') or {
		assert err.msg().contains('method unavailable')
		return
	}
	assert false
}
