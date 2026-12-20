module idmesh

fn test_magic_link_flow() ! {
	mut store := open_store(':memory:')!
	defer {
		store.close() or {}
	}
	mut svc := new_service(store, KeyPair{}, Config{})
	svc.store.create_user(User{
		id:         'u1'
		fqid:       'alice@idm:s1.corp'
		username:   'alice'
		email:      'alice@corp.local'
		status:     'active'
		created_at: 1
	})!
	svc.store.create_client(Client{
		client_id:     'shop'
		name:          'Shop'
		redirect_uris: ['http://shop/cb']
	})!
	request := svc.create_auth_request('shop', 'http://shop/cb', 'state-1', '', 'challenge', 'openid')!
	token := svc.send_magic_link('alice@corp.local', request.id)!
	assert token != ''
	result := svc.consume_magic_link(token)!
	assert result.redirect_uri == 'http://shop/cb'
	assert result.state == 'state-1'
	assert result.code != ''
	svc.consume_magic_link(token) or {
		assert err.msg().contains('already used')
		return
	}
	assert false
}

fn test_magic_link_unknown_email_sends_nothing() ! {
	mut store := open_store(':memory:')!
	defer {
		store.close() or {}
	}
	mut svc := new_service(store, KeyPair{}, Config{})
	token := svc.send_magic_link('nobody@corp.local', 'request')!
	assert token == ''
}
