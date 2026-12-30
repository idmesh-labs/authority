module idmesh

import os

fn test_admin_crud_and_password_reset() ! {
	mut store := open_store(':memory:')!
	defer {
		store.close() or {}
	}
	key_path := os.join_path(os.temp_dir(), 'idmesh_crud_key_${os.getpid()}.txt')
	os.rm(key_path) or {}
	key := load_or_create_key(key_path)!
	mut svc := new_service(store, key, Config{
		node_id: 'idm:s1.corp'
	})
	captured := chan Message{cap: 4}
	svc.notifiers = [TestCaptureNotifier{ captured: captured }]

	hash := hash_password('secret12345')!
	mut user := svc.store.create_user(User{
		id:            'u1'
		fqid:          'alice@idm:s1.corp'
		username:      'alice'
		display_name:  'Alice'
		email:         'alice@example.test'
		status:        'active'
		password_hash: hash
		created_at:    1
	})!
	mut client := svc.store.create_client(Client{
		client_id:     'shop'
		name:          'Shop'
		redirect_uris: ['http://shop/cb']
	})!

	// User update + generate password
	user.display_name = 'Alice B'
	updated := svc.store.update_user(user)!
	assert updated.display_name == 'Alice B'
	generated := svc.generate_user_password('u1')!
	assert generated.len >= 12
	assert svc.authenticate('alice', generated, '') or { panic(err) }.username == 'alice'

	// Reset link + consume
	sent := svc.send_password_reset('u1')!
	assert sent
	msg := <-captured
	assert msg.body.contains('/oauth/password-reset?token=')
	start := msg.body.index('http') or { -1 }
	link := msg.body[start..]
	tok_start := link.index('token=') or { -1 }
	token := link[tok_start + 6..]
	svc.consume_password_reset(token, 'brand-new-password')!
	assert svc.authenticate('alice', 'brand-new-password', '') or { panic(err) }.username == 'alice'
	svc.consume_password_reset(token, 'another-password') or {
		assert err.msg().contains('already used'), err.msg()
		return
	}
	assert false
}

struct TestCaptureNotifier {
	captured chan Message
}

fn (n TestCaptureNotifier) name() string {
	return 'capture'
}

fn (n TestCaptureNotifier) send(msg Message) ! {
	n.captured <- msg
}
