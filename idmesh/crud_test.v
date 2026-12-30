module idmesh

import json2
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

	// User update + additional data + generate password
	user.additional = default_additional({
		'name':       json2.Any('Alice B')
		'avatar':     json2.Any('https://img.local/a.png')
		'department': json2.Any('sales')
	})
	updated := svc.store.update_user(user)!
	assert updated.additional_name() == 'Alice B'
	assert updated.additional_avatar() == 'https://img.local/a.png'
	reloaded := svc.store.find_user_by_id('u1')!
	assert (reloaded.additional['department'] or { json2.Any('') }).str() == 'sales'
	assert 'avatar' in reloaded.additional
	assert 'name' !in base_userinfo_claims(reloaded)
	assert 'name' !in base_admin_user_claims(reloaded)
	info_additional := json2.decode[map[string]json2.Any]((base_userinfo_claims(reloaded)['additional'] or { json2.Any('{}') }).str(), json2.DecoderOptions{}) or { map[string]json2.Any{} }
	assert (info_additional['name'] or { json2.Any('') }).str() == 'Alice B'
	assert (base_userinfo_claims(reloaded)['avatar'] or { json2.Any('') }).str() == 'https://img.local/a.png'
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
