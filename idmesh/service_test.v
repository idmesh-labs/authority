module idmesh

import json2
import os

fn test_authenticate() ! {
	mut store := open_store(':memory:')!
	defer {
		store.close() or {}
	}
	mut svc := new_service(store, KeyPair{}, Config{})
	svc.store.create_user(User{
		id:            'u1'
		fqid:          'alice@idm:s1.corp'
		username:      'alice'
		status:        'active'
		password_hash: hash_password('correct horse')!
		created_at:    1
	})!
	user := svc.authenticate('alice', 'correct horse', '')!
	assert user.username == 'alice'
	svc.authenticate('alice', 'wrong', '') or {
		assert err.msg().contains('invalid credentials')
		return
	}
	assert false
}

fn test_mfa_required_when_enabled() ! {
	mut store := open_store(':memory:')!
	defer {
		store.close() or {}
	}
	mut svc := new_service(store, KeyPair{}, Config{})
	secret := generate_totp_secret()!
	svc.store.create_user(User{
		id:            'u1'
		fqid:          'alice@idm:s1.corp'
		username:      'alice'
		status:        'active'
		password_hash: hash_password('pw')!
		totp_secret:   secret
		mfa_enabled:   true
		created_at:    1
	})!
	svc.authenticate('alice', 'pw', '') or {
		assert err.msg().contains('second factor required')
		return
	}
	assert false
}

fn test_auth_request_requires_registered_redirect() ! {
	mut store := open_store(':memory:')!
	defer {
		store.close() or {}
	}
	mut svc := new_service(store, KeyPair{}, Config{})
	svc.store.create_client(Client{
		client_id:     'shop'
		name:          'Shop'
		redirect_uris: ['http://shop/cb']
	})!
	svc.create_auth_request('shop', 'http://evil/cb', 's', '', 'challenge', 'openid') or {
		assert err.msg().contains('invalid redirect_uri')
		return
	}
	assert false
}

fn test_full_oauth_flow() ! {
	mut store := open_store(':memory:')!
	path := os.join_path(os.temp_dir(), 'idmesh_service_key_${os.getpid()}.txt')
	os.rm(path) or {}
	key := load_or_create_key(path)!
	mut svc := new_service(store, key, Config{})
	defer {
		svc.store.close() or {}
		os.rm(path) or {}
	}
	svc.store.create_user(User{
		id:            'u1'
		fqid:          'alice@idm:s1.corp'
		username:      'alice'
		display_name:  'Alice'
		email:         'alice@corp.local'
		status:        'active'
		password_hash: hash_password('correct horse')!
		created_at:    1
	})!
	svc.store.create_client(Client{
		client_id:     'shop'
		name:          'Shop'
		redirect_uris: ['http://shop/cb']
	})!
	authed := svc.authenticate('alice', 'correct horse', '')!
	session := svc.create_session(authed, ['pwd'])!
	assert session.acr == 'aal1'
	verifier := 'verifier-123'
	req := svc.create_auth_request('shop', 'http://shop/cb', 'state-1', 'nonce-1', pkce_challenge(verifier), 'openid')!
	code := svc.issue_code(req, authed, session)!
	tokens := svc.exchange_code(code, verifier, 'shop', 'http://shop/cb')!
	assert tokens.access_token != ''
	assert tokens.refresh_token != ''
	assert tokens.token_type == 'Bearer'
	claims := verify_access_token(key, tokens.access_token)!
	assert claims.sub == 'alice@idm:s1.corp'
	assert claims.aud == 'shop'
	assert claims.nonce == 'nonce-1'
	info := svc.userinfo(tokens.access_token)!
	assert (info['sub'] or { json2.Any('') }).str() == 'alice@idm:s1.corp'
	additional := json2.decode[map[string]json2.Any]((info['additional'] or { json2.Any('{}') }).str(), json2.DecoderOptions{}) or { map[string]json2.Any{} }
	assert (additional['name'] or { json2.Any('') }).str() == 'Alice'
	assert 'avatar' in additional
	assert (info['email_verified'] or { json2.Any(false) }).bool()
	// The code is single use.
	svc.exchange_code(code, verifier, 'shop', 'http://shop/cb') or {
		assert err.msg().contains('already used')
		return
	}
	assert false
}

fn test_wrong_verifier_is_rejected() ! {
	mut store := open_store(':memory:')!
	defer {
		store.close() or {}
	}
	mut svc := new_service(store, KeyPair{}, Config{})
	svc.store.create_user(User{
		id:            'u1'
		fqid:          'alice@idm:s1.corp'
		username:      'alice'
		status:        'active'
		password_hash: hash_password('pw')!
		created_at:    1
	})!
	svc.store.create_client(Client{
		client_id:     'shop'
		name:          'Shop'
		redirect_uris: ['http://shop/cb']
	})!
	user := svc.authenticate('alice', 'pw', '')!
	session := svc.create_session(user, ['pwd'])!
	req := svc.create_auth_request('shop', 'http://shop/cb', 's', '', pkce_challenge('right'), 'openid')!
	code := svc.issue_code(req, user, session)!
	svc.exchange_code(code, 'wrong', 'shop', 'http://shop/cb') or {
		assert err.msg().contains('code_verifier')
		return
	}
	assert false
}

fn test_refresh_rotation_and_reuse_detection() ! {
	mut store := open_store(':memory:')!
	defer {
		store.close() or {}
	}
	path := os.join_path(os.temp_dir(), 'idmesh_refresh_key_${os.getpid()}.txt')
	os.rm(path) or {}
	key := load_or_create_key(path)!
	mut svc := new_service(store, key, Config{})
	defer {
		svc.store.close() or {}
		os.rm(path) or {}
	}
	svc.store.create_user(User{
		id:            'u1'
		fqid:          'alice@idm:s1.corp'
		username:      'alice'
		status:        'active'
		password_hash: hash_password('pw')!
		created_at:    1
	})!
	svc.store.create_client(Client{
		client_id:     'shop'
		name:          'Shop'
		redirect_uris: ['http://shop/cb']
	})!
	user := svc.authenticate('alice', 'pw', '')!
	session := svc.create_session(user, ['pwd'])!
	verifier := 'v-1'
	req := svc.create_auth_request('shop', 'http://shop/cb', 's', '', pkce_challenge(verifier), 'openid')!
	code := svc.issue_code(req, user, session)!
	first := svc.exchange_code(code, verifier, 'shop', 'http://shop/cb')!
	second := svc.refresh(first.refresh_token, 'shop')!
	assert second.refresh_token != first.refresh_token
	// Reusing the rotated token revokes the family.
	svc.refresh(first.refresh_token, 'shop') or {
		assert err.msg().contains('reuse')
		svc.refresh(second.refresh_token, 'shop') or {
			assert err.msg().contains('revoked')
			return
		}
		assert false
		return
	}
	assert false
}
