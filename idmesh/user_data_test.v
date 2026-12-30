module idmesh

import encoding.base64
import json2
import os

// Mutable state lives in a shared reference so value-receiver plugins can
// record which surfaces were projected.
struct TestUserDataState {
pub mut:
	surfaces []string
}

struct TestUserDataPlugin {
	state &TestUserDataState
}

fn (p TestUserDataPlugin) name() string {
	return 'test-user-data'
}

fn (p TestUserDataPlugin) project(ctx UserDataContext) !map[string]json2.Any {
	mut state := p.state
	state.surfaces << ctx.surface
	mut out := map[string]json2.Any{}
	for key, value in ctx.base {
		out[key] = value
	}
	out['department'] = json2.Any('sales')
	out['surface'] = json2.Any(ctx.surface)
	if ctx.surface == surface_admin {
		out.delete('email')
	}
	return out
}

struct FailingUserDataPlugin {}

fn (p FailingUserDataPlugin) name() string {
	return 'failing'
}

fn (p FailingUserDataPlugin) project(_ctx UserDataContext) !map[string]json2.Any {
	return error('plugin unavailable')
}

struct CaptureUserDataState {
pub mut:
	status int
	body   string
	last   string
}

struct CaptureUserDataTransport {
	state &CaptureUserDataState
}

fn (t CaptureUserDataTransport) post(_url string, _headers map[string]string, body string) !UserDataPluginResponse {
	mut state := t.state
	state.last = body
	return UserDataPluginResponse{
		status: state.status
		body:   state.body
	}
}

fn new_user_data_test_service() !(Service, Store) {
	store := open_store(':memory:')!
	key_path := os.join_path(os.temp_dir(), 'idmesh_userdata_key_${os.getpid()}.txt')
	os.rm(key_path) or {}
	key := load_or_create_key(key_path)!
	mut svc := new_service(store, key, Config{
		node_id: 'idm:s1.corp'
	})
	svc.store.create_user(User{
		id:            'u1'
		fqid:          'alice@idm:s1.corp'
		username:      'alice'
		display_name:  'Alice'
		email:         'alice@corp.local'
		status:        'active'
		password_hash: hash_password('pw')!
		created_at:    1
	})!
	svc.store.create_client(Client{
		client_id:     'shop'
		name:          'Shop'
		redirect_uris: ['http://shop/cb']
	})!
	return svc, store
}

fn claim_str(m map[string]json2.Any, key string) string {
	val := m[key] or { return '' }
	return val.str()
}

fn claim_map_str(m map[string]json2.Any, outer string, key string) string {
	raw := claim_str(m, outer)
	if raw == '' {
		return ''
	}
	nested := json2.decode[map[string]json2.Any](raw, json2.DecoderOptions{}) or { return '' }
	return claim_str(nested, key)
}

fn test_in_process_user_data_plugin_all_surfaces() ! {
	mut svc, mut store := new_user_data_test_service()!
	defer {
		store.close() or {}
	}
	state := &TestUserDataState{}
	svc.user_data_plugin = TestUserDataPlugin{ state: state }
	user := svc.store.find_user_by_username('alice')!

	admin := svc.project_admin_user(user)
	assert claim_str(admin, 'department') == 'sales'
	assert claim_str(admin, 'surface') == surface_admin
	assert claim_str(admin, 'fqid') == 'alice@idm:s1.corp'
	assert 'email' !in admin

	authed := svc.authenticate('alice', 'pw', '')!
	session := svc.create_session(authed, ['pwd'])!
	verifier := 'verifier-123'
	req := svc.create_auth_request('shop', 'http://shop/cb', 's', 'n', pkce_challenge(verifier), 'openid')!
	code := svc.issue_code(req, authed, session)!
	tokens := svc.exchange_code(code, verifier, 'shop', 'http://shop/cb')!
	parts := tokens.access_token.split('.')
	payload := base64.url_decode_str(parts[1])
	claims := json2.decode[map[string]json2.Any](payload, json2.DecoderOptions{})!
	assert claim_str(claims, 'department') == 'sales'
	assert claim_str(claims, 'surface') == surface_token
	assert claim_str(claims, 'sub') == 'alice@idm:s1.corp'
	assert claim_str(claims, 'iss') == 'idm:s1.corp'
	assert claim_str(claims, 'aud') == 'shop'

	info := svc.userinfo(tokens.access_token)!
	assert claim_str(info, 'department') == 'sales'
	assert claim_str(info, 'surface') == surface_userinfo
	assert claim_str(info, 'sub') == 'alice@idm:s1.corp'
	assert state.surfaces == [surface_admin, surface_token, surface_userinfo]
}

fn test_http_user_data_plugin_contract_and_fallback() ! {
	mut svc, mut store := new_user_data_test_service()!
	defer {
		store.close() or {}
	}
	mut state := &CaptureUserDataState{
		status: 200
		body:   '{"name":"Overridden","department":"support","sub":"spoofed"}'
	}
	svc.user_data_plugin = HttpUserDataPlugin{
		url:           'http://plugin.local/project'
		shared_secret: 's3cr3t'
		transport:     CaptureUserDataTransport{ state: state }
	}
	user := svc.store.find_user_by_username('alice')!

	got := svc.project_admin_user(user)
	assert claim_str(got, 'name') == 'Overridden'
	assert claim_str(got, 'department') == 'support'
	assert claim_str(got, 'fqid') == 'alice@idm:s1.corp'
	assert claim_str(got, 'uid') == 'u1'
	assert state.last.contains('"surface":"admin"')
	assert state.last.contains('"username":"alice"')

	// A failing plugin falls back to the base claims.
	state.status = 500
	fallback := svc.project_admin_user(user)
	assert claim_map_str(fallback, 'additional', 'name') == 'Alice'
	assert 'department' !in fallback

	state.status = 200
	state.body = 'not-json'
	assert claim_map_str(svc.project_admin_user(user), 'additional', 'name') == 'Alice'
	state.body = 'null'
	assert claim_map_str(svc.project_admin_user(user), 'additional', 'name') == 'Alice'
}

fn test_failing_in_process_plugin_falls_back() ! {
	mut svc, mut store := new_user_data_test_service()!
	defer {
		store.close() or {}
	}
	svc.user_data_plugin = FailingUserDataPlugin{}
	user := svc.store.find_user_by_username('alice')!
	assert claim_map_str(svc.project_admin_user(user), 'additional', 'name') == 'Alice'
}
