module idmesh

import json2
import os

fn test_password_hash_roundtrip() ! {
	hash := hash_password('correct horse battery staple')!
	assert hash.starts_with('$argon2')
	assert verify_password('correct horse battery staple', hash)
	assert !verify_password('wrong password', hash)
	assert !verify_password('anything', '')
}

fn test_base32_roundtrip() ! {
	raw := '12345678901234567890'.bytes()
	encoded := base32_encode(raw)
	assert encoded == 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'
	assert base32_decode(encoded)! == raw
}

fn test_totp_rfc6238_vector() ! {
	// RFC 6238, SHA-1, secret "12345678901234567890", truncated to 6 digits.
	secret := 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'
	assert totp_code(secret, 59)! == '287082'
	assert totp_code(secret, 1111111109)! == '081804'
	assert totp_code(secret, 1234567890)! == '005924'
}

fn test_key_file_roundtrip() ! {
	path := os.join_path(os.temp_dir(), 'idmesh_test_key_${os.getpid()}.txt')
	os.rm(path) or {}
	first := load_or_create_key(path)!
	second := load_or_create_key(path)!
	assert first.kid == second.kid
	assert first.kid.starts_with('k-')
	assert first.public_key == second.public_key
	os.rm(path)!
}

fn test_jwt_sign_and_verify() ! {
	path := os.join_path(os.temp_dir(), 'idmesh_test_jwt_key_${os.getpid()}.txt')
	os.rm(path) or {}
	key := load_or_create_key(path)!
	token := issue_access_token(key, 'idm:s1.corp', 'alice@s1.corp', 'shop', 'n-1', 'aal2', [
		'pwd',
		'otp',
	], 60, map[string]json2.Any{})!
	claims := verify_access_token(key, token)!
	assert claims.sub == 'alice@s1.corp'
	assert claims.aud == 'shop'
	assert claims.acr == 'aal2'
	assert claims.amr == ['pwd', 'otp']
	parts := token.split('.')
	replacement := if parts[1][0] == `x` { 'y' } else { 'x' }
	tampered := '${parts[0]}.${replacement}${parts[1][1..]}.${parts[2]}'
	verify_access_token(key, tampered) or {
		assert err.msg().contains('signature')
		os.rm(path)!
		return
	}
	assert false
}

fn test_jwks_json() ! {
	path := os.join_path(os.temp_dir(), 'idmesh_test_jwks_key_${os.getpid()}.txt')
	os.rm(path) or {}
	key := load_or_create_key(path)!
	jwks := jwks_json(key)
	assert jwks.contains('"kty":"OKP"')
	assert jwks.contains('"crv":"Ed25519"')
	assert jwks.contains(key.kid)
	os.rm(path)!
}
