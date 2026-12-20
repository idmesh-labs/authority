module idmesh

import os

fn test_jwe_roundtrip() ! {
	recipient := generate_encryption_key()!
	plaintext := 'alice@s1.corp -> s2.corp: {"event":"account.link"}'.bytes()
	payload := jwe_encrypt(recipient.public_key, plaintext)!
	assert payload.starts_with('idm1.')
	decrypted := jwe_decrypt(recipient.private_key, payload)!
	assert decrypted == plaintext
}

fn test_jwe_rejects_tampering() ! {
	recipient := generate_encryption_key()!
	payload := jwe_encrypt(recipient.public_key, 'secret'.bytes())!
	parts := payload.split('.')
	tampered := '${parts[0]}.${parts[1]}.${parts[2]}.${parts[3][..parts[3].len - 2]}AA'
	jwe_decrypt(recipient.private_key, tampered) or {
		return
	}
	assert false, 'tampered ciphertext must not decrypt'
}

fn test_jwe_rejects_wrong_key() ! {
	recipient := generate_encryption_key()!
	other := generate_encryption_key()!
	payload := jwe_encrypt(recipient.public_key, 'secret'.bytes())!
	jwe_decrypt(other.private_key, payload) or {
		return
	}
	assert false, 'another key must not decrypt'
}

fn test_jwe_rejects_malformed() ! {
	recipient := generate_encryption_key()!
	jwe_decrypt(recipient.private_key, 'not-a-jwe') or {
		assert err.msg().contains('malformed')
		return
	}
	assert false
}

fn test_encryption_key_file_roundtrip() ! {
	path := os.join_path(os.temp_dir(), 'idmesh_enc_key_${os.getpid()}.txt')
	os.rm(path) or {}
	first := load_or_create_encryption_key(path)!
	second := load_or_create_encryption_key(path)!
	assert first.public_key == second.public_key
	payload := jwe_encrypt(first.public_key, 'hello'.bytes())!
	assert jwe_decrypt(second.private_key, payload)! == 'hello'.bytes()
	os.rm(path)!
}
