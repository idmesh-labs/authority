module idmesh

import os

fn hex_value(ch u8) u8 {
	if ch >= `0` && ch <= `9` {
		return ch - `0`
	}
	if ch >= `a` && ch <= `f` {
		return ch - `a` + 10
	}
	if ch >= `A` && ch <= `F` {
		return ch - `A` + 10
	}
	return 0
}

fn hex_bytes(value string) []u8 {
	mut out := []u8{len: value.len / 2}
	for i in 0 .. out.len {
		out[i] = hex_value(value[i * 2]) * 16 + hex_value(value[i * 2 + 1])
	}
	return out
}

fn test_x25519_rfc7748_vector() ! {
	alice_private := hex_bytes('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a')
	alice_public := hex_bytes('8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a')
	bob_private := hex_bytes('5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb')
	bob_public := hex_bytes('de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f')
	expected_shared := hex_bytes('4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742')
	alice_derived := x25519_public_key(alice_private)!
	bob_derived := x25519_public_key(bob_private)!
	shared_a := x25519_scalarmult(alice_private, bob_public)!
	shared_b := x25519_scalarmult(bob_private, alice_public)!
	assert alice_derived == alice_public
	assert bob_derived == bob_public
	assert shared_a == expected_shared
	assert shared_b == expected_shared
}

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
