// End-to-end content encryption between peers:
// X25519 key agreement + HKDF-SHA256 + AES-256-GCM.
//
// Wire format (one string, base64url segments):
//   idm1.<ephemeral public key>.<nonce>.<ciphertext + tag>
module idmesh

import crypto.aes
import crypto.hkdf
import crypto.rand
import crypto.sha256
import crypto.x25519
import encoding.base64
import os

const jwe_prefix = 'idm1'
const jwe_info = 'idmesh-jwe-v1'

// EncryptionKeyPair is the node's X25519 key for peer-to-peer encryption.
pub struct EncryptionKeyPair {
pub:
	public_key  []u8
	private_key []u8
}

// generate_encryption_key creates a fresh X25519 key pair.
pub fn generate_encryption_key() !EncryptionKeyPair {
	private := x25519.PrivateKey.new()!
	public := private.public_key()!
	return EncryptionKeyPair{
		public_key:  public.bytes()!
		private_key: private.bytes()!
	}
}

// load_or_create_encryption_key reads the private key from `path` or creates
// it. The file is sensitive and must be backed up separately.
pub fn load_or_create_encryption_key(path string) !EncryptionKeyPair {
	if os.exists(path) {
		raw := base64.decode(os.read_file(path)!.trim_space())
		if raw.len != 32 {
			return error('idmesh: invalid encryption key file ${path}')
		}
		private := x25519.PrivateKey.new_from_seed(raw)!
		public := private.public_key()!
		return EncryptionKeyPair{
			public_key:  public.bytes()!
			private_key: raw
		}
	}
	pair := generate_encryption_key()!
	os.mkdir_all(os.dir(path))!
	os.write_file(path, base64.encode(pair.private_key))!
	$if !windows {
		os.chmod(path, 0o600)!
	}
	return pair
}

// jwe_encrypt encrypts plaintext for a recipient's X25519 public key.
pub fn jwe_encrypt(recipient_public []u8, plaintext []u8) !string {
	if recipient_public.len != 32 {
		return error('idmesh: invalid recipient encryption key')
	}
	ephemeral := x25519.PrivateKey.new()!
	ephemeral_public := ephemeral.public_key()!
	recipient := x25519.PublicKey.new_from_bytes(recipient_public)!
	shared := x25519.derive_shared_secret(ephemeral, recipient, x25519.SharedOpts{})!
	key := hkdf.key(sha256.new, shared, ephemeral_public.bytes()!, jwe_info, 32)!
	nonce := rand.bytes(12)!
	gcm := aes.new_aes_gcm(key)!
	sealed := gcm.encrypt(plaintext, nonce, []u8{})!
	return '${jwe_prefix}.${base64.url_encode(ephemeral_public.bytes()!)}.${base64.url_encode(nonce)}.${base64.url_encode(sealed)}'
}

// jwe_decrypt decrypts a payload with the recipient's private key.
pub fn jwe_decrypt(private_key []u8, payload string) ![]u8 {
	parts := payload.split('.')
	if parts.len != 4 || parts[0] != jwe_prefix {
		return error('idmesh: malformed JWE')
	}
	ephemeral_public := base64.url_decode(parts[1])
	nonce := base64.url_decode(parts[2])
	sealed := base64.url_decode(parts[3])
	if ephemeral_public.len != 32 || nonce.len != 12 {
		return error('idmesh: malformed JWE')
	}
	local := x25519.PrivateKey.new_from_seed(private_key)!
	remote := x25519.PublicKey.new_from_bytes(ephemeral_public)!
	shared := x25519.derive_shared_secret(local, remote, x25519.SharedOpts{})!
	key := hkdf.key(sha256.new, shared, ephemeral_public, jwe_info, 32)!
	gcm := aes.new_aes_gcm(key)!
	return gcm.decrypt(sealed, nonce, []u8{})
}
