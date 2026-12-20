// Node signing keys: Ed25519, persisted as a base64 file outside the database.
module idmesh

import crypto.ed25519
import crypto.sha256
import encoding.base64
import os

// KeyPair is the active signing key of the node.
pub struct KeyPair {
pub:
	kid         string
	public_key  ed25519.PublicKey
	private_key ed25519.PrivateKey
}

// load_or_create_key reads the private key from `path`, or generates and
// stores a new one. The file is the most sensitive artifact of the node and
// must be backed up separately from the database.
pub fn load_or_create_key(path string) !KeyPair {
	if os.exists(path) {
		data := os.read_file(path)!
		raw := base64.decode(data.trim_space())
		if raw.len != ed25519.private_key_size {
			return error('idmesh: invalid key file ${path}')
		}
		private_key := ed25519.PrivateKey(raw)
		public_key := private_key.public_key()
		return KeyPair{
			kid:         key_id(public_key)
			public_key:  public_key
			private_key: private_key
		}
	}
	public_key, private_key := ed25519.generate_key()!
	os.mkdir_all(os.dir(path))!
	os.write_file(path, base64.encode(private_key))!
	$if !windows {
		os.chmod(path, 0o600)!
	}
	return KeyPair{
		kid:         key_id(public_key)
		public_key:  public_key
		private_key: private_key
	}
}

// key_id derives a stable key id from the public key.
pub fn key_id(public_key ed25519.PublicKey) string {
	return 'k-' + sha256.hexhash(base64.url_encode(public_key))[..12]
}
