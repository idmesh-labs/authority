// Password hashing with Argon2id.
module idmesh

import crypto.argon2

// hash_password returns an Argon2id encoded hash.
pub fn hash_password(password string) !string {
	return argon2.generate_from_password(password.bytes())
}

// verify_password checks a password against an encoded Argon2id hash.
// It returns false for a mismatch and for a malformed hash.
pub fn verify_password(password string, encoded_hash string) bool {
	if encoded_hash == '' {
		return false
	}
	argon2.compare_hash_and_password(password.bytes(), encoded_hash.bytes()) or { return false }
	return true
}
