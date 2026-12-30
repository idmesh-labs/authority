// Password hashing with Argon2id.
module idmesh

import crypto.argon2
import crypto.rand
import encoding.base64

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

// generate_password creates a URL-safe 18-character temporary password.
pub fn generate_password() !string {
	bytes := rand.bytes(18)!
	return base64.url_encode(bytes)
}

// generate_password_hash generates a temporary password and returns both the
// plaintext (shown once) and its Argon2id hash.
pub fn generate_password_hash() !(string, string) {
	password := generate_password()!
	hash := hash_password(password)!
	return password, hash
}
