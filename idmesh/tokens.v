// Opaque tokens and their hashed storage.
module idmesh

import crypto.rand
import crypto.sha256
import encoding.base64

// random_token returns a 256-bit URL-safe random token.
pub fn random_token() !string {
	return base64.url_encode(rand.bytes(32)!)
}

// hash_token is what the database stores, never the token itself.
pub fn hash_token(token string) string {
	return sha256.hexhash(token)
}
