// Signed tokens issued by an authority: JWS with Ed25519 (EdDSA).
module idmesh

import crypto.ed25519
import encoding.base64
import json2
import time

// AccessClaims are the claims of an idmesh access token.
pub struct AccessClaims {
pub:
	iss   string
	sub   string
	aud   string
	exp   i64
	iat   i64
	jti   string
	nonce string
	acr   string
	amr   []string
}

// JwtHeader is the JOSE header of issued tokens.
pub struct JwtHeader {
pub:
	alg string
	typ string
	kid string
}

// sign_jwt signs claims and returns a compact JWS.
pub fn sign_jwt(key KeyPair, claims AccessClaims) !string {
	header := base64.url_encode_str(json2.encode(JwtHeader{
		alg: 'EdDSA'
		typ: 'JWT'
		kid: key.kid
	}, json2.EncoderOptions{}))
	payload := base64.url_encode_str(json2.encode(claims, json2.EncoderOptions{}))
	signing_input := '${header}.${payload}'
	signature := key.private_key.sign(signing_input.bytes())!
	return '${signing_input}.${base64.url_encode(signature)}'
}

// issue_access_token builds and signs a short-lived access token.
pub fn issue_access_token(key KeyPair, issuer string, subject string, audience string, nonce string, acr string, amr []string, ttl_seconds i64) !string {
	now := time.unix_now()
	return sign_jwt(key, AccessClaims{
		iss:   issuer
		sub:   subject
		aud:   audience
		iat:   now
		exp:   now + ttl_seconds
		jti:   random_token()!
		nonce: nonce
		acr:   acr
		amr:   amr
	})
}

// verify_access_token checks the signature and expiry of a token issued by
// this node.
pub fn verify_access_token(key KeyPair, token string) !AccessClaims {
	parts := token.split('.')
	if parts.len != 3 {
		return error('idmesh: malformed JWT')
	}
	signature := base64.url_decode(parts[2])
	valid := ed25519.verify(key.public_key, '${parts[0]}.${parts[1]}'.bytes(), signature)!
	if !valid {
		return error('idmesh: invalid JWT signature')
	}
	header := json2.decode[JwtHeader](base64.url_decode_str(parts[0]), json2.DecoderOptions{})!
	if header.alg != 'EdDSA' {
		return error('idmesh: unsupported JWT algorithm')
	}
	claims := json2.decode[AccessClaims](base64.url_decode_str(parts[1]), json2.DecoderOptions{})!
	if claims.exp < time.unix_now() {
		return error('idmesh: token expired')
	}
	return claims
}

// jwks_json publishes the node verification key.
pub fn jwks_json(key KeyPair) string {
	return '{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"${key.kid}","use":"sig","alg":"EdDSA","x":"${base64.url_encode(key.public_key)}"}]}'
}
