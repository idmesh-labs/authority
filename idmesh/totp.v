// TOTP (RFC 6238) for the second factor.
module idmesh

import crypto.hmac
import crypto.rand
import crypto.sha1
import time

const base32_alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'

// generate_totp_secret returns a 160-bit base32 secret (authenticator-app
// compatible).
pub fn generate_totp_secret() !string {
	return base32_encode(rand.bytes(20)!)
}

// base32_encode encodes bytes with the RFC 4648 alphabet, without padding.
pub fn base32_encode(data []u8) string {
	mut bits := u64(0)
	mut count := 0
	mut out := []u8{}
	for byte in data {
		bits = (bits << 8) | u64(byte)
		count += 8
		for count >= 5 {
			count -= 5
			out << base32_alphabet[int((bits >> count) & 31)]
		}
	}
	if count > 0 {
		out << base32_alphabet[int((bits << (5 - count)) & 31)]
	}
	return out.bytestr()
}

fn base32_value(ch u8) !u8 {
	if ch >= `A` && ch <= `Z` {
		return ch - `A`
	}
	if ch >= `a` && ch <= `z` {
		return ch - `a`
	}
	if ch >= `2` && ch <= `7` {
		return ch - `2` + 26
	}
	return error('idmesh: invalid base32 character')
}

// base32_decode decodes an unpadded base32 string.
pub fn base32_decode(text string) ![]u8 {
	mut bits := u64(0)
	mut count := 0
	mut out := []u8{}
	for ch in text.replace('=', '').bytes() {
		bits = (bits << 5) | u64(base32_value(ch)!)
		count += 5
		if count >= 8 {
			count -= 8
			out << u8((bits >> count) & 0xff)
		}
	}
	return out
}

// totp_code returns the 6-digit code for a 30-second step.
pub fn totp_code(secret string, timestamp i64) !string {
	key := base32_decode(secret)!
	counter := u64(timestamp / 30)
	mut message := []u8{len: 8}
	for i in 0 .. 8 {
		message[7 - i] = u8(counter >> (i * 8))
	}
	mac := hmac.new(key, message, sha1.sum, 64)
	offset := int(mac[19] & 0x0f)
	value := (int(mac[offset] & 0x7f) << 24) | (int(mac[offset + 1]) << 16) | (int(mac[offset + 2]) << 8) | int(mac[offset + 3])
	code := (value % 1_000_000).str()
	return '0'.repeat(6 - code.len) + code
}

// verify_totp accepts a code from `window` steps before or after now.
pub fn verify_totp(secret string, code string, window int) bool {
	if secret == '' || code.len != 6 {
		return false
	}
	now := time.unix_now()
	for offset in -window .. window + 1 {
		expected := totp_code(secret, now + i64(offset) * 30) or { continue }
		if constant_time_equals(expected, code) {
			return true
		}
	}
	return false
}

// constant_time_equals compares two strings without early exit.
pub fn constant_time_equals(a string, b string) bool {
	if a.len != b.len {
		return false
	}
	mut diff := u8(0)
	for i in 0 .. a.len {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}
