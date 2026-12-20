// Portable X25519 (RFC 7748) on math.big, so the authority builds on any V
// release without the optional crypto.x25519 module.
//
// This is not the fast path: it is used for a handful of key agreements per
// message (JWE), where clarity and portability matter more than throughput.
module idmesh

import math.big

// base_point is the Curve25519 generator u=9.
const x25519_base_point = [u8(9), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0]

fn curve_p() big.Integer {
	return big.integer_from_i64(2).pow(255) - big.integer_from_int(19)
}

fn le_to_int(data []u8) big.Integer {
	mut reversed := []u8{len: data.len}
	for i in 0 .. data.len {
		reversed[i] = data[data.len - 1 - i]
	}
	return big.integer_from_bytes(reversed, big.IntegerConfig{})
}

fn int_to_le(value big.Integer, length int) []u8 {
	bytes, _ := value.bytes() // big endian
	mut out := []u8{len: length}
	for i in 0 .. length {
		if i < bytes.len {
			out[i] = bytes[bytes.len - 1 - i]
		}
	}
	return out
}

// x25519_scalarmult computes the RFC 7748 scalar multiplication.
pub fn x25519_scalarmult(scalar []u8, point []u8) ![]u8 {
	if scalar.len != 32 || point.len != 32 {
		return error('idmesh: x25519 values must be 32 bytes')
	}
	p := curve_p()
	mut k := scalar.clone()
	k[0] &= 248
	k[31] &= 127
	k[31] |= 64
	mut masked := point.clone()
	masked[31] &= 127
	mut x1 := le_to_int(masked).mod_euclid(p)
	mut x2 := big.integer_from_int(1)
	mut z2 := big.zero_int
	mut x3 := x1
	mut z3 := big.integer_from_int(1)
	mut swap := u8(0)
	for t := 254; t >= 0; t-- {
		kt := (k[t / 8] >> u32(t % 8)) & u8(1)
		swap ^= kt
		if swap == 1 {
			x2, x3 = x3, x2
			z2, z3 = z3, z2
		}
		swap = kt
		a := (x2 + z2).mod_euclid(p)
		aa := (a * a).mod_euclid(p)
		b := (x2 - z2).mod_euclid(p)
		bb := (b * b).mod_euclid(p)
		e := (aa - bb).mod_euclid(p)
		c := (x3 + z3).mod_euclid(p)
		d := (x3 - z3).mod_euclid(p)
		da := (d * a).mod_euclid(p)
		cb := (c * b).mod_euclid(p)
		x3 = ((da + cb) * (da + cb)).mod_euclid(p)
		z3 = (x1 * ((da - cb) * (da - cb)).mod_euclid(p)).mod_euclid(p)
		x2 = (aa * bb).mod_euclid(p)
		z2 = (e * (aa + big.integer_from_int(121665) * e)).mod_euclid(p)
	}
	if swap == 1 {
		x2, x3 = x3, x2
	}
	result := (x2 * z2.mod_inverse(p)!).mod_euclid(p)
	return int_to_le(result, 32)
}

// x25519_public_key derives the public key of a 32-byte private key.
pub fn x25519_public_key(private_key []u8) ![]u8 {
	return x25519_scalarmult(private_key, x25519_base_point)
}
