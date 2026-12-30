// Additional user data: a JSON object with predefined `name` and `avatar` keys.
module idmesh

import json2

const additional_default_avatar = ''
const additional_default_name = ''
const additional_columns = 'id, fqid, username, display_name, email, status, password_hash, totp_secret, mfa_enabled, created_at, additional'

// default_additional returns the user-defined attributes object with the
// predefined keys initialized. Any keys supplied in `input` override defaults.
pub fn default_additional(input map[string]json2.Any) map[string]json2.Any {
	mut out := map[string]json2.Any{
		'name':   json2.Any(additional_default_name)
		'avatar': json2.Any(additional_default_avatar)
	}
	for key, value in input {
		out[key] = value
	}
	return out
}

// parse_additional decodes an `additional` JSON column into a map, ensuring
// predefined keys exist and falling back to defaults for invalid JSON.
pub fn parse_additional(raw string) map[string]json2.Any {
	if raw.trim_space() == '' {
		return default_additional(map[string]json2.Any{})
	}
	decoded := json2.decode[map[string]json2.Any](raw, json2.DecoderOptions{}) or {
		return default_additional(map[string]json2.Any{})
	}
	return default_additional(decoded)
}

// encode_additional serializes the additional attributes object for storage.
pub fn encode_additional(data map[string]json2.Any) string {
	return json2.encode(default_additional(data), json2.EncoderOptions{})
}

// additional_name returns the display name from the additional object,
// falling back to the legacy display_name column.
pub fn (u User) additional_name() string {
	val := u.additional['name'] or { json2.Any('') }
	if val.str() != '' {
		return val.str()
	}
	return u.display_name
}

// additional_avatar returns the avatar URL or empty string when unset.
pub fn (u User) additional_avatar() string {
	val := u.additional['avatar'] or { json2.Any('') }
	return val.str()
}

// user_additional_response returns the additional object with predefined keys.
pub fn user_additional_response(u User) map[string]json2.Any {
	return default_additional(u.additional)
}
