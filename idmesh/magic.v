// Magic-link login: one-time emailed link bound to a pending auth request.
module idmesh

import net.urllib
import time

// MagicResult is what the verify endpoint needs to redirect back.
pub struct MagicResult {
pub:
	redirect_uri string
	state        string
	code         string
}

// base_url is the outside URL of this node, used in emailed links.
pub fn (svc &Service) base_url() string {
	if svc.config.advertise_url != '' {
		return svc.config.advertise_url.trim_right('/')
	}
	return 'http://${svc.config.listen}'
}

// send_magic_link creates a link and delivers it through the notifier.
// It returns the plaintext token, or an empty string when the email is
// unknown: callers must not reveal which case happened.
pub fn (mut svc Service) send_magic_link(email string, request_id string) !string {
	user := svc.store.find_user_by_email(email) or { return '' }
	token := random_token()!
	svc.store.create_magic_link(MagicLink{
		token_hash:      hash_token(token)
		user_id:         user.id
		auth_request_id: request_id
		expires_at:      time.unix_now() + svc.config.magic_link_ttl_seconds
	})!
	link := '${svc.base_url()}/oauth/magic/verify?token=${urllib.query_escape(token)}'
	svc.notifier.send(Message{
		channel: 'email'
		to:      user.email
		subject: 'Sign in to idmesh'
		body:    'Open this link to sign in: ${link}'
	})!
	return token
}

// consume_magic_link verifies and consumes a link, then issues an
// authorization code for the stored request.
pub fn (mut svc Service) consume_magic_link(token string) !MagicResult {
	link := svc.store.take_magic_link(hash_token(token))!
	request := svc.store.find_auth_request(link.auth_request_id)!
	user := svc.store.find_user_by_id(link.user_id)!
	session := svc.create_session(user, ['magic'])!
	code := svc.issue_code(request, user, session)!
	svc.store.consume_auth_request(request.id)!
	return MagicResult{
		redirect_uri: request.redirect_uri
		state:        request.state
		code:         code
	}
}
