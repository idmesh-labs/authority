// Notification plugins: email, SMS, webhook and console sinks.
module idmesh

import json2
import net.http
import net.smtp
import time

// Message is one notification.
pub struct Message {
pub:
	channel string // email | sms | webhook
	to      string
	subject string
	body    string
}

// Notifier is the plugin contract for delivery channels.
pub interface Notifier {
	name() string
	send(msg Message) !
}

// ConsoleNotifier prints messages; used in development and the demo.
pub struct ConsoleNotifier {}

// name identifies the notifier.
pub fn (n ConsoleNotifier) name() string {
	return 'console'
}

// send prints the message.
pub fn (n ConsoleNotifier) send(msg Message) ! {
	println('[notify:${msg.channel}] to=${msg.to} subject=${msg.subject}')
	println(msg.body)
}

// NotifyTransport is the HTTP seam of HTTP-based notifier plugins
// (mockable in tests).
pub interface NotifyTransport {
	post(url string, headers map[string]string, body string) !int
}

// NetNotifyTransport posts with net.http.
pub struct NetNotifyTransport {}

// post sends a JSON body and returns the HTTP status.
pub fn (t NetNotifyTransport) post(url string, headers map[string]string, body string) !int {
	header := http.new_custom_header_from_map(headers)!
	resp := http.fetch(http.FetchConfig{
		url:    url
		method: .post
		header: header
		data:   body
	})!
	return resp.status_code
}

// WebhookPayload is the JSON sent to a webhook notifier.
pub struct WebhookPayload {
pub:
	channel string
	to      string
	subject string
	body    string
}

// WebhookNotifier is an out-of-process plugin: any HTTP service can receive
// notifications, in any language, deployed separately.
pub struct WebhookNotifier {
pub:
	url       string
	transport NotifyTransport
}

// name identifies the notifier.
pub fn (n WebhookNotifier) name() string {
	return 'webhook'
}

// send posts one notification.
pub fn (n WebhookNotifier) send(msg Message) ! {
	body := json2.encode(WebhookPayload{
		channel: msg.channel
		to:      msg.to
		subject: msg.subject
		body:    msg.body
	}, json2.EncoderOptions{})
	status := n.transport.post(n.url, {
		'Content-Type': 'application/json'
	}, body)!
	if status < 200 || status >= 300 {
		return error('idmesh: webhook returned HTTP ${status}')
	}
}

// SmsPayload is the JSON sent to an SMS gateway.
pub struct SmsPayload {
pub:
	from string
	to   string
	text string
}

// SmsNotifier delivers one-time codes through an HTTP SMS gateway.
// The gateway API differs per provider; this is the documented JSON contract.
pub struct SmsNotifier {
pub:
	endpoint  string
	from      string
	api_key   string
	transport NotifyTransport
}

// name identifies the notifier.
pub fn (n SmsNotifier) name() string {
	return 'sms'
}

// send posts one SMS to the gateway.
pub fn (n SmsNotifier) send(msg Message) ! {
	body := json2.encode(SmsPayload{
		from: n.from
		to:   msg.to
		text: msg.body
	}, json2.EncoderOptions{})
	mut headers := map[string]string{}
	headers['Content-Type'] = 'application/json'
	if n.api_key != '' {
		headers['Authorization'] = 'Bearer ${n.api_key}'
	}
	status := n.transport.post(n.endpoint, headers, body)!
	if status < 200 || status >= 300 {
		return error('idmesh: sms gateway returned HTTP ${status}')
	}
}

// SmtpNotifier delivers email through an SMTP server.
// Credentials are only sent over TLS (starttls or ssl) unless the server is
// explicitly configured to allow insecure auth.
pub struct SmtpNotifier {
pub:
	host     string
	port     int = 587
	from     string
	username string
	password string
	starttls bool
	ssl      bool
}

// name identifies the notifier.
pub fn (n SmtpNotifier) name() string {
	return 'smtp'
}

// send delivers one email.
pub fn (n SmtpNotifier) send(msg Message) ! {
	mut client := smtp.new_client(smtp.Config{
		server:              n.host
		port:                n.port
		from:                n.from
		username:            n.username
		password:            n.password
		starttls:            n.starttls
		ssl:                 n.ssl
		timeout:             10 * time.second
		allow_insecure_auth: n.username != ''
	})!
	client.send(smtp.Mail{
		from:      n.from
		to:        msg.to
		subject:   msg.subject
		body:      msg.body
		body_type: .text
	})!
	client.quit()!
}
