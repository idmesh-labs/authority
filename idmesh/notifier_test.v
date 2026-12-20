module idmesh

struct CaptureTransport {
	captured chan string
}

fn (t CaptureTransport) post(_url string, _headers map[string]string, body string) !int {
	t.captured <- body
	return 200
}

struct FailingTransport {}

fn (t FailingTransport) post(_url string, _headers map[string]string, _body string) !int {
	return 500
}

fn test_webhook_notifier_posts_json() ! {
	captured := chan string{cap: 1}
	notifier := WebhookNotifier{
		url:       'http://hook.local'
		transport: CaptureTransport{
			captured: captured
		}
	}
	notifier.send(Message{
		channel: 'email'
		to:      'alice@corp.local'
		subject: 'Sign in'
		body:    'Open'
	})!
	body := <-captured
	assert body.contains('"subject":"Sign in"')
	assert body.contains('"to":"alice@corp.local"')
	assert body.contains('"channel":"email"')
}

fn test_sms_notifier_posts_gateway_payload() ! {
	captured := chan string{cap: 1}
	notifier := SmsNotifier{
		endpoint:  'http://sms.local/send'
		from:      'idmesh'
		transport: CaptureTransport{
			captured: captured
		}
	}
	notifier.send(Message{
		channel: 'sms'
		to:      '+10000000001'
		body:    'Your code is 123456'
	})!
	body := <-captured
	assert body.contains('"to":"+10000000001"')
	assert body.contains('"from":"idmesh"')
	assert body.contains('"text":"Your code is 123456"')
}

fn test_sms_notifier_rejects_error_status() ! {
	notifier := SmsNotifier{
		endpoint:  'http://sms.local/send'
		transport: FailingTransport{}
	}
	notifier.send(Message{
		channel: 'sms'
		to:      '+1'
		body:    'x'
	}) or {
		assert err.msg().contains('500')
		return
	}
	assert false
}

fn test_webhook_notifier_rejects_error_status() ! {
	notifier := WebhookNotifier{
		url:       'http://hook.local'
		transport: FailingTransport{}
	}
	notifier.send(Message{
		channel: 'email'
		to:      'a@x'
		subject: 's'
		body:    'b'
	}) or {
		assert err.msg().contains('500')
		return
	}
	assert false
}
