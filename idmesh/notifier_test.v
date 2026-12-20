module idmesh

struct CaptureTransport {
	captured chan string
}

fn (t CaptureTransport) post(_url string, body string) !int {
	t.captured <- body
	return 200
}

struct FailingTransport {}

fn (t FailingTransport) post(_url string, _body string) !int {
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
