module idmesh

import encoding.base64
import io
import net
import time

fn start_fake_smtp() !(int, chan string) {
	mut listener := net.listen_tcp(.ip, '127.0.0.1:0')!
	port := int(listener.addr()!.port()!)
	messages := chan string{cap: 1}
	spawn fake_smtp_server(mut listener, messages)
	return port, messages
}

fn fake_smtp_server(mut listener net.TcpListener, messages chan string) {
	mut conn := listener.accept() or { return }
	conn.write_string('220 fake-smtp ready\r\n') or { return }
	mut reader := io.new_buffered_reader(reader: conn)
	for {
		line := reader.read_line() or { return }
		upper := line.to_upper()
		if upper.starts_with('EHLO') || upper.starts_with('HELO') {
			conn.write_string('250-fake-smtp\r\n250 HELP\r\n') or { return }
		} else if upper.starts_with('DATA') {
			conn.write_string('354 End data with <CR><LF>.<CR><LF>\r\n') or { return }
			mut data := ''
			for {
				part := reader.read_line() or { return }
				if part == '.' {
					break
				}
				data += part + '\n'
			}
			messages <- data
			conn.write_string('250 Queued\r\n') or { return }
		} else if upper.starts_with('QUIT') {
			conn.write_string('221 Bye\r\n') or { return }
			return
		} else {
			conn.write_string('250 OK\r\n') or { return }
		}
	}
}

fn test_smtp_notifier_delivers() ! {
	port, messages := start_fake_smtp()!
	notifier := SmtpNotifier{
		host: '127.0.0.1'
		port: port
		from: 'identity@corp.local'
	}
	notifier.send(Message{
		channel: 'email'
		to:      'alice@corp.local'
		subject: 'Sign in'
		body:    'Open the link'
	})!
	select {
		received := <-messages {
			assert received.contains('Subject: Sign in')
			// The SMTP client base64-encodes the body (MIME).
			assert received.contains('Content-Transfer-Encoding: base64')
			assert received.contains(base64.encode_str('Open the link'))
		}
		10 * time.second {
			assert false, 'the fake SMTP server received no message'
		}
	}
}
