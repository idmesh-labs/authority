// Notification plugins: email, SMS, webhook and console sinks.
module idmesh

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
