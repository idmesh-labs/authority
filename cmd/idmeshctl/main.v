module main

import idmesh
import net.http
import os

const version = '0.1.0'

fn main() {
	args := os.args[1..]
	if args.len == 0 || '--help' in args || '-h' in args {
		print_usage()
		return
	}
	if '--version' in args {
		println('idmeshctl ${version}')
		return
	}
	cmd := args[0]
	match cmd {
		'health' {
			url := idmesh.flag_value(args, '--url') or { 'http://127.0.0.1:8080' }
			response := http.get('${url}/healthz') or {
				eprintln('idmeshctl: unhealthy: ${err.msg()}')
				exit(1)
			}
			if response.status_code != 200 {
				eprintln('idmeshctl: unhealthy: HTTP ${response.status_code}')
				exit(1)
			}
			println('ok: ${response.body}')
		}
		'ca', 'cert', 'trust', 'key', 'bundle', 'peer', 'events', 'backup' {
			println('idmeshctl ${cmd}: not implemented yet (see docs/architecture.md)')
			exit(2)
		}
		else {
			eprintln('unknown command: ${cmd}')
			print_usage()
			exit(2)
		}
	}
}

fn print_usage() {
	println('usage: idmeshctl <command> [options]')
	println('commands: health [--url http://host:port]')
	println('planned: ca cert trust key bundle peer events backup')
}
