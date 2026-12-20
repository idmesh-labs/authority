module main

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
		'ca', 'cert', 'trust', 'key', 'bundle', 'peer', 'events', 'backup', 'health' {
			println('idmeshctl ${cmd}: not implemented in phase 1')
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
	println('commands: ca cert trust key bundle peer events backup health')
}
