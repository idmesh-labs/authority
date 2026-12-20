module main

import os

const version = '0.1.0'

fn main() {
	args := os.args[1..]
	if '--version' in args || '-v' in args {
		println('idmeshd ${version}')
		return
	}
	config_path := flag_value(args, '--config') or { 'config/example.toml' }
	println('idmeshd ${version}')
	println('config: ${config_path}')
	println('phase 1 skeleton: the HTTP API lands in phase 2 (see README.md)')
}

fn flag_value(args []string, name string) ?string {
	for i, arg in args {
		if arg == name && i + 1 < args.len {
			return args[i + 1]
		}
	}
	return none
}
