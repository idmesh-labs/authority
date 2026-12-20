module main

import idmesh
import os
import time
import veb

const version = '0.1.0'

fn main() {
	args := os.args[1..]
	if '--version' in args || '-v' in args {
		println('idmeshd ${version}')
		return
	}
	config_path := idmesh.flag_value(args, '--config') or { 'config/example.toml' }
	mut config := idmesh.load_config(config_path) or {
		eprintln('idmeshd: ${err.msg()}')
		exit(1)
	}
	if '--demo' in args {
		config.demo = true
	}
	if config.admin_token == '' {
		eprintln('idmeshd: admin_token is required (config key admin_token or IDMESH_ADMIN_TOKEN)')
		exit(1)
	}
	os.mkdir_all(config.data_dir) or {}
	mut store := idmesh.open_store(config.db_path) or {
		eprintln('idmeshd: ${err.msg()}')
		exit(1)
	}
	key := idmesh.load_or_create_key(config.key_path) or {
		eprintln('idmeshd: ${err.msg()}')
		exit(1)
	}
	mut service := idmesh.new_service(store, key, config)
	service.encryption_key = idmesh.load_or_create_encryption_key(os.join_path(config.data_dir,
		'node.enc.key')) or {
		eprintln('idmeshd: ${err.msg()}')
		exit(1)
	}
	mut app := &idmesh.App{
		svc:        service
		started_at: time.unix_now()
	}
	addr := idmesh.parse_listen(config.listen) or {
		eprintln('idmeshd: ${err.msg()}')
		exit(1)
	}
	println('idmeshd ${version}: ${config.node_id} listening on http://${addr.host}:${addr.port}')
	veb.run_at[idmesh.App, idmesh.Context](mut app, veb.RunParams{
		family: .ip
		host:   addr.host
		port:   addr.port
	}) or {
		eprintln('idmeshd: ${err.msg()}')
		exit(1)
	}
}
