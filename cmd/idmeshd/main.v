module main

import idmesh
import net.mbedtls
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
	mut notifiers := []idmesh.Notifier{}
	for name in config.notifiers.split(',') {
		match name.trim_space() {
			'console' {
				notifiers << idmesh.ConsoleNotifier{}
			}
			'smtp' {
				if config.smtp_host != '' {
					notifiers << idmesh.SmtpNotifier{
						host:     config.smtp_host
						port:     config.smtp_port
						from:     config.smtp_from
						username: config.smtp_username
						password: config.smtp_password
						starttls: config.smtp_starttls
						ssl:      config.smtp_ssl
					}
				}
			}
			'webhook' {
				if config.webhook_url != '' {
					notifiers << idmesh.WebhookNotifier{
						url:       config.webhook_url
						transport: idmesh.NetNotifyTransport{}
					}
				}
			}
			'sms' {
				if config.sms_endpoint != '' {
					notifiers << idmesh.SmsNotifier{
						endpoint:  config.sms_endpoint
						from:      config.sms_from
						api_key:   config.sms_api_key
						transport: idmesh.NetNotifyTransport{}
					}
				}
			}
			else {}
		}
	}
	if notifiers.len > 0 {
		service.notifiers = notifiers
	}
	// The WebSocket stream runs beside the HTTP server when enabled. The hub
	// lives for the whole process (main never returns while servers run).
	if config.ws_listen != '' {
		ws_addr := idmesh.parse_listen(config.ws_listen) or {
			eprintln('idmeshd: ${err.msg()}')
			exit(1)
		}
		hub := idmesh.new_ws_hub(service)
		idmesh.start_ws_server(hub, ws_addr.host, ws_addr.port) or {
			eprintln('idmeshd: ${err.msg()}')
			exit(1)
		}
		println('idmeshd: websocket stream on ws://${ws_addr.host}:${ws_addr.port}/federation/v1/stream')
	}
	if config.auth_plugin_url != '' {
		service.plugins.register_auth_method(idmesh.HttpAuthMethod{
			url:           config.auth_plugin_url
			shared_secret: config.auth_plugin_secret
			transport:     idmesh.NetAuthPluginTransport{}
		}) or { eprintln('idmeshd: ${err.msg()}') }
	}
	if config.user_data_plugin_url != '' {
		service.user_data_plugin = idmesh.HttpUserDataPlugin{
			url:           config.user_data_plugin_url
			shared_secret: config.user_data_plugin_secret
			transport:     idmesh.NetUserDataPluginTransport{}
		}
		println('idmeshd: user data plugin enabled at ${config.user_data_plugin_url}')
	}
	if config.sync_interval_seconds > 0 {
		idmesh.start_sync_worker(config.db_path, service.encryption_key, config.node_id,
			config.sync_interval_seconds)
		println('idmeshd: sync worker every ${config.sync_interval_seconds}s')
	}
	mut app := &idmesh.App{
		svc:        service
		started_at: time.unix_now()
	}
	addr := idmesh.parse_listen(config.listen) or {
		eprintln('idmeshd: ${err.msg()}')
		exit(1)
	}
	use_tls := config.tls_cert != '' && config.tls_key != ''
	scheme := if use_tls { 'https' } else { 'http' }
	println('idmeshd ${version}: ${config.node_id} listening on ${scheme}://${addr.host}:${addr.port}')
	ssl_config := if use_tls {
		mbedtls.SSLConnectConfig{
			cert:     config.tls_cert
			cert_key: config.tls_key
		}
	} else {
		mbedtls.SSLConnectConfig{}
	}
	veb.run_at[idmesh.App, idmesh.Context](mut app, veb.RunParams{
		family:     .ip
		host:       addr.host
		port:       addr.port
		ssl_config: ssl_config
	}) or {
		eprintln('idmeshd: ${err.msg()}')
		exit(1)
	}
}
