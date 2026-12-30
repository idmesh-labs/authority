// Node configuration: TOML file plus IDMESH_* environment overrides.
module idmesh

import os
import toml

// Config is the runtime configuration of one authority.
//
// The TOML file uses flat keys (see config/example.toml). Environment
// variables override file values, which override the defaults.
pub struct Config {
pub mut:
	node_id                   string = 'idm:s1.corp'
	node_name                 string = 'idmesh authority'
	listen                    string = '127.0.0.1:8080'
	ws_listen                 string
	advertise_url             string
	data_dir                  string = './data'
	db_path                   string
	key_path                  string
	admin_token               string
	tls_cert                  string
	tls_key                   string
	session_ttl_seconds       i64    = 12 * 3600
	access_token_ttl_seconds  i64    = 600
	refresh_token_ttl_seconds i64    = 30 * 86400
	code_ttl_seconds          i64    = 60
	auth_request_ttl_seconds  i64    = 600
	magic_link_ttl_seconds    i64    = 600
	second_factor             string = 'totp'
	login_rate_limit          int    = 10
	magic_rate_limit          int    = 5
	smtp_host                 string
	smtp_port                 int = 587
	smtp_from                 string
	smtp_username             string
	smtp_password             string
	smtp_starttls             bool
	smtp_ssl                  bool
	notifiers                 string = 'console'
	webhook_url               string
	sms_endpoint              string
	sms_from                  string
	sms_api_key               string
	auth_plugin_url           string
	auth_plugin_secret        string
	user_data_plugin_url      string
	user_data_plugin_secret   string
	sync_interval_seconds     i64
	demo                      bool
}

// load_config reads a TOML file (when it exists), applies environment
// overrides and derives default paths.
pub fn load_config(path string) !Config {
	mut config := Config{}
	if os.exists(path) {
		text := os.read_file(path)!
		config = toml.decode[Config](text)!
	}
	defaults := Config{}
	config.node_id = env_or(config.node_id, 'IDMESH_NODE_ID')
	config.node_name = env_or(config.node_name, 'IDMESH_NODE_NAME')
	config.listen = env_or(config.listen, 'IDMESH_LISTEN')
	config.ws_listen = env_or(config.ws_listen, 'IDMESH_WS_LISTEN')
	config.advertise_url = env_or(config.advertise_url, 'IDMESH_ADVERTISE_URL')
	config.data_dir = env_or(config.data_dir, 'IDMESH_DATA_DIR')
	config.db_path = env_or(config.db_path, 'IDMESH_DB_PATH')
	config.key_path = env_or(config.key_path, 'IDMESH_KEY_PATH')
	config.admin_token = env_or(config.admin_token, 'IDMESH_ADMIN_TOKEN')
	config.tls_cert = env_or(config.tls_cert, 'IDMESH_TLS_CERT')
	config.tls_key = env_or(config.tls_key, 'IDMESH_TLS_KEY')
	config.smtp_host = env_or(config.smtp_host, 'IDMESH_SMTP_HOST')
	config.smtp_from = env_or(config.smtp_from, 'IDMESH_SMTP_FROM')
	config.smtp_username = env_or(config.smtp_username, 'IDMESH_SMTP_USERNAME')
	config.smtp_password = env_or(config.smtp_password, 'IDMESH_SMTP_PASSWORD')
	config.notifiers = env_or(config.notifiers, 'IDMESH_NOTIFIERS')
	config.webhook_url = env_or(config.webhook_url, 'IDMESH_WEBHOOK_URL')
	config.sms_endpoint = env_or(config.sms_endpoint, 'IDMESH_SMS_ENDPOINT')
	config.sms_from = env_or(config.sms_from, 'IDMESH_SMS_FROM')
	config.sms_api_key = env_or(config.sms_api_key, 'IDMESH_SMS_API_KEY')
	config.auth_plugin_url = env_or(config.auth_plugin_url, 'IDMESH_AUTH_PLUGIN_URL')
	config.auth_plugin_secret = env_or(config.auth_plugin_secret, 'IDMESH_AUTH_PLUGIN_SECRET')
	config.user_data_plugin_url = env_or(config.user_data_plugin_url, 'IDMESH_USER_DATA_PLUGIN_URL')
	config.user_data_plugin_secret = env_or(config.user_data_plugin_secret, 'IDMESH_USER_DATA_PLUGIN_SECRET')
	sync_env := os.getenv('IDMESH_SYNC_INTERVAL_SECONDS')
	if sync_env != '' {
		config.sync_interval_seconds = sync_env.i64()
	}
	if config.session_ttl_seconds == 0 {
		config.session_ttl_seconds = defaults.session_ttl_seconds
	}
	if config.access_token_ttl_seconds == 0 {
		config.access_token_ttl_seconds = defaults.access_token_ttl_seconds
	}
	if config.refresh_token_ttl_seconds == 0 {
		config.refresh_token_ttl_seconds = defaults.refresh_token_ttl_seconds
	}
	if config.code_ttl_seconds == 0 {
		config.code_ttl_seconds = defaults.code_ttl_seconds
	}
	if config.auth_request_ttl_seconds == 0 {
		config.auth_request_ttl_seconds = defaults.auth_request_ttl_seconds
	}
	if os.getenv('IDMESH_DEMO') in ['1', 'true'] {
		config.demo = true
	}
	if config.db_path == '' {
		config.db_path = os.join_path(config.data_dir, 'idmesh.db')
	}
	if config.key_path == '' {
		config.key_path = os.join_path(config.data_dir, 'node.key')
	}
	return config
}

// ListenAddr is a parsed host:port.
pub struct ListenAddr {
pub:
	host string
	port int
}

// parse_listen splits `host:port` (IPv6 is not supported yet).
pub fn parse_listen(value string) !ListenAddr {
	index := value.last_index(':') or { -1 }
	if index <= 0 {
		return error('idmesh: listen must be host:port, got "${value}"')
	}
	host := value[..index]
	port := value[index + 1..].int()
	if port <= 0 || port > 65535 {
		return error('idmesh: invalid port in "${value}"')
	}
	return ListenAddr{
		host: host
		port: port
	}
}

// flag_value returns the argument after a flag, if present.
pub fn flag_value(args []string, name string) ?string {
	for i, arg in args {
		if arg == name && i + 1 < args.len {
			return args[i + 1]
		}
	}
	return none
}

fn env_or(fallback string, name string) string {
	value := os.getenv(name)
	if value == '' {
		return fallback
	}
	return value
}
