module idmesh

import os

fn test_config_defaults() ! {
	path := os.join_path(os.temp_dir(), 'idmesh_missing_${os.getpid()}.toml')
	os.rm(path) or {}
	config := load_config(path)!
	assert config.node_id == 'idm:s1.corp'
	assert config.listen == '127.0.0.1:8080'
	assert config.session_ttl_seconds == 12 * 3600
	assert config.db_path.ends_with('idmesh.db')
	assert config.key_path.ends_with('node.key')
}

fn test_config_file_and_derived_paths() ! {
	path := os.join_path(os.temp_dir(), 'idmesh_config_${os.getpid()}.toml')
	os.write_file(path, 'node_id = "idm:s9.corp"\nlisten = "0.0.0.0:9000"\ndata_dir = "/tmp/idmesh9"\nsession_ttl_seconds = 60\n')!
	config := load_config(path)!
	assert config.node_id == 'idm:s9.corp'
	assert config.listen == '0.0.0.0:9000'
	assert config.session_ttl_seconds == 60
	assert config.access_token_ttl_seconds == 600
	assert config.db_path == os.join_path('/tmp/idmesh9', 'idmesh.db')
	os.rm(path)!
}
