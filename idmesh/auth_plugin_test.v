module idmesh

struct CapturingPluginTransport {
	captured chan string
	response AuthPluginResponse
}

fn (t CapturingPluginTransport) post(_url string, _headers map[string]string, body string) !AuthPluginResponse {
	t.captured <- body
	return t.response
}

fn test_http_auth_plugin_accepts() ! {
	captured := chan string{cap: 1}
	method := HttpAuthMethod{
		url:           'http://plugin.local/verify'
		shared_secret: 's3cret'
		transport:     CapturingPluginTransport{
			captured: captured
			response: AuthPluginResponse{
				status: 200
				body:   '{"ok":true,"amr":["http"]}'
			}
		}
	}
	assert method.name() == 'http'
	result := method.verify(AuthContext{
		user:     User{
			fqid: 'alice@idm:s1.corp'
		}
		response: AuthResponse{
			code: '123456'
		}
	})!
	assert result.ok
	assert result.amr == ['http']
	body := <-captured
	assert body.contains('"fqid":"alice@idm:s1.corp"')
	assert body.contains('"code":"123456"')
}

fn test_http_auth_plugin_rejects() ! {
	captured := chan string{cap: 1}
	method := HttpAuthMethod{
		url:       'http://plugin.local/verify'
		transport: CapturingPluginTransport{
			captured: captured
			response: AuthPluginResponse{
				status: 200
				body:   '{"ok":false}'
			}
		}
	}
	result := method.verify(AuthContext{
		user:     User{
			fqid: 'alice@idm:s1.corp'
		}
		response: AuthResponse{
			code: 'wrong'
		}
	})!
	assert !result.ok
}

fn test_http_auth_plugin_http_error() ! {
	captured := chan string{cap: 1}
	method := HttpAuthMethod{
		url:       'http://plugin.local/verify'
		transport: CapturingPluginTransport{
			captured: captured
			response: AuthPluginResponse{
				status: 503
				body:   'unavailable'
			}
		}
	}
	method.verify(AuthContext{
		user:     User{
			fqid: 'alice@idm:s1.corp'
		}
		response: AuthResponse{
			code: '123456'
		}
	}) or {
		assert err.msg().contains('503')
		return
	}
	assert false
}
