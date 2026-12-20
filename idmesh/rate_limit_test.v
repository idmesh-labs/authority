module idmesh

fn test_rate_limiter() {
	mut limiter := RateLimiter{}
	assert limiter.allow('login:1.2.3.4', 3, 60)
	assert limiter.allow('login:1.2.3.4', 3, 60)
	assert limiter.allow('login:1.2.3.4', 3, 60)
	assert !limiter.allow('login:1.2.3.4', 3, 60)
	// Other keys are independent.
	assert limiter.allow('login:5.6.7.8', 3, 60)
	// A zero limit refuses everything.
	assert !limiter.allow('anything', 0, 60)
	limiter.reset()
	assert limiter.allow('login:1.2.3.4', 3, 60)
}
