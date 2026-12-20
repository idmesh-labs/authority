// In-memory fixed-window rate limiting. One authority process, no shared
// counters: enough for a single node, replaceable behind the same API later.
module idmesh

import time

struct RateWindow {
mut:
	count    int
	reset_at i64
}

// RateLimiter counts requests per key in fixed windows.
pub struct RateLimiter {
mut:
	windows map[string]RateWindow
}

// allow records a request and reports whether it is within the limit.
pub fn (mut r RateLimiter) allow(key string, limit int, window_seconds i64) bool {
	if limit <= 0 {
		return false
	}
	now := time.unix_now()
	mut window := r.windows[key] or {
		RateWindow{
			reset_at: now + window_seconds
		}
	}
	if now >= window.reset_at {
		window = RateWindow{
			reset_at: now + window_seconds
		}
	}
	if window.count >= limit {
		r.windows[key] = window
		return false
	}
	window.count++
	r.windows[key] = window
	return true
}

// reset clears all windows (tests, config reload).
pub fn (mut r RateLimiter) reset() {
	r.windows = map[string]RateWindow{}
}
