package main

import (
	"sync"
	"time"
)

type RateLimiter struct {
	mu       sync.Mutex
	requests []time.Time
}

var authRateLimiter = &RateLimiter{}

func (rl *RateLimiter) Allow() bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	cutoff := now.Add(-time.Second)

	// Remove requests older than one second.
	for len(rl.requests) > 0 &&
		!rl.requests[0].After(cutoff) {
		rl.requests = rl.requests[1:]
	}

	// Allow a maximum of 10 requests per second.
	if len(rl.requests) >= 10 {
		return false
	}

	rl.requests = append(rl.requests, now)

	return true
}
