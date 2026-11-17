// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"sync"
	"time"
)

// per-ip token bucket for the unauthenticated /v1/recover endpoint: the
// shortuuid namespace is only 60 bits, so lookups must not be enumerable at
// network speed. authenticated endpoints don't need this — signatures gate
// them already.
type ratelimiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
	burst   float64
	rate    float64 // tokens per second
}

type bucket struct {
	tokens float64
	last   time.Time
}

func newratelimiter(burst, persec float64) *ratelimiter {
	return &ratelimiter{buckets: map[string]*bucket{}, burst: burst, rate: persec}
}

func (rl *ratelimiter) allow(key string) bool { return rl.allown(key, 1) }

// allown spends n tokens at once, or none: a request that needs more than the
// bucket holds is refused whole rather than half-served. n past the burst can
// never pass, so a caller that charges per item must cap its items at burst.
func (rl *ratelimiter) allown(key string, n int) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := time.Now()
	b, ok := rl.buckets[key]
	if !ok {
		// opportunistic gc so the map can't grow without bound: buckets that
		// have fully refilled carry no state worth keeping
		if len(rl.buckets) >= 10000 {
			for k, old := range rl.buckets {
				if now.Sub(old.last).Seconds()*rl.rate >= rl.burst {
					delete(rl.buckets, k)
				}
			}
		}
		b = &bucket{tokens: rl.burst, last: now}
		rl.buckets[key] = b
	}
	b.tokens = min(rl.burst, b.tokens+now.Sub(b.last).Seconds()*rl.rate)
	b.last = now
	if b.tokens < float64(n) {
		return false
	}
	b.tokens -= float64(n)
	return true
}
