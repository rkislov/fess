package runtimebus

import (
	"context"
	"errors"
	"time"
)

// Admit counts accepted requests in (now-window, now]. Timestamps are
// monotonic nanoseconds relative to the client's start. Checking the limit,
// removing expired hits and reserving the next slot are one atomic operation.
// The expiry of the entire key is only for reclaiming idle state.
func (c *Client) Admit(ctx context.Context, key string, limit int, window time.Duration) (count int, retry time.Duration, err error) {
	if limit <= 0 || window <= 0 {
		return 0, 0, errors.New("invalid request limit or window")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return 0, 0, err
	}
	now := time.Now()
	tick := now.Sub(c.started).Nanoseconds()
	cutoff := tick - window.Nanoseconds()
	e := c.values[key]
	hits := e.hits
	for len(hits) > 0 && hits[0] <= cutoff {
		hits = hits[1:]
	}
	if len(hits) >= limit {
		// A configuration change may lower the limit below the current count.
		// Rejected requests do not reserve slots or extend the wait.
		e.hits = hits
		c.values[key] = e
		return len(hits) + 1, time.Duration(hits[len(hits)-limit] - cutoff), nil
	}
	if len(hits) == 0 {
		hits = nil
	}
	e.hits = append(hits, tick)
	e.expires = now.Add(window)
	c.values[key] = e
	return len(e.hits), 0, nil
}
