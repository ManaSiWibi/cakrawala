package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

const (
	// Resolver rollups only change when a resolver or scanner run finishes, so a few minutes of staleness is invisible.
	resolverCacheTTL = 5 * time.Minute
	// The rebuild is detached from the request that triggered it so one client disconnecting cannot fail the others.
	cachedBuildTimeout = 30 * time.Second
)

type cachedBody struct {
	data    []byte
	expires time.Time
}

// cachedEndpoint serves a GET endpoint whose payload is expensive to compute. Fresh responses come from memory;
// when the entry has expired, concurrent callers (requests and Warm alike) share a single build.
type cachedEndpoint struct {
	name  string
	ttl   time.Duration
	build func(context.Context) (any, error)

	mu    sync.Mutex
	entry cachedBody
	group singleflight.Group
}

func cachedJSON(name string, ttl time.Duration, build func(context.Context) (any, error)) *cachedEndpoint {
	return &cachedEndpoint{name: name, ttl: ttl, build: build}
}

func (c *cachedEndpoint) fresh() ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.entry.data, time.Now().Before(c.entry.expires)
}

// load returns the cached body, or starts (or joins) the single shared build.
func (c *cachedEndpoint) load(ctx context.Context) ([]byte, error) {
	if data, ok := c.fresh(); ok {
		return data, nil
	}
	result := c.group.DoChan("build", func() (any, error) {
		buildCtx, cancel := context.WithTimeout(context.Background(), cachedBuildTimeout)
		defer cancel()
		value, err := c.build(buildCtx)
		if err != nil {
			return nil, err
		}
		data, err := json.Marshal(value)
		if err != nil {
			return nil, err
		}
		c.mu.Lock()
		c.entry = cachedBody{data: data, expires: time.Now().Add(c.ttl)}
		c.mu.Unlock()
		return data, nil
	})
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-result:
		if res.Err != nil {
			return nil, res.Err
		}
		return res.Val.([]byte), nil
	}
}

// Warm fills the cache so the first visitor after a restart is not the one who pays for the query.
func (c *cachedEndpoint) Warm(ctx context.Context) error {
	_, err := c.load(ctx)
	return err
}

func (c *cachedEndpoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	data, err := c.load(r.Context())
	if err != nil {
		if r.Context().Err() != nil {
			return // client went away; the shared build continues for everyone else
		}
		slog.Error(c.name + " failed")
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(data)
}

// warmCaches builds each endpoint in turn. Sequential on purpose: these are the heaviest queries we run,
// and running them together is what made them time out under load.
func warmCaches(ctx context.Context, endpoints ...*cachedEndpoint) {
	for _, endpoint := range endpoints {
		start := time.Now()
		if err := endpoint.Warm(ctx); err != nil {
			if errors.Is(err, context.Canceled) {
				return
			}
			slog.Error("cache warm-up failed", "endpoint", endpoint.name)
			continue
		}
		slog.Info("cache warmed", "endpoint", endpoint.name, "took", time.Since(start).Round(time.Millisecond).String())
	}
}
