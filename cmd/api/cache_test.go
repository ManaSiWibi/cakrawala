package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func serve(h http.Handler, method string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, "/x", nil))
	return rec
}

func TestCachedJSONSharesOneBuildAcrossConcurrentCallers(t *testing.T) {
	var builds atomic.Int32
	release := make(chan struct{})
	h := cachedJSON("test", time.Minute, func(context.Context) (any, error) {
		builds.Add(1)
		<-release
		return map[string]int{"n": 1}, nil
	})

	const callers = 8
	codes := make(chan int, callers)
	var started sync.WaitGroup
	started.Add(callers)
	for range callers {
		go func() {
			started.Done()
			codes <- serve(h, http.MethodGet).Code
		}()
	}
	started.Wait()
	time.Sleep(50 * time.Millisecond) // let every caller reach the shared build
	close(release)
	for range callers {
		if code := <-codes; code != http.StatusOK {
			t.Fatalf("status = %d, want 200", code)
		}
	}
	if got := builds.Load(); got != 1 {
		t.Fatalf("builds = %d, want 1 shared build", got)
	}
}

func TestCachedJSONServesFreshEntryWithoutRebuilding(t *testing.T) {
	var builds atomic.Int32
	h := cachedJSON("test", time.Minute, func(context.Context) (any, error) {
		builds.Add(1)
		return map[string]int{"n": 1}, nil
	})
	first, second := serve(h, http.MethodGet), serve(h, http.MethodGet)
	if builds.Load() != 1 {
		t.Fatalf("builds = %d, want 1", builds.Load())
	}
	if first.Body.String() != second.Body.String() {
		t.Fatalf("cached body differs: %q vs %q", first.Body.String(), second.Body.String())
	}
}

func TestCachedJSONRebuildsAfterExpiry(t *testing.T) {
	var builds atomic.Int32
	h := cachedJSON("test", time.Nanosecond, func(context.Context) (any, error) {
		return map[string]int32{"n": builds.Add(1)}, nil
	})
	serve(h, http.MethodGet)
	time.Sleep(time.Millisecond)
	if body := serve(h, http.MethodGet).Body.String(); body != `{"n":2}` {
		t.Fatalf("body = %s, want a rebuilt {\"n\":2}", body)
	}
}

func TestCachedJSONDoesNotCacheFailures(t *testing.T) {
	var builds atomic.Int32
	h := cachedJSON("test", time.Minute, func(context.Context) (any, error) {
		if builds.Add(1) == 1 {
			return nil, errors.New("boom")
		}
		return map[string]int{"n": 1}, nil
	})
	rec := serve(h, http.MethodGet)
	if rec.Code != http.StatusInternalServerError || rec.Body.String() == "" || rec.Body.String() == "boom" {
		t.Fatalf("failure response = %d %q, want 500 without the internal error text", rec.Code, rec.Body.String())
	}
	if rec := serve(h, http.MethodGet); rec.Code != http.StatusOK {
		t.Fatalf("retry status = %d, want 200 (failure must not be cached)", rec.Code)
	}
}

func TestCachedJSONWarmFillsCacheForLaterRequests(t *testing.T) {
	var builds atomic.Int32
	c := cachedJSON("test", time.Minute, func(context.Context) (any, error) {
		builds.Add(1)
		return map[string]int{"n": 1}, nil
	})
	if err := c.Warm(context.Background()); err != nil {
		t.Fatalf("Warm: %v", err)
	}
	if rec := serve(c, http.MethodGet); rec.Code != http.StatusOK || rec.Body.String() != `{"n":1}` {
		t.Fatalf("request after warm = %d %q, want 200 {\"n\":1}", rec.Code, rec.Body.String())
	}
	if builds.Load() != 1 {
		t.Fatalf("builds = %d, want 1 (the request must reuse the warmed entry)", builds.Load())
	}
}

func TestCachedJSONRequestDuringWarmJoinsTheBuild(t *testing.T) {
	var builds atomic.Int32
	release := make(chan struct{})
	c := cachedJSON("test", time.Minute, func(context.Context) (any, error) {
		builds.Add(1)
		<-release
		return map[string]int{"n": 1}, nil
	})
	warmed := make(chan error, 1)
	go func() { warmed <- c.Warm(context.Background()) }()
	for builds.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	served := make(chan int, 1)
	go func() { served <- serve(c, http.MethodGet).Code }()
	time.Sleep(20 * time.Millisecond)
	close(release)
	if err := <-warmed; err != nil {
		t.Fatalf("Warm: %v", err)
	}
	if code := <-served; code != http.StatusOK {
		t.Fatalf("status = %d, want 200", code)
	}
	if builds.Load() != 1 {
		t.Fatalf("builds = %d, want 1 shared between warm-up and request", builds.Load())
	}
}

func TestCachedJSONWarmStopsWhenContextCancelled(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	c := cachedJSON("test", time.Minute, func(context.Context) (any, error) {
		<-release
		return nil, nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c.Warm(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Warm error = %v, want context.Canceled", err)
	}
}

func TestCachedJSONRejectsNonGet(t *testing.T) {
	h := cachedJSON("test", time.Minute, func(context.Context) (any, error) { return nil, nil })
	if code := serve(h, http.MethodPost).Code; code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status = %d, want 405", code)
	}
}
