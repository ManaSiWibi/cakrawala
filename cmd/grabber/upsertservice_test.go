package main

import (
	"context"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/cakrawala/internal/db"
)

// TestUpsertServiceReplacesOldProtocol confirms the basic (non-concurrent)
// behavior still holds after refactoring away from the single-statement CTE:
// a service row written with one protocol is replaced, not duplicated, when
// grabber later identifies a different protocol for the same host_id/port.
func TestUpsertServiceReplacesOldProtocol(t *testing.T) {
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		t.Skip("DATABASE_URL not set, skipping integration test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	dbPool, err := db.NewPool(ctx)
	if err != nil {
		t.Fatalf("failed to create pool: %v", err)
	}
	defer dbPool.Close()

	var hostID int64
	if err := dbPool.QueryRow(ctx,
		`INSERT INTO hosts (ip_address, last_seen) VALUES ('203.0.113.78', NOW())
		 ON CONFLICT (ip_address) DO UPDATE SET last_seen = NOW() RETURNING host_id`,
	).Scan(&hostID); err != nil {
		t.Fatalf("failed to seed host: %v", err)
	}
	const port = 9443
	defer func() {
		dbPool.Exec(ctx, `DELETE FROM services WHERE host_id = $1 AND port = $2`, hostID, port)
		dbPool.Exec(ctx, `DELETE FROM hosts WHERE host_id = $1`, hostID)
	}()

	if err := upsertService(ctx, dbPool, serviceUpsertItem{hostID: hostID, port: port, protocol: "tcp"}); err != nil {
		t.Fatalf("initial upsert failed: %v", err)
	}
	if err := upsertService(ctx, dbPool, serviceUpsertItem{hostID: hostID, port: port, protocol: "https", software: "nginx"}); err != nil {
		t.Fatalf("protocol-replacing upsert failed: %v", err)
	}

	rows, err := dbPool.Query(ctx, `SELECT protocol, software FROM services WHERE host_id = $1 AND port = $2`, hostID, port)
	if err != nil {
		t.Fatalf("query failed: %v", err)
	}
	defer rows.Close()

	type row struct {
		protocol string
		software *string
	}
	var got []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.protocol, &r.software); err != nil {
			t.Fatalf("scan failed: %v", err)
		}
		got = append(got, r)
	}

	if len(got) != 1 {
		t.Fatalf("expected exactly 1 row after protocol change, got %d: %+v", len(got), got)
	}
	if got[0].protocol != "https" {
		t.Fatalf("expected surviving row to have protocol 'https', got %q", got[0].protocol)
	}
	if got[0].software == nil || *got[0].software != "nginx" {
		t.Fatalf("expected surviving row to have software 'nginx', got %v", got[0].software)
	}
}

// TestUpsertServiceConcurrentProtocolsNoRace simulates two grabber "processes"
// racing to write different protocols for the same host_id/port. Before the
// pg_advisory_xact_lock fix, each transaction's DELETE could remove the row
// the other had just INSERTed, non-deterministically. This asserts exactly
// one row survives regardless of interleaving, and nothing errors/deadlocks.
func TestUpsertServiceConcurrentProtocolsNoRace(t *testing.T) {
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		t.Skip("DATABASE_URL not set, skipping integration test")
	}

	// vps-main is a remote host (~200ms RTT), and each upsertService call is
	// several sequential round trips (begin/lock/delete/insert/commit) that
	// all serialize through the same advisory lock in this test - budget
	// generously rather than racing real network latency.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	dbPool, err := db.NewPool(ctx)
	if err != nil {
		t.Fatalf("failed to create pool: %v", err)
	}
	defer dbPool.Close()

	var hostID int64
	if err := dbPool.QueryRow(ctx,
		`INSERT INTO hosts (ip_address, last_seen) VALUES ('203.0.113.77', NOW())
		 ON CONFLICT (ip_address) DO UPDATE SET last_seen = NOW() RETURNING host_id`,
	).Scan(&hostID); err != nil {
		t.Fatalf("failed to seed host: %v", err)
	}

	const port = 8443
	const iterations = 8

	var wg sync.WaitGroup
	errCh := make(chan error, iterations*2)
	for i := 0; i < iterations; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			errCh <- upsertService(ctx, dbPool, serviceUpsertItem{
				hostID: hostID, port: port, protocol: "tcp", software: "generic",
			})
		}()
		go func() {
			defer wg.Done()
			errCh <- upsertService(ctx, dbPool, serviceUpsertItem{
				hostID: hostID, port: port, protocol: "https", software: "nginx",
			})
		}()
	}
	wg.Wait()
	close(errCh)

	for err := range errCh {
		if err != nil {
			t.Fatalf("upsertService returned error under concurrency: %v", err)
		}
	}

	rows, err := dbPool.Query(ctx, `SELECT protocol FROM services WHERE host_id = $1 AND port = $2`, hostID, port)
	if err != nil {
		t.Fatalf("failed to query final state: %v", err)
	}
	defer rows.Close()

	var protocols []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			t.Fatalf("scan failed: %v", err)
		}
		protocols = append(protocols, p)
	}

	if len(protocols) != 1 {
		t.Fatalf("expected exactly 1 row for host_id=%d port=%d after concurrent upserts, got %d: %v", hostID, port, len(protocols), protocols)
	}
	if protocols[0] != "tcp" && protocols[0] != "https" {
		t.Fatalf("unexpected surviving protocol: %q", protocols[0])
	}

	// Cleanup
	dbPool.Exec(ctx, `DELETE FROM services WHERE host_id = $1 AND port = $2`, hostID, port)
	dbPool.Exec(ctx, `DELETE FROM hosts WHERE host_id = $1`, hostID)
}
