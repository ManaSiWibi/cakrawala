package db

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestEnvIntDefault(t *testing.T) {
	if got := envInt("CAKRAWALA_TEST_UNSET_VAR", 42); got != 42 {
		t.Errorf("envInt(unset) = %d, want 42", got)
	}
}

func TestEnvIntValid(t *testing.T) {
	t.Setenv("CAKRAWALA_TEST_VAR", "17")
	if got := envInt("CAKRAWALA_TEST_VAR", 42); got != 17 {
		t.Errorf("envInt(valid) = %d, want 17", got)
	}
}

func TestEnvIntInvalidFallsBackToDefault(t *testing.T) {
	t.Setenv("CAKRAWALA_TEST_VAR", "not-a-number")
	if got := envInt("CAKRAWALA_TEST_VAR", 42); got != 42 {
		t.Errorf("envInt(invalid) = %d, want default 42", got)
	}
}

func TestEnvIntNonPositiveFallsBackToDefault(t *testing.T) {
	t.Setenv("CAKRAWALA_TEST_VAR", "0")
	if got := envInt("CAKRAWALA_TEST_VAR", 42); got != 42 {
		t.Errorf("envInt(0) = %d, want default 42", got)
	}

	t.Setenv("CAKRAWALA_TEST_VAR", "-5")
	if got := envInt("CAKRAWALA_TEST_VAR", 42); got != 42 {
		t.Errorf("envInt(-5) = %d, want default 42", got)
	}
}

func TestEnvDuration(t *testing.T) {
	const fallback = 7 * time.Second
	if got := envDuration("CAKRAWALA_TEST_DURATION", fallback); got != fallback {
		t.Fatalf("envDuration(unset) = %s, want %s", got, fallback)
	}
	t.Setenv("CAKRAWALA_TEST_DURATION", "2s")
	if got := envDuration("CAKRAWALA_TEST_DURATION", fallback); got != 2*time.Second {
		t.Errorf("envDuration(duration) = %s, want 2s", got)
	}
	t.Setenv("CAKRAWALA_TEST_DURATION", "1500")
	if got := envDuration("CAKRAWALA_TEST_DURATION", fallback); got != 1500*time.Millisecond {
		t.Errorf("envDuration(milliseconds) = %s, want 1.5s", got)
	}
	t.Setenv("CAKRAWALA_TEST_DURATION", "-1s")
	if got := envDuration("CAKRAWALA_TEST_DURATION", fallback); got != fallback {
		t.Errorf("envDuration(invalid) = %s, want %s", got, fallback)
	}
}

func TestConfigurePoolConfigDefaultsAndBounds(t *testing.T) {
	config, err := pgxpool.ParseConfig("postgres://localhost/cakrawala")
	if err != nil {
		t.Fatal(err)
	}
	configurePoolConfig(config)
	if config.MaxConns != defaultMaxConns || config.MinConns != defaultMinConns {
		t.Errorf("pool bounds = (%d,%d), want (%d,%d)", config.MinConns, config.MaxConns, defaultMinConns, defaultMaxConns)
	}
	if got := config.ConnConfig.RuntimeParams["application_name"]; got != defaultApplicationName {
		t.Errorf("application_name = %q, want %q", got, defaultApplicationName)
	}

	t.Setenv("DB_MAX_CONNS", "3")
	t.Setenv("DB_MIN_CONNS", "9")
	t.Setenv("DB_APPLICATION_NAME", "resolver-test")
	t.Setenv("DB_STATEMENT_TIMEOUT", "4s")
	t.Setenv("DB_LOCK_TIMEOUT", "250")
	config, err = pgxpool.ParseConfig("postgres://localhost/cakrawala")
	if err != nil {
		t.Fatal(err)
	}
	configurePoolConfig(config)
	if config.MaxConns != 3 || config.MinConns != 3 {
		t.Errorf("bounded pool = (%d,%d), want (3,3)", config.MinConns, config.MaxConns)
	}
	if config.ConnConfig.RuntimeParams["application_name"] != "resolver-test" {
		t.Errorf("application_name override not applied")
	}
	if config.ConnConfig.RuntimeParams["statement_timeout"] != "4000" {
		t.Errorf("statement_timeout = %q, want 4000", config.ConnConfig.RuntimeParams["statement_timeout"])
	}
	if config.ConnConfig.RuntimeParams["lock_timeout"] != "250" {
		t.Errorf("lock_timeout = %q, want 250", config.ConnConfig.RuntimeParams["lock_timeout"])
	}
}
