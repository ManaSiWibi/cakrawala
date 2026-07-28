package db

import "testing"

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
