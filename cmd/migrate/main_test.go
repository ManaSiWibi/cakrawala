package main

import "testing"

func TestSQLStringLiteral(t *testing.T) {
	if got := sqlStringLiteral("a'b"); got != "'a''b'" {
		t.Fatalf("sqlStringLiteral() = %q", got)
	}
}

func TestMigrationFilesFindsForwardMigrations(t *testing.T) {
	dir, err := migrationsDir()
	if err != nil {
		t.Fatal(err)
	}
	names, err := migrationFiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"032_service_current_state.sql": false, "033_grabber_failure_sink.sql": false, "034_fix_timestamp_defaults.sql": false}
	for _, name := range names {
		if _, ok := want[name]; ok {
			want[name] = true
		}
	}
	for name, found := range want {
		if !found {
			t.Errorf("missing migration %s", name)
		}
	}
}
