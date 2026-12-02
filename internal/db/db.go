// Package db opens the SQLite database and applies migrations.
package db

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"

	_ "modernc.org/sqlite"
)

var migrations = []string{
	`CREATE TABLE rules (
		id            TEXT PRIMARY KEY,
		description   TEXT NOT NULL DEFAULT '',
		effect        TEXT NOT NULL,
		subject_kind  TEXT NOT NULL,
		subject_value TEXT NOT NULL DEFAULT '',
		namespace     TEXT NOT NULL,
		job_pattern   TEXT NOT NULL,
		capabilities  TEXT NOT NULL,
		enabled       INTEGER NOT NULL DEFAULT 1,
		created_at    TEXT NOT NULL,
		updated_at    TEXT NOT NULL,
		created_by    TEXT NOT NULL DEFAULT '',
		updated_by    TEXT NOT NULL DEFAULT ''
	);
	CREATE TABLE audit (
		id         INTEGER PRIMARY KEY AUTOINCREMENT,
		ts         TEXT NOT NULL,
		kind       TEXT NOT NULL,
		accessor   TEXT NOT NULL DEFAULT '',
		token_name TEXT NOT NULL DEFAULT '',
		policies   TEXT NOT NULL DEFAULT '',
		method     TEXT NOT NULL DEFAULT '',
		path       TEXT NOT NULL DEFAULT '',
		namespace  TEXT NOT NULL DEFAULT '',
		job        TEXT NOT NULL DEFAULT '',
		capability TEXT NOT NULL DEFAULT '',
		decision   TEXT NOT NULL,
		rule_id    TEXT NOT NULL DEFAULT '',
		reason     TEXT NOT NULL DEFAULT '',
		remote     TEXT NOT NULL DEFAULT ''
	);
	CREATE INDEX audit_ts ON audit(ts);
	CREATE INDEX audit_decision ON audit(decision);`,
}

// Open opens (creating if needed) the database under dir and migrates it.
func Open(dir string) (*sql.DB, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	dsn := "file:" + filepath.Join(dir, "andy.db") + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)"
	d, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	d.SetMaxOpenConns(1)
	if err := migrate(d); err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

func migrate(d *sql.DB) error {
	if _, err := d.Exec(`CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)`); err != nil {
		return err
	}
	var v int
	err := d.QueryRow(`SELECT COALESCE(MAX(version), 0) FROM schema_version`).Scan(&v)
	if err != nil {
		return err
	}
	for i := v; i < len(migrations); i++ {
		tx, err := d.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(migrations[i]); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %d: %w", i+1, err)
		}
		if _, err := tx.Exec(`INSERT INTO schema_version(version) VALUES (?)`, i+1); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}
