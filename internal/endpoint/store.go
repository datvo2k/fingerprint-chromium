// Package endpoint keeps metadata, health and leases of WireGuard endpoints.
// It never sees private keys: those stay with browser-nethelper.
package endpoint

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/url"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite" // database driver

	"github.com/datvo2k/fingerprint-chromium/internal/procid"
)

// Lease failures callers need to tell apart.
var (
	ErrLeased   = errors.New("endpoint is in use")
	ErrKeyBusy  = errors.New("another endpoint with the same WireGuard key is in use")
	ErrDisabled = errors.New("endpoint is disabled")
	ErrNotFound = errors.New("endpoint not found")
	ErrNoneFree = errors.New("no suitable endpoint is available")
)

var cooldowns = []time.Duration{5 * time.Minute, 30 * time.Minute, 2 * time.Hour, 24 * time.Hour}

// pickPool is how many least recently used endpoints Pick chooses from.
const pickPool = 10

const schema = `
CREATE TABLE IF NOT EXISTS endpoints (
  id              TEXT PRIMARY KEY,
  label           TEXT NOT NULL,
  country         TEXT NOT NULL DEFAULT '',
  key_fingerprint TEXT NOT NULL,
  status          TEXT NOT NULL DEFAULT 'unknown'
                  CHECK (status IN ('unknown', 'healthy', 'cooldown', 'disabled')),
  last_exit_ip    TEXT NOT NULL DEFAULT '',
  last_ok_at      INTEGER NOT NULL DEFAULT 0,
  latency_ms      INTEGER NOT NULL DEFAULT 0,
  fail_count      INTEGER NOT NULL DEFAULT 0,
  cooldown_until  INTEGER NOT NULL DEFAULT 0,
  last_used_at    INTEGER NOT NULL DEFAULT 0,
  leased_by       TEXT NOT NULL DEFAULT '',
  lease_pid       INTEGER NOT NULL DEFAULT 0,
  lease_pid_start INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE INDEX IF NOT EXISTS endpoints_key ON endpoints (key_fingerprint);
PRAGMA user_version = 1;`

// Endpoint is one row of metadata.
type Endpoint struct {
	ID, Label, Country, KeyFingerprint, Status, LastExitIP string
	LatencyMS, FailCount                                   int64
	CooldownUntil                                          time.Time
	LeasedBy                                               string
}

// Lease is an endpoint held by a launcher process.
type Lease struct {
	EndpointID, Owner string
	Proc              procid.Proc
}

// Store is the SQLite-backed pool.
type Store struct {
	db  *sql.DB
	now func() time.Time
}

// Open opens or creates the database.
func Open(ctx context.Context, path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	// Write transactions take the lock up front, so a check followed by an
	// update inside one transaction is atomic across processes.
	dsn := (&url.URL{Scheme: "file", Path: path, RawQuery: "_txlock=immediate&_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)"}).String()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	var version int
	err = db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version)
	if err == nil && version > 1 {
		err = fmt.Errorf("database version %d is newer than this launcher", version)
	}
	if err == nil && version == 0 {
		_, err = db.ExecContext(ctx, schema)
	}
	if err != nil {
		return nil, errors.Join(fmt.Errorf("open %s: %w", path, err), db.Close())
	}
	return &Store{db: db, now: time.Now}, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Add registers an endpoint. It reports false if the ID was already known.
func (s *Store) Add(ctx context.Context, id, label, country, keyFP string) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO endpoints (id, label, country, key_fingerprint) VALUES (?, ?, ?, ?) ON CONFLICT (id) DO NOTHING`,
		id, label, country, keyFP)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

const columns = `id, label, country, key_fingerprint, status, last_exit_ip, latency_ms, fail_count, cooldown_until, leased_by`

func scan(row interface{ Scan(...any) error }) (Endpoint, error) {
	var e Endpoint
	var cooldown int64
	err := row.Scan(&e.ID, &e.Label, &e.Country, &e.KeyFingerprint, &e.Status, &e.LastExitIP,
		&e.LatencyMS, &e.FailCount, &cooldown, &e.LeasedBy)
	e.CooldownUntil = time.Unix(cooldown, 0)
	return e, err
}

// Get returns one endpoint.
func (s *Store) Get(ctx context.Context, id string) (Endpoint, error) {
	e, err := scan(s.db.QueryRowContext(ctx, `SELECT `+columns+` FROM endpoints WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return e, ErrNotFound
	}
	return e, err
}

// List returns endpoints, optionally filtered. An empty country means all.
func (s *Store) List(ctx context.Context, country string, healthyOnly bool) ([]Endpoint, error) {
	return s.query(ctx, `SELECT `+columns+` FROM endpoints
		WHERE (? = '' OR country = ?) AND (NOT ? OR status = 'healthy') ORDER BY country, label, id`,
		country, country, healthyOnly)
}

func (s *Store) query(ctx context.Context, q string, args ...any) ([]Endpoint, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var list []Endpoint
	for rows.Next() {
		e, err := scan(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, e)
	}
	return list, rows.Err()
}

// Disable takes an endpoint out of selection.
func (s *Store) Disable(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE endpoints SET status = 'disabled' WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return errors.Join(err, ErrNotFound)
	}
	return nil
}

// Lease gives owner exclusive use of an endpoint. A lease of a dead process
// still blocks: cleanup must remove its namespace first.
func (s *Store) Lease(ctx context.Context, id, owner string, proc procid.Proc, maxPerKey int) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	e, err := scan(tx.QueryRowContext(ctx, `SELECT `+columns+` FROM endpoints WHERE id = ?`, id))
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return ErrNotFound
	case err != nil:
		return err
	case e.Status == "disabled":
		return ErrDisabled
	case e.LeasedBy != "":
		return fmt.Errorf("%w by %s", ErrLeased, e.LeasedBy)
	}
	var busy int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM endpoints WHERE key_fingerprint = ? AND leased_by <> ''`,
		e.KeyFingerprint).Scan(&busy); err != nil {
		return err
	}
	if busy >= maxPerKey {
		return ErrKeyBusy
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE endpoints SET leased_by = ?, lease_pid = ?, lease_pid_start = ?, last_used_at = ? WHERE id = ?`,
		owner, proc.PID, int64(proc.Start), s.now().Unix(), id); err != nil {
		return err
	}
	return tx.Commit()
}

// Release returns a lease if owner still holds it.
func (s *Store) Release(ctx context.Context, id, owner string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE endpoints SET leased_by = '', lease_pid = 0, lease_pid_start = 0 WHERE id = ? AND leased_by = ?`, id, owner)
	return err
}

// Leases returns all current leases.
func (s *Store) Leases(ctx context.Context) ([]Lease, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, leased_by, lease_pid, lease_pid_start FROM endpoints WHERE leased_by <> ''`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var list []Lease
	for rows.Next() {
		var l Lease
		var start int64
		if err := rows.Scan(&l.EndpointID, &l.Owner, &l.Proc.PID, &start); err != nil {
			return nil, err
		}
		l.Proc.Start = uint64(start)
		list = append(list, l)
	}
	return list, rows.Err()
}

// RecordOK stores a successful check.
func (s *Store) RecordOK(ctx context.Context, id, exitIP string, latencyMS int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE endpoints SET
		status = CASE status WHEN 'disabled' THEN 'disabled' ELSE 'healthy' END,
		last_exit_ip = ?, latency_ms = ?, last_ok_at = ?, fail_count = 0, cooldown_until = 0 WHERE id = ?`,
		exitIP, latencyMS, s.now().Unix(), id)
	return err
}

// RecordFail stores a failed check and starts the next cooldown step.
func (s *Store) RecordFail(ctx context.Context, id string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var fails int
	if err := tx.QueryRowContext(ctx, `SELECT fail_count FROM endpoints WHERE id = ?`, id).Scan(&fails); err != nil {
		return err
	}
	until := s.now().Add(cooldowns[min(fails, len(cooldowns)-1)]).Unix()
	if _, err := tx.ExecContext(ctx, `UPDATE endpoints SET
		status = CASE status WHEN 'disabled' THEN 'disabled' ELSE 'cooldown' END,
		fail_count = fail_count + 1, cooldown_until = ? WHERE id = ?`, until, id); err != nil {
		return err
	}
	return tx.Commit()
}

// Pick chooses an endpoint for a new identity. bound holds the endpoint IDs that
// already belong to an identity; they are never reused, and endpoints sharing
// an exit IP with them are avoided while there is an alternative.
func (s *Store) Pick(ctx context.Context, country string, bound map[string]bool) (Endpoint, error) {
	all, err := s.query(ctx, `SELECT `+columns+` FROM endpoints ORDER BY last_used_at, id`)
	if err != nil {
		return Endpoint{}, err
	}
	usedIPs := map[string]bool{}
	for _, e := range all {
		if bound[e.ID] && e.LastExitIP != "" {
			usedIPs[e.LastExitIP] = true
		}
	}
	var fresh, sameIP []Endpoint
	for _, e := range all {
		if (country != "" && e.Country != country) || bound[e.ID] || e.LeasedBy != "" ||
			e.Status == "disabled" || s.now().Before(e.CooldownUntil) {
			continue
		}
		if usedIPs[e.LastExitIP] {
			sameIP = append(sameIP, e)
		} else {
			fresh = append(fresh, e)
		}
	}
	if len(fresh) == 0 {
		fresh = sameIP
	}
	if len(fresh) == 0 {
		return Endpoint{}, ErrNoneFree
	}
	return fresh[rand.IntN(min(len(fresh), pickPool))], nil
}
