package rules

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"
)

// ErrNotFound is returned when a rule does not exist.
var ErrNotFound = errors.New("rule not found")

// Store persists rules in SQLite and keeps an Engine in sync.
type Store struct {
	db     *sql.DB
	engine *Engine
}

// NewStore creates a store and loads the current rules into the engine.
func NewStore(db *sql.DB, engine *Engine) (*Store, error) {
	s := &Store{db: db, engine: engine}
	return s, s.reload()
}

func newID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return "rule_" + hex.EncodeToString(b)
}

const ruleCols = `id, description, effect, subject_kind, subject_value, namespace, job_pattern, capabilities, enabled, created_at, updated_at, created_by, updated_by`

func scan(sc interface{ Scan(...any) error }) (Rule, error) {
	var r Rule
	var caps, created, updated string
	var enabled int
	if err := sc.Scan(&r.ID, &r.Description, &r.Effect, &r.SubjectKind, &r.SubjectValue, &r.Namespace,
		&r.JobPattern, &caps, &enabled, &created, &updated, &r.CreatedBy, &r.UpdatedBy); err != nil {
		return r, err
	}
	r.Enabled = enabled != 0
	_ = json.Unmarshal([]byte(caps), &r.Capabilities)
	r.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	r.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
	return r, nil
}

// List returns all rules ordered by creation time.
func (s *Store) List() ([]Rule, error) {
	rows, err := s.db.Query(`SELECT ` + ruleCols + ` FROM rules ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Rule{}
	for rows.Next() {
		r, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Get returns one rule.
func (s *Store) Get(id string) (Rule, error) {
	r, err := scan(s.db.QueryRow(`SELECT `+ruleCols+` FROM rules WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	return r, err
}

func (s *Store) reload() error {
	rs, err := s.List()
	if err != nil {
		return err
	}
	s.engine.Set(rs)
	return nil
}

// Create validates and inserts a new rule.
func (s *Store) Create(r Rule, by string) (Rule, error) {
	r.Normalize()
	if err := r.Validate(); err != nil {
		return r, err
	}
	now := time.Now().UTC()
	r.ID = newID()
	r.CreatedAt, r.UpdatedAt = now, now
	r.CreatedBy, r.UpdatedBy = by, by
	caps, _ := json.Marshal(r.Capabilities)
	_, err := s.db.Exec(`INSERT INTO rules (`+ruleCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		r.ID, r.Description, r.Effect, r.SubjectKind, r.SubjectValue, r.Namespace, r.JobPattern, string(caps),
		b2i(r.Enabled), now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano), by, by)
	if err != nil {
		return r, err
	}
	return r, s.reload()
}

// Update validates and replaces an existing rule.
func (s *Store) Update(id string, r Rule, by string) (Rule, error) {
	old, err := s.Get(id)
	if err != nil {
		return r, err
	}
	r.Normalize()
	if err := r.Validate(); err != nil {
		return r, err
	}
	r.ID = id
	r.CreatedAt, r.CreatedBy = old.CreatedAt, old.CreatedBy
	r.UpdatedAt, r.UpdatedBy = time.Now().UTC(), by
	caps, _ := json.Marshal(r.Capabilities)
	_, err = s.db.Exec(`UPDATE rules SET description=?, effect=?, subject_kind=?, subject_value=?, namespace=?, job_pattern=?,
		capabilities=?, enabled=?, updated_at=?, updated_by=? WHERE id=?`,
		r.Description, r.Effect, r.SubjectKind, r.SubjectValue, r.Namespace, r.JobPattern, string(caps),
		b2i(r.Enabled), r.UpdatedAt.Format(time.RFC3339Nano), by, id)
	if err != nil {
		return r, err
	}
	return r, s.reload()
}

// Delete removes a rule.
func (s *Store) Delete(id string) error {
	res, err := s.db.Exec(`DELETE FROM rules WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return s.reload()
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}
