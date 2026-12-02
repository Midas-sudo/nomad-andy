// Package audit records proxy decisions and admin actions.
package audit

import (
	"context"
	"database/sql"
	"log/slog"
	"strings"
	"sync/atomic"
	"time"
)

// Entry is one audit record.
type Entry struct {
	ID         int64     `json:"id"`
	Time       time.Time `json:"time"`
	Kind       string    `json:"kind"` // "proxy" or "admin"
	Accessor   string    `json:"accessor"`
	TokenName  string    `json:"tokenName"`
	Policies   string    `json:"policies"`
	Method     string    `json:"method"`
	Path       string    `json:"path"`
	Namespace  string    `json:"namespace"`
	Job        string    `json:"job"`
	Capability string    `json:"capability"`
	Decision   string    `json:"decision"` // "allow" or "deny"
	RuleID     string    `json:"ruleId"`
	Reason     string    `json:"reason"`
	Remote     string    `json:"remote"`
}

// Logger writes entries asynchronously.
type Logger struct {
	db      *sql.DB
	ch      chan Entry
	retain  int
	dropped atomic.Uint64
	done    chan struct{}
}

// New starts a Logger; call Close to flush it.
func New(db *sql.DB, retain int) *Logger {
	l := &Logger{db: db, ch: make(chan Entry, 4096), retain: retain, done: make(chan struct{})}
	go l.run()
	return l
}

// Log queues an entry. It never blocks: when the queue is full the entry is
// dropped and counted.
func (l *Logger) Log(e Entry) {
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	select {
	case l.ch <- e:
	default:
		l.dropped.Add(1)
	}
}

// Dropped is the number of entries lost to a full queue.
func (l *Logger) Dropped() uint64 { return l.dropped.Load() }

// Close flushes pending entries.
func (l *Logger) Close() {
	close(l.ch)
	<-l.done
}

func (l *Logger) run() {
	defer close(l.done)
	prune := time.NewTicker(5 * time.Minute)
	defer prune.Stop()
	batch := make([]Entry, 0, 64)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		if err := l.insert(batch); err != nil {
			slog.Error("audit write failed", "err", err)
		}
		batch = batch[:0]
	}
	flushTick := time.NewTicker(500 * time.Millisecond)
	defer flushTick.Stop()
	for {
		select {
		case e, ok := <-l.ch:
			if !ok {
				flush()
				return
			}
			batch = append(batch, e)
			if len(batch) >= 64 {
				flush()
			}
		case <-flushTick.C:
			flush()
		case <-prune.C:
			l.prune()
		}
	}
}

func (l *Logger) insert(batch []Entry) error {
	tx, err := l.db.Begin()
	if err != nil {
		return err
	}
	stmt, err := tx.Prepare(`INSERT INTO audit (ts, kind, accessor, token_name, policies, method, path, namespace, job, capability, decision, rule_id, reason, remote)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		tx.Rollback()
		return err
	}
	defer stmt.Close()
	for _, e := range batch {
		if _, err := stmt.Exec(e.Time.UTC().Format(time.RFC3339Nano), e.Kind, e.Accessor, e.TokenName, e.Policies, e.Method, e.Path,
			e.Namespace, e.Job, e.Capability, e.Decision, e.RuleID, e.Reason, e.Remote); err != nil {
			tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

func (l *Logger) prune() {
	_, err := l.db.Exec(`DELETE FROM audit WHERE id <= (SELECT COALESCE(MAX(id),0) FROM audit) - ?`, l.retain)
	if err != nil {
		slog.Error("audit prune failed", "err", err)
	}
}

// Query filters audit entries.
type Query struct {
	Decision string
	Kind     string
	// Capabilities restricts results to these request types. The special value
	// OtherCapability matches entries without a job-level capability (admin
	// actions, namespace lookups, token self, unsupported endpoints).
	Capabilities []string
	Text         string
	Before       int64
	Limit        int
}

// OtherCapability selects entries that carry no job-level capability.
const OtherCapability = "other"

// List returns entries newest first.
func (l *Logger) List(ctx context.Context, q Query) ([]Entry, error) {
	if q.Limit <= 0 || q.Limit > 500 {
		q.Limit = 100
	}
	var where []string
	var args []any
	if q.Decision != "" {
		where = append(where, "decision = ?")
		args = append(args, q.Decision)
	}
	if q.Kind != "" {
		where = append(where, "kind = ?")
		args = append(args, q.Kind)
	}
	if len(q.Capabilities) > 0 {
		var marks []string
		var caps []any
		other := false
		for _, c := range q.Capabilities {
			if c == OtherCapability {
				other = true
				continue
			}
			marks = append(marks, "?")
			caps = append(caps, c)
		}
		var ors []string
		if len(marks) > 0 {
			ors = append(ors, "capability IN ("+strings.Join(marks, ",")+")")
			args = append(args, caps...)
		}
		if other {
			ors = append(ors, "capability IN ('', 'any')")
		}
		if len(ors) > 0 {
			where = append(where, "("+strings.Join(ors, " OR ")+")")
		}
	}
	if q.Before > 0 {
		where = append(where, "id < ?")
		args = append(args, q.Before)
	}
	if t := strings.TrimSpace(q.Text); t != "" {
		like := "%" + strings.NewReplacer("%", "\\%", "_", "\\_").Replace(t) + "%"
		where = append(where, `(accessor LIKE ? ESCAPE '\' OR token_name LIKE ? ESCAPE '\' OR policies LIKE ? ESCAPE '\' OR path LIKE ? ESCAPE '\' OR job LIKE ? ESCAPE '\' OR namespace LIKE ? ESCAPE '\' OR reason LIKE ? ESCAPE '\')`)
		for i := 0; i < 7; i++ {
			args = append(args, like)
		}
	}
	sqlq := `SELECT id, ts, kind, accessor, token_name, policies, method, path, namespace, job, capability, decision, rule_id, reason, remote FROM audit`
	if len(where) > 0 {
		sqlq += " WHERE " + strings.Join(where, " AND ")
	}
	sqlq += " ORDER BY id DESC LIMIT ?"
	args = append(args, q.Limit)
	rows, err := l.db.QueryContext(ctx, sqlq, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Entry{}
	for rows.Next() {
		var e Entry
		var ts string
		if err := rows.Scan(&e.ID, &ts, &e.Kind, &e.Accessor, &e.TokenName, &e.Policies, &e.Method, &e.Path, &e.Namespace,
			&e.Job, &e.Capability, &e.Decision, &e.RuleID, &e.Reason, &e.Remote); err != nil {
			return nil, err
		}
		e.Time, _ = time.Parse(time.RFC3339Nano, ts)
		out = append(out, e)
	}
	return out, rows.Err()
}
