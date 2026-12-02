package admin

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"strings"
	"sync"
	"time"

	"github.com/nomad-andy/nomad-andy/internal/rules"
)

const cookieName = "andy_session"

// Session is a signed-in administrator. The Nomad token stays on the server.
type Session struct {
	ID            string
	Token         string
	Identity      rules.Identity
	CSRF          string
	Expires       time.Time
	LastValidated time.Time
}

// Sessions is an in-memory session store.
type Sessions struct {
	mu     sync.Mutex
	m      map[string]*Session
	secret []byte
	ttl    time.Duration
}

// NewSessions creates a store signing cookies with secret.
func NewSessions(secret string, ttl time.Duration) *Sessions {
	return &Sessions{m: map[string]*Session{}, secret: []byte(secret), ttl: ttl}
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func (s *Sessions) sign(id string) string {
	mac := hmac.New(sha256.New, s.secret)
	mac.Write([]byte(id))
	return hex.EncodeToString(mac.Sum(nil))
}

// Create registers a new session and returns the cookie value.
func (s *Sessions) Create(token string, id rules.Identity) (*Session, string) {
	now := time.Now()
	sess := &Session{
		ID: randHex(32), Token: token, Identity: id, CSRF: randHex(24),
		Expires: now.Add(s.ttl), LastValidated: now,
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// opportunistic cleanup
	for k, v := range s.m {
		if now.After(v.Expires) {
			delete(s.m, k)
		}
	}
	s.m[sess.ID] = sess
	return sess, sess.ID + "." + s.sign(sess.ID)
}

// Lookup resolves a cookie value to a live session.
func (s *Sessions) Lookup(cookie string) (*Session, bool) {
	id, sig, ok := strings.Cut(cookie, ".")
	if !ok || subtle.ConstantTimeCompare([]byte(sig), []byte(s.sign(id))) != 1 {
		return nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.m[id]
	if !ok || time.Now().After(sess.Expires) {
		delete(s.m, id)
		return nil, false
	}
	return sess, true
}

// Touch records a successful revalidation.
func (s *Sessions) Touch(sess *Session, id rules.Identity) {
	s.mu.Lock()
	sess.LastValidated = time.Now()
	sess.Identity = id
	s.mu.Unlock()
}

// Delete removes a session.
func (s *Sessions) Delete(id string) {
	s.mu.Lock()
	delete(s.m, id)
	s.mu.Unlock()
}

// limiter is a small sliding-window failure limiter keyed by client IP.
type limiter struct {
	mu     sync.Mutex
	fails  map[string][]time.Time
	max    int
	window time.Duration
}

func newLimiter(max int, window time.Duration) *limiter {
	return &limiter{fails: map[string][]time.Time{}, max: max, window: window}
}

func (l *limiter) prune(key string, now time.Time) []time.Time {
	cut := now.Add(-l.window)
	v := l.fails[key]
	i := 0
	for i < len(v) && v[i].Before(cut) {
		i++
	}
	v = v[i:]
	if len(v) == 0 {
		delete(l.fails, key)
	} else {
		l.fails[key] = v
	}
	return v
}

// Allowed reports whether key may attempt another login.
func (l *limiter) Allowed(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.prune(key, time.Now())) < l.max
}

// Fail records a failed attempt.
func (l *limiter) Fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	l.prune(key, now)
	l.fails[key] = append(l.fails[key], now)
}
