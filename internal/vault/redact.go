package vault

import (
	"io"
	"sort"
	"strings"
	"sync"
)

const redacted = "[redacted]"

// Redactor removes known secret bytes from log and error text.
// Matching is exact substring replacement, longest secret first, so a
// shorter value that is a prefix of a longer one cannot leave the tail in
// a log line. Secrets shorter than one byte are ignored because the vault
// rejects them.
type Redactor struct {
	mu      sync.RWMutex
	secrets [][]byte
	// slots holds per-credential secret sets so rotating credentials retire
	// superseded secrets instead of growing the redactor without bound.
	slots map[string][][]byte
}

// Add copies secret into the redactor. Empty input is ignored.
func (r *Redactor) Add(secret []byte) {
	if r == nil || len(secret) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, existing := range r.secrets {
		if string(existing) == string(secret) {
			return
		}
	}
	r.secrets = append(r.secrets, append([]byte(nil), secret...))
}

// SetSlot replaces the secret set associated with key, wiping any superseded
// copies previously stored under that key. Empty inputs are ignored.
func (r *Redactor) SetSlot(key string, secrets ...[]byte) {
	if r == nil || key == "" {
		return
	}
	next := make([][]byte, 0, len(secrets))
	for _, s := range secrets {
		if len(s) == 0 {
			continue
		}
		dup := false
		for _, existing := range next {
			if string(existing) == string(s) {
				dup = true
				break
			}
		}
		if !dup {
			next = append(next, append([]byte(nil), s...))
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if old, ok := r.slots[key]; ok {
		wipeForms(old)
	}
	if len(next) == 0 {
		delete(r.slots, key)
		return
	}
	if r.slots == nil {
		r.slots = map[string][][]byte{}
	}
	r.slots[key] = next
}

// RetainSlots wipes and removes any slot whose key is not in keep.
func (r *Redactor) RetainSlots(keep map[string]struct{}) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for key, old := range r.slots {
		if _, ok := keep[key]; !ok {
			wipeForms(old)
			delete(r.slots, key)
		}
	}
}

// Contains reports whether secret is currently tracked by the redactor.
func (r *Redactor) Contains(secret []byte) bool {
	if r == nil || len(secret) == 0 {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, existing := range r.secrets {
		if string(existing) == string(secret) {
			return true
		}
	}
	for _, group := range r.slots {
		for _, existing := range group {
			if string(existing) == string(secret) {
				return true
			}
		}
	}
	return false
}

// Redact returns msg with every added secret replaced.
func (r *Redactor) Redact(msg string) string {
	if r == nil {
		return msg
	}
	r.mu.RLock()
	total := len(r.secrets)
	for _, group := range r.slots {
		total += len(group)
	}
	if total == 0 {
		r.mu.RUnlock()
		return msg
	}
	order := make([][]byte, 0, total)
	for _, s := range r.secrets {
		order = append(order, append([]byte(nil), s...))
	}
	for _, group := range r.slots {
		for _, s := range group {
			order = append(order, append([]byte(nil), s...))
		}
	}
	r.mu.RUnlock()
	defer wipeForms(order)
	sort.Slice(order, func(i, j int) bool {
		return len(order[i]) > len(order[j])
	})
	for _, secret := range order {
		if len(secret) == 0 {
			continue
		}
		msg = strings.ReplaceAll(msg, string(secret), redacted)
	}
	return msg
}

// Wipe best-effort zeroes retained copies. Go may still have copies.
func (r *Redactor) Wipe() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range r.secrets {
		wipe(r.secrets[i])
		r.secrets[i] = nil
	}
	r.secrets = nil
	for key, group := range r.slots {
		wipeForms(group)
		delete(r.slots, key)
	}
	r.slots = nil
}

// RedactingWriter filters writes through Redactor.
// It reports the input length so a logger does not retry a shortened write.
type RedactingWriter struct {
	Dst      io.Writer
	Redactor *Redactor
}

func (w RedactingWriter) Write(p []byte) (int, error) {
	if w.Dst == nil {
		return len(p), nil
	}
	msg := string(p)
	if w.Redactor != nil {
		msg = w.Redactor.Redact(msg)
	}
	if _, err := w.Dst.Write([]byte(msg)); err != nil {
		return 0, err
	}
	return len(p), nil
}
