package main

import (
	"sort"
	"strings"
	"sync"
	"time"
)

// txtStore holds the TXT records published through /update.
//
// One name can carry several values at once: a certificate for both "example.com"
// and "*.example.com" is validated through two different values published at the
// same _acme-challenge.example.com name, and a CA must see both. A new value is
// therefore added next to the existing ones rather than replacing them, and each
// value expires on its own after lifetime, so finished challenges don't pile up.
//
// The DNS and HTTP servers run in different goroutines, so all access is locked.
type txtStore struct {
	mu       sync.RWMutex
	lifetime time.Duration
	now      func() time.Time
	records  map[string][]txtRecord
}

type txtRecord struct {
	value   string
	expires time.Time
}

func newTxtStore(lifetime time.Duration) *txtStore {
	return &txtStore{
		lifetime: lifetime,
		now:      time.Now,
		records:  map[string][]txtRecord{},
	}
}

// maxValuesPerName bounds the values kept per name. A handful is all concurrent
// validations need, and the reply must fit a 512-byte UDP message.
const maxValuesPerName = 6

// add publishes value at domain. Publishing a value that is already there only
// extends its lifetime. Beyond maxValuesPerName values, the oldest are dropped.
func (s *txtStore) add(domain, value string) {
	domain = strings.ToLower(domain)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	expires := now.Add(s.lifetime)
	records := s.records[domain]
	found := false
	for i := range records {
		if records[i].value == value {
			records[i].expires = expires
			found = true
		}
	}
	if !found {
		records = append(records, txtRecord{value: value, expires: expires})
	}
	// oldest first: get() returns values in this order
	sort.SliceStable(records, func(i, j int) bool { return records[i].expires.Before(records[j].expires) })
	if len(records) > maxValuesPerName {
		records = records[len(records)-maxValuesPerName:]
	}
	s.records[domain] = records
	s.pruneLocked(now)
}

// get returns the unexpired values published at domain, oldest first.
func (s *txtStore) get(domain string) []string {
	domain = strings.ToLower(domain)
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := s.now()
	var values []string
	for _, r := range s.records[domain] {
		if r.expires.After(now) {
			values = append(values, r.value)
		}
	}
	return values
}

// pruneLocked drops expired records under every name. Called with mu held.
func (s *txtStore) pruneLocked(now time.Time) {
	for domain, records := range s.records {
		kept := records[:0]
		for _, r := range records {
			if r.expires.After(now) {
				kept = append(kept, r)
			}
		}
		if len(kept) == 0 {
			delete(s.records, domain)
		} else {
			s.records[domain] = kept
		}
	}
}
