package main

import (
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
// validations need. Six ACME DNS-01 values (43 bytes each) at the longest PLC name,
// _acme-challenge.<16-char serial>.ip.wirenboard.com., make a 404-byte reply, within
// 512 bytes; buildReply leaves out the oldest values should a reply still not fit.
const maxValuesPerName = 6

// add publishes value at domain as its newest value; publishing a value that is already
// there moves it to newest and extends its lifetime. Beyond maxValuesPerName values, the
// oldest are dropped.
func (s *txtStore) add(domain, value string) {
	domain = strings.ToLower(domain)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	kept := s.records[domain][:0]
	for _, r := range s.records[domain] {
		if r.value != value {
			kept = append(kept, r)
		}
	}
	// Every value gets the same lifetime, so appending keeps the slice oldest first,
	// the order get() returns and buildReply drops from.
	records := append(kept, txtRecord{value: value, expires: now.Add(s.lifetime)})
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
