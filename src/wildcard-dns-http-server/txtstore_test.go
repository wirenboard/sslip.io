package main

import (
	"reflect"
	"sync"
	"testing"
	"time"
)

func storeAt(t *time.Time, lifetime time.Duration) *txtStore {
	s := newTxtStore(lifetime)
	s.now = func() time.Time { return *t }
	return s
}

func TestStoreKeepsSeveralValuesPerName(t *testing.T) {
	now := time.Unix(1000, 0)
	s := storeAt(&now, time.Minute)
	s.add("_acme-challenge.abc.example.com.", "first")
	s.add("_ACME-challenge.ABC.example.com.", "second")

	got := s.get("_acme-challenge.abc.example.com.")
	if want := []string{"first", "second"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	// resolvers may randomise the case of the name they ask for
	if got, want := s.get("_ACME-Challenge.Abc.EXAMPLE.com."), []string{"first", "second"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("mixed-case lookup: got %v, want %v", got, want)
	}
	if got := s.get("_acme-challenge.other.example.com."); got != nil {
		t.Fatalf("unrelated name: got %v, want nothing", got)
	}
}

func TestStoreExpiresValuesIndividually(t *testing.T) {
	now := time.Unix(1000, 0)
	s := storeAt(&now, time.Minute)
	s.add("a.example.com.", "old")
	now = now.Add(40 * time.Second)
	s.add("a.example.com.", "new")
	now = now.Add(30 * time.Second)

	if got, want := s.get("a.example.com."), []string{"new"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	now = now.Add(time.Minute)
	if got := s.get("a.example.com."); got != nil {
		t.Fatalf("got %v, want nothing", got)
	}
}

func TestStoreRepublishingExtendsLifetime(t *testing.T) {
	now := time.Unix(1000, 0)
	s := storeAt(&now, time.Minute)
	s.add("a.example.com.", "v")
	now = now.Add(50 * time.Second)
	s.add("a.example.com.", "v")
	now = now.Add(50 * time.Second)
	if got, want := s.get("a.example.com."), []string{"v"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestStorePrunesExpiredNames(t *testing.T) {
	now := time.Unix(1000, 0)
	s := storeAt(&now, time.Minute)
	s.add("a.example.com.", "v")
	now = now.Add(2 * time.Minute)
	s.add("b.example.com.", "v")
	if _, ok := s.records["a.example.com."]; ok {
		t.Fatal("expired name was not pruned")
	}
}

// Run with -race: the DNS and HTTP goroutines use the store concurrently.
func TestStoreConcurrentAccess(t *testing.T) {
	s := newTxtStore(time.Minute)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for j := 0; j < 1000; j++ {
				s.add("a.example.com.", "v")
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < 1000; j++ {
				s.get("a.example.com.")
			}
		}()
	}
	wg.Wait()
}

func TestStoreKeepsOnlyTheNewestValues(t *testing.T) {
	now := time.Unix(1000, 0)
	s := storeAt(&now, time.Hour)
	for i := 0; i < maxValuesPerName+3; i++ {
		s.add("a.example.com.", string(rune('a'+i)))
		now = now.Add(time.Second)
	}
	got := s.get("a.example.com.")
	if len(got) != maxValuesPerName || got[0] != string(rune('a'+3)) || got[len(got)-1] != string(rune('a'+maxValuesPerName+2)) {
		t.Fatalf("got %v, want the %d newest values, oldest first", got, maxValuesPerName)
	}
}

func TestStoreRepublishedValueBecomesNewest(t *testing.T) {
	now := time.Unix(1000, 0)
	s := storeAt(&now, time.Hour)
	values := []string{"a", "b", "c", "d", "e", "f"}[:maxValuesPerName]
	for _, v := range values {
		s.add("a.example.com.", v)
		now = now.Add(time.Second)
	}
	s.add("a.example.com.", "a") // republished: now the newest, not the next to be dropped
	now = now.Add(time.Second)
	s.add("a.example.com.", "z")

	want := append(append([]string{}, values[2:]...), "a", "z")
	if got := s.get("a.example.com."); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestStoreRepublishingKeepsOneCopy(t *testing.T) {
	now := time.Unix(1000, 0)
	s := storeAt(&now, time.Minute)
	s.add("a.example.com.", "a")
	s.add("a.example.com.", "b")
	s.add("a.example.com.", "a")
	if got, want := s.get("a.example.com."), []string{"b", "a"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
