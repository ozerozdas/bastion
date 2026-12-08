package guard

import (
	"testing"
	"time"
)

func TestIndexStaleness(t *testing.T) {
	builtAt := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	tests := []struct {
		name      string
		builtAt   time.Time
		now       time.Time
		wantStale bool
		wantAge   time.Duration
	}{
		{"no cache is not stale", time.Time{}, builtAt.Add(30 * 24 * time.Hour), false, 0},
		{"fresh", builtAt, builtAt.Add(time.Hour), false, time.Hour},
		{"exactly at the limit is not stale", builtAt, builtAt.Add(DefaultStaleAfter), false, DefaultStaleAfter},
		{"older than the limit", builtAt, builtAt.Add(DefaultStaleAfter + time.Second), true, DefaultStaleAfter + time.Second},
		{"clock skew into the future is not age", builtAt, builtAt.Add(-time.Hour), false, 0},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			stale, age := IndexStaleness(tc.builtAt, tc.now, DefaultStaleAfter)
			if stale != tc.wantStale {
				t.Fatalf("stale = %v, want %v", stale, tc.wantStale)
			}
			if age != tc.wantAge {
				t.Fatalf("age = %v, want %v", age, tc.wantAge)
			}
		})
	}
}

func TestDefaultStaleAfterIsAWeek(t *testing.T) {
	if DefaultStaleAfter != 7*24*time.Hour {
		t.Fatalf("DefaultStaleAfter = %v, want 168h", DefaultStaleAfter)
	}
}
