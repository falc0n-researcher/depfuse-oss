package clock

import (
	"testing"
	"time"
)

func TestPinnedBySourceDateEpoch(t *testing.T) {
	t.Setenv(EnvSourceDateEpoch, "1764547200")
	want := time.Date(2025, 12, 1, 0, 0, 0, 0, time.UTC)
	if got := Now(); !got.Equal(want) {
		t.Fatalf("Now() = %v, want %v", got, want)
	}
	if ms := SinceMS(time.Now().Add(-time.Hour)); ms != 0 {
		t.Fatalf("SinceMS = %d, want 0 when pinned", ms)
	}
}

func TestUnpinned(t *testing.T) {
	t.Setenv(EnvSourceDateEpoch, "")
	if _, ok := Pinned(); ok {
		t.Fatal("empty SOURCE_DATE_EPOCH must not pin")
	}
	t.Setenv(EnvSourceDateEpoch, "not-a-number")
	if _, ok := Pinned(); ok {
		t.Fatal("invalid SOURCE_DATE_EPOCH must not pin")
	}
}
