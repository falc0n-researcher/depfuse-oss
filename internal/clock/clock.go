// Package clock supplies the scan timestamp. Setting SOURCE_DATE_EPOCH (the
// reproducible-builds convention: seconds since the Unix epoch) pins it, so
// two scans of the same input against the same intel produce byte-identical
// output.
package clock

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// EnvSourceDateEpoch is the environment variable that pins the clock.
const EnvSourceDateEpoch = "SOURCE_DATE_EPOCH"

// Pinned returns the SOURCE_DATE_EPOCH time and true when it is set to a
// valid integer.
func Pinned() (time.Time, bool) {
	v := strings.TrimSpace(os.Getenv(EnvSourceDateEpoch))
	if v == "" {
		return time.Time{}, false
	}
	sec, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return time.Time{}, false
	}
	return time.Unix(sec, 0).UTC(), true
}

// Now returns the pinned time when SOURCE_DATE_EPOCH is set, else the
// current UTC time.
func Now() time.Time {
	if t, ok := Pinned(); ok {
		return t
	}
	return time.Now().UTC()
}

// SinceMS returns milliseconds elapsed since start, or 0 when the clock is
// pinned (wall-clock durations are never reproducible).
func SinceMS(start time.Time) int64 {
	if _, ok := Pinned(); ok {
		return 0
	}
	return time.Since(start).Milliseconds()
}
