package idgen

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/google/uuid"
)

var (
	// ErrNotFound is returned when a UUID or prefix matches no candidates.
	ErrNotFound = errors.New("object ID not found")
	// ErrAmbiguousPrefix is returned when a short prefix matches multiple UUIDs.
	ErrAmbiguousPrefix = errors.New("ambiguous ID prefix")
)

// DeriveSubDBSeed derives a deterministic UUIDv5 namespace seed for subDB
// scoped to vaultRoot. Generated once per sub-DB during init and stored in _meta.
func DeriveSubDBSeed(vaultRoot uuid.UUID, subDB string) uuid.UUID {
	return uuid.NewSHA1(vaultRoot, []byte("ssh-manager:v2:subdb:"+subDB))
}

// NewObjectID generates a permanent UUIDv5 scoped to dbSeed from canonicalInput.
// If the derived UUID collides with an existing or retired UUID, a deterministic
// monotonic salt is appended so retired UUIDs are never recycled.
func NewObjectID(dbSeed uuid.UUID, canonicalInput string, existing map[string]bool, retired map[string]bool) string {
	for attempt := 0; ; attempt++ {
		input := canonicalInput
		if attempt > 0 {
			input = fmt.Sprintf("%s#salt=%d", canonicalInput, attempt)
		}
		id := uuid.NewSHA1(dbSeed, []byte(input)).String()
		if (existing != nil && existing[id]) || (retired != nil && retired[id]) {
			continue
		}
		return id
	}
}

// NewTemporalID returns a new RFC 9562 UUIDv7 string for temporally ordered
// records (audit_log entries, timestamped snapshots).
func NewTemporalID() (string, error) {
	u, err := uuid.NewV7()
	if err != nil {
		return "", fmt.Errorf("generate uuidv7: %w", err)
	}
	return u.String(), nil
}

// IsUUIDv5 reports whether s is a valid RFC 9562 version-5 UUID string.
func IsUUIDv5(s string) bool {
	u, err := uuid.Parse(s)
	return err == nil && u.Version() == 5
}

// IsUUIDv7 reports whether s is a valid RFC 9562 version-7 UUID string.
func IsUUIDv7(s string) bool {
	u, err := uuid.Parse(s)
	return err == nil && u.Version() == 7
}

// ShortPrefix returns an 8-character human-friendly prefix of a UUID (or the
// full string if shorter).
func ShortPrefix(id string) string {
	if len(id) <= 8 {
		return id
	}
	return id[:8]
}

// ResolvePrefix resolves an exact UUID or unique Git-style prefix (case-insensitive)
// against candidates.
func ResolvePrefix(query string, candidates []string) (string, error) {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return "", ErrNotFound
	}
	var matches []string
	for _, c := range candidates {
		lc := strings.ToLower(c)
		if lc == q {
			return c, nil
		}
		if strings.HasPrefix(lc, q) {
			matches = append(matches, c)
		}
	}
	switch len(matches) {
	case 0:
		return "", fmt.Errorf("%w: %q", ErrNotFound, query)
	case 1:
		return matches[0], nil
	default:
		sort.Strings(matches)
		return "", fmt.Errorf("%w: %q matches %d IDs (%s)", ErrAmbiguousPrefix, query, len(matches), strings.Join(matches, ", "))
	}
}
