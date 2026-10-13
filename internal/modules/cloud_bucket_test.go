package modules

import "testing"

func TestBucketCandidatesDeriveBoundedUniqueNames(t *testing.T) {
	candidates := bucketCandidates("assets.example.test")
	if len(candidates) == 0 || candidates[0] != "assets" {
		t.Fatalf("expected the organization label first, got %#v", candidates)
	}
	if len(candidates) > maxBucketCandidates {
		t.Fatalf("candidate list is not bounded: %d", len(candidates))
	}
	seen := map[string]bool{}
	for _, candidate := range candidates {
		if len(candidate) < 3 || len(candidate) > 63 {
			t.Fatalf("candidate %q is outside the object-store name length bounds", candidate)
		}
		if seen[candidate] {
			t.Fatalf("duplicate candidate %q", candidate)
		}
		seen[candidate] = true
	}
	if !seen["assets-backup"] {
		t.Fatalf("expected keyword variant assets-backup, got %#v", candidates)
	}
}

func TestBucketCandidatesRequireDomain(t *testing.T) {
	if got := bucketCandidates("localhost"); got != nil {
		t.Fatalf("single-label host should yield no candidates, got %#v", got)
	}
}
