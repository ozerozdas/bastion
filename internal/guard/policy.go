package guard

import (
	"fmt"

	"github.com/ozerozdas/bastion/internal/malwaredb"
)

// PolicyInput is everything the fail policy decides on. It is pure data: the
// caller has already matched the packages and measured the index.
type PolicyInput struct {
	// Matches are the advisories that name a requested package or an
	// inventory entry. Any match fails closed.
	Matches []malwaredb.Match
	// Checked is false when the index is off or has no cache, so a miss is
	// "could not check" rather than "clean".
	Checked bool
	// Stale is true when the cached index is older than the allowed age.
	Stale bool
	// Checks is how many packages were actually looked up. With nothing to
	// check, a missing index cannot block.
	Checks int
	// Incomplete is true when an unknown option or an unresolvable spec kept
	// the resolver from seeing everything the invocation installs, so a pass
	// is not evidence that the install is clean.
	Incomplete bool
	// Strict fails closed on a missing or stale index.
	Strict bool
	// CI is the CI default, which fails closed like Strict.
	CI bool
	// NoStrict is an explicit --strict=false. It overrides the CI default,
	// but never a malware match.
	NoStrict bool
	// NoGuard is the escape hatch: it proceeds without checking.
	NoGuard bool
}

// Decide applies the fail policy from the design note:
//
//   - a match always blocks, however old the index is;
//   - an incomplete resolution blocks under --strict or the CI default and
//     warns and proceeds interactively, because a pass would not be evidence
//     that the install is clean;
//   - with nothing to check, the guard proceeds;
//   - a missing index warns and proceeds interactively, and blocks under
//     --strict or the CI default;
//   - a stale index warns and proceeds interactively, and blocks under
//     --strict or the CI default;
//   - otherwise the invocation is clean.
//
// Static signals are not part of the decision: they are advisory and never
// block by themselves.
func Decide(in PolicyInput) Verdict {
	verdict := Verdict{
		Checked: in.Checked,
		Stale:   in.Stale,
		Matches: in.Matches,
	}
	if in.NoGuard {
		verdict.Proceed = true
		verdict.Reason = "guard skipped (--no-guard)"
		return verdict
	}
	if len(in.Matches) > 0 {
		verdict.Blocked = true
		unpinned := 0
		for _, match := range in.Matches {
			if match.Unpinned {
				unpinned++
			}
		}
		verdict.Reason = fmt.Sprintf("%d malicious-package advisory match(es)", len(in.Matches))
		if unpinned > 0 {
			verdict.Reason = fmt.Sprintf("%d malicious-package advisory match(es), %d without a pinned version", len(in.Matches), unpinned)
		}
		return verdict
	}
	strict := in.Strict || (in.CI && !in.NoStrict)
	if in.Incomplete {
		if strict {
			verdict.Blocked = true
			verdict.Reason = "could not check every requested package: resolution was incomplete (fail closed)"
			return verdict
		}
		verdict.Proceed = true
		verdict.Reason = "could not check every requested package: resolution was incomplete (proceeding)"
		return verdict
	}
	if in.Checks == 0 {
		verdict.Proceed = true
		verdict.Reason = "nothing to check"
		return verdict
	}

	if !in.Checked {
		if strict {
			verdict.Blocked = true
			verdict.Reason = "could not check: the malware index is off or has no cache (fail closed)"
			return verdict
		}
		verdict.Proceed = true
		verdict.Reason = "could not check: the malware index is off or has no cache (proceeding)"
		return verdict
	}
	if in.Stale {
		if strict {
			verdict.Blocked = true
			verdict.Reason = "the malware index is older than --allow-stale (fail closed)"
			return verdict
		}
		verdict.Proceed = true
		verdict.Reason = "the malware index is stale: a miss is not proof of clean (proceeding)"
		return verdict
	}

	verdict.Proceed = true
	verdict.Reason = "clean"
	return verdict
}
