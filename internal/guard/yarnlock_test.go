package guard

import (
	"reflect"
	"testing"
)

// TestParseYarnLockIndentedHeader: Berry's format is YAML-shaped and a parser
// must not depend on a header starting at column 0.
func TestParseYarnLockIndentedHeader(t *testing.T) {
	data := []byte(`__metadata:
  version: 8
  cacheKey: 10c0

  "left-pad@npm:^1.0.0":
    version: 1.3.0
    resolution: "left-pad@npm:1.3.0"
    checksum: 10c0/aaa
`)
	pins, ok := parseYarnLock(data)
	if !ok {
		t.Fatal("parseYarnLock rejected an indented header")
	}
	want := map[string][]string{"left-pad": {"1.3.0"}}
	if !reflect.DeepEqual(pins, want) {
		t.Fatalf("pins = %+v, want %+v", pins, want)
	}
}

// TestParseYarnLockMissingVersion: an entry whose version cannot be read makes
// the whole lockfile incomplete, rather than silently dropping that package.
func TestParseYarnLockMissingVersion(t *testing.T) {
	data := []byte(`"with-version@npm:^1.0.0":
  version: 1.0.0

"without-version@npm:^2.0.0":
  resolution: "without-version@npm:2.0.0"
`)
	pins, ok := parseYarnLock(data)
	if ok {
		t.Fatal("parseYarnLock accepted an entry without a version")
	}
	if len(pins["with-version"]) != 1 || pins["with-version"][0] != "1.0.0" {
		t.Fatalf("the readable entry was lost: %+v", pins)
	}
	if len(pins["without-version"]) != 0 {
		t.Fatalf("an entry without a version was pinned: %+v", pins)
	}
}
