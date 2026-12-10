package main

import (
	"fmt"
	"io"
	"os"
	"sync"
)

// legacyWarnOut receives deprecation warnings; execute() points it at the CLI's stderr.
var legacyWarnOut io.Writer = os.Stderr

var (
	legacyMu     sync.Mutex
	legacyWarned = map[string]bool{}
)

func resetLegacyWarnings() {
	legacyMu.Lock()
	defer legacyMu.Unlock()
	legacyWarned = map[string]bool{}
}

// warnLegacy prints a deprecation warning to stderr at most once per mechanism per process.
// With -allowLegacy the use is acknowledged and the warning is suppressed. It never refuses execution.
func warnLegacy(mechanism, alternative string, allow bool) {
	if allow {
		return
	}
	legacyMu.Lock()
	defer legacyMu.Unlock()
	if legacyWarned[mechanism] {
		return
	}
	legacyWarned[mechanism] = true
	fmt.Fprintf(legacyWarnOut, "WARNING: %s is deprecated and kept only for compatibility; use %s instead. Pass -allowLegacy to acknowledge and silence this warning.\n", mechanism, alternative)
}
