package common

import (
	"fmt"
	"os"
	"strings"
)

var benchTraceEnabled = parseBenchTraceEnv()

// parseBenchTraceEnv checks UMPC_BENCH_TRACE for truthy values to enable debug tracing.
func parseBenchTraceEnv() bool {
	v := strings.TrimSpace(os.Getenv("UMPC_BENCH_TRACE"))
	if v == "" {
		return false
	}
	v = strings.ToLower(v)
	return v == "1" || v == "true" || v == "yes" || v == "on"
}

// BenchTraceEnabled reports whether bench tracing is enabled.
func BenchTraceEnabled() bool {
	return benchTraceEnabled
}

// BenchTracef logs a formatted trace message when UMPC_BENCH_TRACE is enabled.
func BenchTracef(format string, args ...interface{}) {
	if !benchTraceEnabled {
		return
	}
	fmt.Fprintf(os.Stderr, "[BENCH-TRACE] "+format+"\n", args...)
}
