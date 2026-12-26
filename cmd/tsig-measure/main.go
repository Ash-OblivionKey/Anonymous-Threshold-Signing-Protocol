package main

import (
	"fmt"
	"os"
	"runtime"
	"sort"

	"tsig/internal/protocol/tsig"
)

func main() {
	samples := 50
	if len(os.Args) > 1 && os.Args[1] == "issue" {
		n := 40
		if len(os.Args) > 2 {
			fmt.Sscanf(os.Args[2], "%d", &n)
		}
		measureIssue(n)
		return
	}
	if len(os.Args) > 1 {
		fmt.Sscanf(os.Args[1], "%d", &samples)
	}
	fmt.Printf("machine=%s/%s go=%s samples=%d path=loopback\n",
		runtime.GOOS, runtime.GOARCH, runtime.Version(), samples)
	got, spread, err := tsig.Measure(samples)
	if err != nil {
		fmt.Fprintf(os.Stderr, "measure: %v\n", err)
		os.Exit(1)
	}
	keys := make([]string, 0, len(got))
	for k := range got {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Printf("%s=%.4f\n", k, got[k])
		fmt.Printf("%s_std=%.4f\n", k[:len(k)-3], spread[k])
	}
}
