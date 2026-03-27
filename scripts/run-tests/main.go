//go:build run_tests
// +build run_tests

// TSIG test runner for `make test`.
// Streams go test output to stdout/stderr live (does not buffer until the end).
//
// Usage: go run -tags run_tests ./scripts/run-tests [timeout]
// All cryptographic tests run (including Groth16 π_nonrev); nothing is skipped via env.
// Uses -count=1 so Go does not cache successful package results — otherwise a cached
// tsig/test/unit/zkproof run can skip execution while replaying old logs, leaving no
// Groth16 artifacts on disk and forcing a full re-compile in integration.
// Timeout 0 means no limit; e.g. 120s caps long runs.

package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
)

type TestSuiteResults struct {
	Passed bool
	Output string
	Error  string
}

type IntegrationTestResults struct {
	TestSuiteResults
	Categories TestCategoryResults
}

type TestCategoryResults struct {
	Distribution CategoryStats
	Handlers     CategoryStats
	Revocation   CategoryStats
}

type CategoryStats struct {
	Total   int
	Passed  int
	Failed  int
	Skipped int
}

type skipInfo struct {
	name   string
	reason string
}

func main() {
	timeout := parseArgsTimeout()

	printIntro(timeout)

	fmt.Println("  (1) Unit tests — packages under test/unit/")
	fmt.Println("      (go test output streams live; Groth16 setup can take a long time)")
	fmt.Println()
	unitResults := runTestSuite("./test/unit/...", timeout)
	if unitResults.Passed {
		fmt.Println("      Status: OK — all unit packages reported success.")
	} else {
		fmt.Printf("      Status: FAIL — %s\n", unitResults.Error)
	}
	fmt.Println()

	fmt.Println("  (2) Integration tests — packages under test/integration/")
	fmt.Println("      — streaming go test")
	fmt.Println()
	integrationResults := runIntegrationTests(timeout)
	if integrationResults.Passed {
		fmt.Println("      Status: OK — all integration packages reported success.")
	} else {
		if integrationResults.Error != "" {
			fmt.Printf("      Status: FAIL — %s\n", integrationResults.Error)
		} else {
			fmt.Println("      Status: FAIL — see go test output above.")
		}
	}

	isBuildFailure := strings.Contains(integrationResults.Output, "build failed") ||
		strings.Contains(integrationResults.Output, "undefined:")
	if !isBuildFailure {
		fmt.Println()
		fmt.Println("  Integration tests (grouped by theme):")
		printCategoryStats("    Distribution", integrationResults.Categories.Distribution)
		printCategoryStats("    Handlers    ", integrationResults.Categories.Handlers)
		printCategoryStats("    Revocation  ", integrationResults.Categories.Revocation)
		fmt.Println()
	} else {
		fmt.Println()
		fmt.Println("  [NOTE] Theme grouping skipped (build failure).")
		fmt.Println()
	}

	combined := unitResults.Output + "\n" + integrationResults.Output
	totalTests := countTests(unitResults.Output) + countTests(integrationResults.Output)
	passedTests := countPassed(unitResults.Output) + countPassed(integrationResults.Output)
	failedTests := countFailed(unitResults.Output) + countFailed(integrationResults.Output)
	skippedTests := countSkipped(unitResults.Output) + countSkipped(integrationResults.Output)
	allPassed := unitResults.Passed && integrationResults.Passed && failedTests == 0

	printSummaryBox(totalTests, passedTests, failedTests, skippedTests, allPassed, isBuildFailure)

	if skippedTests > 0 {
		skips := parseSkips(combined)
		printSkipDetails(skips)
	}

	if !allPassed {
		fmt.Println("────────────────────────────────────────────────────────")
		fmt.Println("  Action: fix failing tests above, then re-run: make test")
		fmt.Println("────────────────────────────────────────────────────────")
		os.Exit(1)
	}

	fmt.Println("────────────────────────────────────────────────────────")
	fmt.Println("  Next: make build  |  make all-validate  (benchmarks + CSVs)")
	fmt.Println("────────────────────────────────────────────────────────")
	fmt.Println()
}

func parseArgsTimeout() string {
	timeout := "0"
	var positional []string
	for _, a := range os.Args[1:] {
		if strings.HasPrefix(a, "-") {
			continue
		}
		positional = append(positional, a)
	}
	if len(positional) > 0 {
		timeout = positional[0]
	}
	return timeout
}

// goTestParallelism returns the -p flag for go test. Default "1" runs one test
// package at a time — avoids OOM/SIGTERM on WSL and laptops when many packages
// (and Groth16) would otherwise run in parallel. Set TSIG_GO_TEST_P to raise it.
func goTestParallelism() string {
	p := strings.TrimSpace(os.Getenv("TSIG_GO_TEST_P"))
	if p == "" {
		return "1"
	}
	return p
}

func printIntro(timeout string) {
	fmt.Println()
	fmt.Println("╔══════════════════════════════════════════════════════════════════╗")
	fmt.Println("║  TSIG — test suite (research prototype)                          ║")
	fmt.Println("╚══════════════════════════════════════════════════════════════════╝")
	fmt.Println()
	fmt.Println("  What runs:")
	printScopePackages()
	fmt.Println("  Cryptography: all tests execute (including Groth16 π_nonrev); no optional skips.")
	fmt.Printf("  Go test timeout: %s  (0 = no limit)\n", timeout)
	fmt.Printf("  go test parallelism: -p %s  (default 1 for WSL/RAM safety; override: TSIG_GO_TEST_P=8)\n", goTestParallelism())
	fmt.Println("  go test: -count=1  (no package result cache — avoids stale zkproof logs without on-disk Groth16 keys)")
	fmt.Println()
	fmt.Println("────────────────────────────────────────────────────────")
	fmt.Println()
}

func printScopePackages() {
	unit := listPackages("./test/unit/...")
	integration := listPackages("./test/integration/...")
	if len(unit) > 0 {
		fmt.Println("    • Unit packages:")
		for _, p := range unit {
			fmt.Printf("        - %s\n", shortImport(p))
		}
	} else {
		fmt.Println("    • Unit packages: (could not list — is go in PATH?)")
	}
	if len(integration) > 0 {
		fmt.Println("    • Integration packages:")
		for _, p := range integration {
			fmt.Printf("        - %s\n", shortImport(p))
		}
	} else {
		fmt.Println("    • Integration packages: (could not list)")
	}
	fmt.Println("    • Covered areas: crypto (BLS/PS), credentials, pseudonyms, ZK proofs,")
	fmt.Println("      coordinator/admission, protocol messages, transport, integration flows.")
}

func shortImport(path string) string {
	// tsig/test/unit/crypto -> test/unit/crypto
	if i := strings.Index(path, "/test/"); i >= 0 {
		return path[i+1:]
	}
	return path
}

func listPackages(pattern string) []string {
	cmd := exec.Command("go", "list", "-e", pattern)
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	var pkgs []string
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line != "" {
			pkgs = append(pkgs, line)
		}
	}
	return pkgs
}

func printSummaryBox(total, passed, failed, skipped int, allPassed, buildFail bool) {
	fmt.Println("────────────────────────────────────────────────────────")
	fmt.Println("  Summary")
	fmt.Println("────────────────────────────────────────────────────────")
	fmt.Printf("  Total test runs (subtests included in counts): %d\n", total)
	fmt.Printf("  Passed:  %d\n", passed)
	fmt.Printf("  Failed:  %d\n", failed)
	if skipped > 0 {
		fmt.Printf("  Skipped: %d  (see list below — explicit t.Skip or build constraints)\n", skipped)
	} else {
		fmt.Println("  Skipped: 0")
	}
	fmt.Println()
	if allPassed {
		fmt.Println("  Result: OK — all executed tests passed.")
	} else {
		fmt.Println("  Result: FAIL — at least one test did not pass.")
		if buildFail {
			fmt.Println("  Hint:    look for compile errors in the output above.")
		}
	}
	fmt.Println()
}

func parseSkips(output string) []skipInfo {
	var out []skipInfo
	lines := strings.Split(output, "\n")
	skipRE := regexp.MustCompile(`^--- SKIP:\s+(Test\S+)\s`)

	for i := 0; i < len(lines); i++ {
		line := lines[i]
		m := skipRE.FindStringSubmatch(line)
		if len(m) < 2 {
			continue
		}
		name := m[1]
		reason := ""
		// Reason usually on the line before --- SKIP (go prints file:line: message)
		for j := i - 1; j >= 0 && j >= i-4; j-- {
			t := strings.TrimSpace(lines[j])
			if strings.Contains(t, "_test.go:") && strings.Contains(t, ":") {
				if idx := strings.Index(t, ": "); idx > 0 {
					reason = strings.TrimSpace(t[idx+2:])
					break
				}
			}
		}
		if reason == "" && i+1 < len(lines) {
			t := strings.TrimSpace(lines[i+1])
			if !strings.HasPrefix(t, "===") && strings.Contains(t, "_test.go:") {
				if idx := strings.Index(t, ": "); idx > 0 {
					reason = strings.TrimSpace(t[idx+2:])
				}
			}
		}
		if reason == "" {
			reason = "(no message — check test source)"
		}
		out = append(out, skipInfo{name: name, reason: reason})
	}
	return out
}

func printSkipDetails(skips []skipInfo) {
	if len(skips) == 0 {
		return
	}
	fmt.Println("  Skipped tests (not executed in this run):")
	seen := make(map[string]bool)
	for _, s := range skips {
		if seen[s.name] {
			continue
		}
		seen[s.name] = true
		fmt.Printf("    • %s\n", s.name)
		fmt.Printf("      %s\n", wrapIndent(s.reason, 6))
	}
	fmt.Println()
	fmt.Println("  Skips should be rare; if present, see the reason on each --- SKIP line above.")
	fmt.Println()
}

func wrapIndent(s string, indent int) string {
	if len(s) <= 90 {
		return s
	}
	return s[:87] + "..."
}

func printCategoryStats(label string, stats CategoryStats) {
	if stats.Total > 0 {
		status := "OK"
		if stats.Failed > 0 {
			status = "FAIL"
		} else if stats.Skipped == stats.Total {
			status = "SKIP"
		}
		fmt.Printf("      [%s] %s  pass %d  fail %d  skip %d  (total %d)\n",
			status, label, stats.Passed, stats.Failed, stats.Skipped, stats.Total)
	} else {
		fmt.Printf("      [ .. ] %s  (no matching tests in this group)\n", label)
	}
}

func runTestSuite(testPath, timeout string) TestSuiteResults {
	args := []string{"test", "-count=1", "-p", goTestParallelism(), "-v", testPath}
	if timeout != "" {
		args = append(args, "-timeout", timeout)
	}
	cmd := exec.Command("go", args...)
	var buf bytes.Buffer
	cmd.Stdout = io.MultiWriter(os.Stdout, &buf)
	cmd.Stderr = io.MultiWriter(os.Stderr, &buf)
	err := cmd.Run()
	outputStr := buf.String()

	isBuildFailure := strings.Contains(outputStr, "build failed") ||
		strings.Contains(outputStr, "undefined:") ||
		strings.Contains(outputStr, "cannot use") ||
		strings.Contains(outputStr, "missing return") ||
		strings.Contains(outputStr, "syntax error")

	// Require go test's exit status — do not infer pass from "PASS" substrings alone.
	// Otherwise a package can print --- PASS for early tests, then be SIGTERM'd during
	// Groth16 setup: output still contains "PASS" but keys are never written and err != nil.
	hasTestFail := strings.Contains(outputStr, "--- FAIL:") || strings.Contains(outputStr, "\nFAIL\t")
	passed := err == nil && !isBuildFailure && !hasTestFail

	errorMsg := ""
	if isBuildFailure {
		lines := strings.Split(outputStr, "\n")
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			if strings.Contains(line, "undefined:") ||
				strings.Contains(line, "build failed") ||
				strings.Contains(line, "cannot use") ||
				strings.Contains(line, "missing return") ||
				strings.Contains(line, "syntax error") {
				if len(line) > 120 {
					errorMsg = line[:120] + "..."
				} else {
					errorMsg = line
				}
				break
			}
		}
		if errorMsg == "" {
			errorMsg = "Compilation error - check test output for details"
		}
	} else if err != nil {
		if err.Error() != "" {
			errorMsg = err.Error()
		} else {
			errorMsg = "Test execution failed"
		}
	} else if hasTestFail {
		errorMsg = "one or more tests failed (see --- FAIL: or package FAIL lines above)"
	}

	return TestSuiteResults{
		Passed: passed,
		Output: outputStr,
		Error:  errorMsg,
	}
}

func runIntegrationTests(timeout string) IntegrationTestResults {
	allResults := runTestSuite("./test/integration/...", timeout)
	categories := categorizeTests(allResults.Output)

	return IntegrationTestResults{
		TestSuiteResults: allResults,
		Categories:       categories,
	}
}

func categorizeTests(output string) TestCategoryResults {
	categories := TestCategoryResults{}

	distributionPatterns := []string{
		"TestDistribute", "TestGetResult", "TestRetry", "TestHasDistribution", "TestGetDistribution",
	}
	handlerPatterns := []string{
		"TestHandle", "TestRegister",
	}
	revocationPatterns := []string{
		"TestAdmission", "TestRevocation", "TestMultipleRevocation",
	}

	categories.Distribution = countCategoryTests(output, distributionPatterns)
	categories.Handlers = countCategoryTests(output, handlerPatterns)
	categories.Revocation = countCategoryTests(output, revocationPatterns)

	return categories
}

func countCategoryTests(output string, patterns []string) CategoryStats {
	stats := CategoryStats{}
	lines := strings.Split(output, "\n")

	testMap := make(map[string]string)

	for _, line := range lines {
		if strings.Contains(line, "=== RUN") {
			for _, pattern := range patterns {
				if strings.Contains(line, pattern) {
					testName := extractTestName(line)
					if testName != "" && testMap[testName] == "" {
						testMap[testName] = "RUNNING"
						stats.Total++
					}
					break
				}
			}
		}

		for testName, status := range testMap {
			if status == "RUNNING" {
				if strings.Contains(line, testName) {
					if strings.Contains(line, "--- PASS:") {
						stats.Passed++
						testMap[testName] = "PASS"
					} else if strings.Contains(line, "--- FAIL:") {
						stats.Failed++
						testMap[testName] = "FAIL"
					} else if strings.Contains(line, "--- SKIP:") {
						stats.Skipped++
						testMap[testName] = "SKIP"
					}
				}
			}
		}
	}

	if stats.Total > 0 && stats.Passed == 0 && stats.Failed == 0 && stats.Skipped == 0 {
		if strings.Contains(output, "build failed") || strings.Contains(output, "undefined:") {
			stats.Failed = stats.Total
		}
	}

	return stats
}

func extractTestName(line string) string {
	re := regexp.MustCompile(`=== RUN\s+(Test[^\s/]+)`)
	matches := re.FindStringSubmatch(line)
	if len(matches) > 1 {
		return matches[1]
	}
	return ""
}

func countTests(output string) int {
	count := 0
	lines := strings.Split(output, "\n")
	for _, line := range lines {
		if strings.Contains(line, "=== RUN") {
			count++
		}
	}
	return count
}

func countPassed(output string) int {
	count := 0
	lines := strings.Split(output, "\n")
	for _, line := range lines {
		if strings.Contains(line, "--- PASS:") {
			count++
		}
	}
	return count
}

func countFailed(output string) int {
	count := 0
	lines := strings.Split(output, "\n")
	for _, line := range lines {
		if strings.Contains(line, "--- FAIL:") {
			count++
		}
	}
	return count
}

func countSkipped(output string) int {
	count := 0
	lines := strings.Split(output, "\n")
	for _, line := range lines {
		if strings.Contains(line, "--- SKIP:") {
			count++
		}
	}
	return count
}
