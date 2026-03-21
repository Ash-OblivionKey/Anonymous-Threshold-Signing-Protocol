//go:build run_tests
// +build run_tests

// Test runner for `make test`.
// Usage: go run -tags run_tests ./scripts/run-tests [outputDir [timeout]]
// Default timeout is 0 (no limit). Pass e.g. 120s as second arg to cap long runs.

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

type TestResults struct {
	Timestamp        string                 `json:"timestamp"`
	UnitTests        TestSuiteResults       `json:"unit_tests"`
	IntegrationTests IntegrationTestResults `json:"integration_tests"`
	Coverage         string                 `json:"coverage,omitempty"`
	AllPassed        bool                   `json:"all_passed"`
	TotalTests       int                    `json:"total_tests"`
	PassedTests      int                    `json:"passed_tests"`
	FailedTests      int                    `json:"failed_tests"`
	SkippedTests     int                    `json:"skipped_tests"`
}

type TestSuiteResults struct {
	Passed bool   `json:"passed"`
	Output string `json:"output"`
	Error  string `json:"error,omitempty"`
}

type IntegrationTestResults struct {
	TestSuiteResults
	Categories TestCategoryResults `json:"categories"`
}

type TestCategoryResults struct {
	MPC           CategoryStats `json:"mpc"`
	PostQuantum   CategoryStats `json:"post_quantum"`
	Protocol      CategoryStats `json:"protocol"`
	Unlinkability CategoryStats `json:"unlinkability"`
	Distribution  CategoryStats `json:"distribution"`
	ResultQuery   CategoryStats `json:"result_query"`
	Handlers      CategoryStats `json:"handlers"`
	Session       CategoryStats `json:"session"`
}

type CategoryStats struct {
	Total   int `json:"total"`
	Passed  int `json:"passed"`
	Failed  int `json:"failed"`
	Skipped int `json:"skipped"`
}

func main() {
	var outputDir string
	// Go: -timeout 0 means no limit (run until all tests finish).
	timeout := "0"

	if len(os.Args) >= 2 {
		outputDir = os.Args[1]
		// If base directory provided, add timestamp
		if !strings.Contains(outputDir, "_") || len(outputDir) < 10 {
			timestamp := time.Now().Format("2006-01-02_15-04-05")
			outputDir = filepath.Join(outputDir, timestamp)
		}
	} else {
		// Create timestamped directory if not provided
		timestamp := time.Now().Format("2006-01-02_15-04-05")
		outputDir = filepath.Join("results", "tests", timestamp)
	}

	if len(os.Args) >= 3 {
		timeout = os.Args[2]
	}

	results := &TestResults{
		Timestamp: time.Now().Format(time.RFC3339),
	}

	// Ensure output directory exists before writing coverage or results
	if err := os.MkdirAll(outputDir, 0755); err != nil {
		fmt.Fprintf(os.Stderr, "Error creating output directory: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("=== Running UMPC Test Suite ===")
	fmt.Println()
	fmt.Printf("Test timeout: %s\n", timeout)
	fmt.Println()

	// Run unit tests
	fmt.Println("1. Running unit tests...")
	unitResults := runTestSuite("./test/unit/...", timeout)
	results.UnitTests = unitResults
	if unitResults.Passed {
		fmt.Println("   [OK] Unit tests passed")
	} else {
		fmt.Printf("   [FAIL] Unit tests failed: %s\n", unitResults.Error)
	}
	fmt.Println()

	// Run integration tests with categorization
	fmt.Println("2. Running integration tests...")
	integrationResults := runIntegrationTests(timeout)
	results.IntegrationTests = integrationResults
	if integrationResults.Passed {
		fmt.Println("   [OK] Integration tests passed")
	} else {
		if integrationResults.Error != "" {
			fmt.Printf("   [FAIL] Integration tests failed: %s\n", integrationResults.Error)
		} else {
			fmt.Println("   [FAIL] Integration tests failed (check output for details)")
		}
	}

	// Print category breakdown only if tests ran (not build failure)
	isBuildFailure := strings.Contains(integrationResults.Output, "build failed") ||
		strings.Contains(integrationResults.Output, "undefined:")
	if !isBuildFailure {
		fmt.Println()
		fmt.Println("   Integration Test Categories:")
		printCategoryStats("MPC", integrationResults.Categories.MPC)
		printCategoryStats("Post-Quantum", integrationResults.Categories.PostQuantum)
		printCategoryStats("Protocol Flow", integrationResults.Categories.Protocol)
		printCategoryStats("Unlinkability", integrationResults.Categories.Unlinkability)
		printCategoryStats("Distribution", integrationResults.Categories.Distribution)
		printCategoryStats("Result Query", integrationResults.Categories.ResultQuery)
		printCategoryStats("Handlers", integrationResults.Categories.Handlers)
		printCategoryStats("Session Management", integrationResults.Categories.Session)
		fmt.Println()
	} else {
		fmt.Println()
		fmt.Println("   [NOTE] Categories not available due to build failure")
		fmt.Println()
	}

	// Generate coverage
	fmt.Println("3. Generating test coverage...")
	coveragePath := filepath.Join(outputDir, "coverage.out")
	coverageHTML := filepath.Join(outputDir, "coverage.html")
	if err := generateCoverage(coveragePath, coverageHTML); err != nil {
		fmt.Printf("   [WARN] Coverage generation failed: %v\n", err)
	} else {
		results.Coverage = coveragePath
		fmt.Printf("   [OK] Coverage saved to: %s\n", coveragePath)
	}
	fmt.Println()

	// Calculate summary
	results.TotalTests = countTests(results.UnitTests.Output) + countTests(results.IntegrationTests.Output)
	results.PassedTests = countPassed(results.UnitTests.Output) + countPassed(results.IntegrationTests.Output)
	results.FailedTests = countFailed(results.UnitTests.Output) + countFailed(results.IntegrationTests.Output)
	results.SkippedTests = countSkipped(results.UnitTests.Output) + countSkipped(results.IntegrationTests.Output)
	results.AllPassed = results.UnitTests.Passed && results.IntegrationTests.Passed && results.FailedTests == 0

	// Print summary
	fmt.Println("=== Test Summary ===")
	fmt.Printf("Total Tests: %d\n", results.TotalTests)
	fmt.Printf("Passed: %d\n", results.PassedTests)
	if results.FailedTests > 0 {
		fmt.Printf("Failed: %d\n", results.FailedTests)
		// Show helpful message if build failure
		if strings.Contains(results.IntegrationTests.Output, "build failed") || strings.Contains(results.IntegrationTests.Output, "undefined:") {
			fmt.Println("   [NOTE] Build failure detected - check compilation errors above")
		}
	} else {
		fmt.Printf("Failed: %d\n", results.FailedTests)
	}
	if results.SkippedTests > 0 {
		fmt.Printf("Skipped: %d\n", results.SkippedTests)
	}
	if results.AllPassed {
		fmt.Println("[OK] All tests passed")
	} else {
		fmt.Println("[FAIL] Some tests failed")
		if !results.UnitTests.Passed {
			fmt.Println("   - Unit tests failed")
		}
		if !results.IntegrationTests.Passed {
			fmt.Println("   - Integration tests failed")
			if integrationResults.Error != "" {
				fmt.Printf("     Error: %s\n", integrationResults.Error)
			}
		}
	}
	fmt.Println()

	// Save results
	if err := saveTestResults(outputDir, results); err != nil {
		fmt.Fprintf(os.Stderr, "Error saving results: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Results saved to: %s\n", outputDir)
}

func printCategoryStats(name string, stats CategoryStats) {
	if stats.Total > 0 {
		status := "[OK]"
		if stats.Failed > 0 {
			status = "[FAIL]"
		} else if stats.Skipped == stats.Total {
			status = "[SKIP]"
		}
		fmt.Printf("     %s %s: %d passed, %d failed, %d skipped (total: %d)\n",
			status, name, stats.Passed, stats.Failed, stats.Skipped, stats.Total)
	} else {
		// Show category even if no tests found (for clarity)
		fmt.Printf("     [INFO] %s: No tests found in this category\n", name)
	}
}

func runTestSuite(testPath, timeout string) TestSuiteResults {
	args := []string{"test", "-v", testPath}
	// Empty means omit (caller should pass "0" for no limit).
	if timeout != "" {
		args = append(args, "-timeout", timeout)
	}
	cmd := exec.Command("go", args...)
	output, err := cmd.CombinedOutput()
	outputStr := string(output)

	// Check for build failures (compilation errors)
	isBuildFailure := strings.Contains(outputStr, "build failed") ||
		strings.Contains(outputStr, "undefined:") ||
		strings.Contains(outputStr, "cannot use") ||
		strings.Contains(outputStr, "missing return") ||
		strings.Contains(outputStr, "syntax error")

	// Check for PASS in output (even if exit code is non-zero due to skipped tests)
	passed := strings.Contains(outputStr, "PASS") && !strings.Contains(outputStr, "FAIL") && !isBuildFailure

	errorMsg := ""
	if err != nil || isBuildFailure {
		if isBuildFailure {
			// Extract compilation error details - get the first meaningful error line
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
					// Take first 120 chars to avoid overly long error messages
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
		} else if !strings.Contains(outputStr, "SKIP") {
			// For non-build errors, use the exit status message
			if err.Error() != "" {
				errorMsg = err.Error()
			} else {
				errorMsg = "Test execution failed"
			}
		}
	}

	return TestSuiteResults{
		Passed: passed,
		Output: outputStr,
		Error:  errorMsg,
	}
}

func runIntegrationTests(timeout string) IntegrationTestResults {
	// Run all integration tests
	allResults := runTestSuite("./test/integration/...", timeout)

	// Categorize tests
	categories := categorizeTests(allResults.Output)

	return IntegrationTestResults{
		TestSuiteResults: allResults,
		Categories:       categories,
	}
}

func categorizeTests(output string) TestCategoryResults {
	categories := TestCategoryResults{}

	// Define test patterns for each category
	mpcPatterns := []string{
		"TestMPC", "TestAllMPCFunctions", "TestMPCFunction",
	}
	pqPatterns := []string{
		"TestPQ", "TestPQEndToEnd", "TestPQMultiple", "TestPQDuplicate", "TestPQMode", "TestPQZK", "TestPQProtocol", "TestPQCoordinator",
	}
	protocolPatterns := []string{
		"TestFullProtocolFlow", "TestMultipleParticipants", "TestDuplicatePseudonym", "TestSessionNotInitialized",
		"TestHandle", "TestRegister",
	}
	unlinkabilityPatterns := []string{
		"TestUnlinkability",
	}
	distributionPatterns := []string{
		"TestDistribute", "TestGetResult", "TestRetry", "TestHasDistribution", "TestGetDistribution",
	}
	resultQueryPatterns := []string{
		"TestResultQuery",
	}
	handlersPatterns := []string{
		"TestHandle", "TestRegister",
	}
	sessionPatterns := []string{
		"TestSessionStatus", "TestSessionCancellation", "TestSessionDeadline",
	}

	// Count tests in each category
	categories.MPC = countCategoryTests(output, mpcPatterns)
	categories.PostQuantum = countCategoryTests(output, pqPatterns)
	categories.Protocol = countCategoryTests(output, protocolPatterns)
	categories.Unlinkability = countCategoryTests(output, unlinkabilityPatterns)
	categories.Distribution = countCategoryTests(output, distributionPatterns)
	categories.ResultQuery = countCategoryTests(output, resultQueryPatterns)
	categories.Handlers = countCategoryTests(output, handlersPatterns)
	categories.Session = countCategoryTests(output, sessionPatterns)

	return categories
}

func countCategoryTests(output string, patterns []string) CategoryStats {
	stats := CategoryStats{}
	lines := strings.Split(output, "\n")

	testMap := make(map[string]string) // Track tests: name -> status (empty, PASS, FAIL, SKIP)

	for _, line := range lines {
		// Check for test run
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

		// Check for test results - look for PASS/FAIL/SKIP lines that contain the test name
		for testName, status := range testMap {
			if status == "RUNNING" {
				// Check if this line contains the test name and a result marker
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

	// If we found tests but no results (e.g., build failure), mark as failed
	if stats.Total > 0 && stats.Passed == 0 && stats.Failed == 0 && stats.Skipped == 0 {
		// Check if there's a build failure
		if strings.Contains(output, "build failed") || strings.Contains(output, "undefined:") {
			stats.Failed = stats.Total
		}
	}

	return stats
}

func extractTestName(line string) string {
	// Extract test name from "=== RUN   TestName" or "=== RUN   TestName/Subtest"
	re := regexp.MustCompile(`=== RUN\s+(Test[^\s/]+)`)
	matches := re.FindStringSubmatch(line)
	if len(matches) > 1 {
		return matches[1]
	}
	return ""
}

func generateCoverage(outPath, htmlPath string) error {
	// Generate coverage profile for all tests (no time limit; same as main test run default).
	cmd := exec.Command("go", "test", "-timeout", "0", "-coverprofile", outPath, "./test/...")
	if err := cmd.Run(); err != nil {
		return err
	}

	// Generate HTML coverage
	cmd = exec.Command("go", "tool", "cover", "-html", outPath, "-o", htmlPath)
	return cmd.Run()
}

func countTests(output string) int {
	// Count "=== RUN" lines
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
	// Count "--- PASS:" lines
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
	// Count "--- FAIL:" lines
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
	// Count "--- SKIP:" lines
	count := 0
	lines := strings.Split(output, "\n")
	for _, line := range lines {
		if strings.Contains(line, "--- SKIP:") {
			count++
		}
	}
	return count
}

func saveTestResults(outputDir string, results *TestResults) error {
	if err := os.MkdirAll(outputDir, 0755); err != nil {
		return err
	}

	// Save JSON summary
	jsonPath := filepath.Join(outputDir, "test_summary.json")
	jsonData, err := json.MarshalIndent(results, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(jsonPath, jsonData, 0644); err != nil {
		return err
	}

	// Save unit test output
	unitPath := filepath.Join(outputDir, "unit_tests.txt")
	if err := os.WriteFile(unitPath, []byte(results.UnitTests.Output), 0644); err != nil {
		return err
	}

	// Save integration test output
	integrationPath := filepath.Join(outputDir, "integration_tests.txt")
	if err := os.WriteFile(integrationPath, []byte(results.IntegrationTests.Output), 0644); err != nil {
		return err
	}

	// Save text summary
	summaryPath := filepath.Join(outputDir, "test_summary.txt")
	var summary strings.Builder
	summary.WriteString("=== UMPC Test Results Summary ===\n\n")
	summary.WriteString(fmt.Sprintf("Timestamp: %s\n\n", results.Timestamp))
	summary.WriteString(fmt.Sprintf("Total Tests: %d\n", results.TotalTests))
	summary.WriteString(fmt.Sprintf("Passed: %d\n", results.PassedTests))
	summary.WriteString(fmt.Sprintf("Failed: %d\n", results.FailedTests))
	if results.SkippedTests > 0 {
		summary.WriteString(fmt.Sprintf("Skipped: %d\n", results.SkippedTests))
	}
	summary.WriteString(fmt.Sprintf("\nUnit Tests: "))
	if results.UnitTests.Passed {
		summary.WriteString("[PASS]\n")
	} else {
		summary.WriteString(fmt.Sprintf("[FAIL] %s\n", results.UnitTests.Error))
	}

	summary.WriteString(fmt.Sprintf("\nIntegration Tests:\n"))
	summary.WriteString(fmt.Sprintf("  Overall: "))
	if results.IntegrationTests.Passed {
		summary.WriteString("[PASS]\n")
	} else {
		summary.WriteString(fmt.Sprintf("[FAIL] %s\n", results.IntegrationTests.Error))
	}

	// Add category breakdown
	cat := results.IntegrationTests.Categories
	summary.WriteString(fmt.Sprintf("\n  Categories:\n"))
	summary.WriteString(fmt.Sprintf("    MPC: %d passed, %d failed, %d skipped\n", cat.MPC.Passed, cat.MPC.Failed, cat.MPC.Skipped))
	summary.WriteString(fmt.Sprintf("    Post-Quantum: %d passed, %d failed, %d skipped\n", cat.PostQuantum.Passed, cat.PostQuantum.Failed, cat.PostQuantum.Skipped))
	summary.WriteString(fmt.Sprintf("    Protocol Flow: %d passed, %d failed, %d skipped\n", cat.Protocol.Passed, cat.Protocol.Failed, cat.Protocol.Skipped))
	summary.WriteString(fmt.Sprintf("    Unlinkability: %d passed, %d failed, %d skipped\n", cat.Unlinkability.Passed, cat.Unlinkability.Failed, cat.Unlinkability.Skipped))
	summary.WriteString(fmt.Sprintf("    Distribution: %d passed, %d failed, %d skipped\n", cat.Distribution.Passed, cat.Distribution.Failed, cat.Distribution.Skipped))
	summary.WriteString(fmt.Sprintf("    Result Query: %d passed, %d failed, %d skipped\n", cat.ResultQuery.Passed, cat.ResultQuery.Failed, cat.ResultQuery.Skipped))
	summary.WriteString(fmt.Sprintf("    Handlers: %d passed, %d failed, %d skipped\n", cat.Handlers.Passed, cat.Handlers.Failed, cat.Handlers.Skipped))
	summary.WriteString(fmt.Sprintf("    Session Management: %d passed, %d failed, %d skipped\n", cat.Session.Passed, cat.Session.Failed, cat.Session.Skipped))

	summary.WriteString(fmt.Sprintf("\nOverall Status: "))
	if results.AllPassed {
		summary.WriteString("[PASS]\n")
	} else {
		summary.WriteString("[FAIL]\n")
	}

	return os.WriteFile(summaryPath, []byte(summary.String()), 0644)
}
