//go:build run_benchmarks
// +build run_benchmarks

// Statistical benchmark runner for `make benchmark` / `make results` (TSIG identity + admission benches).

package main

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type BenchmarkResults struct {
	Timestamp       string                 `json:"timestamp"`
	Classical       BenchmarkSuiteResults  `json:"classical"`
	PQ              *BenchmarkSuiteResults `json:"pq,omitempty"`
	AllCompleted    bool                   `json:"all_completed"`
	TotalBenchmarks int                    `json:"total_benchmarks"`
}

type BenchmarkSuiteResults struct {
	Completed bool   `json:"completed"`
	Output    string `json:"output"`
	Error     string `json:"error,omitempty"`
}

func main() {
	// Always save to results/benchmarks/ (temporary location for raw data)
	outputDir := filepath.Join("results", "benchmarks")
	benchtime := "5s" // Default: 5 seconds per benchmark (publication quality - longer for slow benchmarks like Protocol Flow)
	count := 50       // Default: 50 runs (publication quality - minimum for reliable statistics)

	// Allow BENCHTIME/BENCHCOUNT environment overrides (e.g., for metadata propagation)
	if envBT := os.Getenv("BENCHTIME"); envBT != "" {
		benchtime = envBT
	}
	if envBC := os.Getenv("BENCHCOUNT"); envBC != "" {
		if parsedCount, err := strconv.Atoi(envBC); err == nil && parsedCount > 0 {
			count = parsedCount
		}
	}

	if len(os.Args) > 1 {
		benchtime = os.Args[1]
	}
	if len(os.Args) > 2 {
		if parsedCount, err := strconv.Atoi(os.Args[2]); err == nil && parsedCount > 0 {
			count = parsedCount
		}
	}

	results := &BenchmarkResults{
		Timestamp: time.Now().Format(time.RFC3339),
	}

	fmt.Println("=== Running Statistical Benchmarks ===")
	fmt.Printf("Benchmark time per test: %s\n", benchtime)
	fmt.Printf("Number of runs: %d\n", count)
	if count == 1 {
		fmt.Println("WARNING: n=1 is too minimal for statistical validation")
		fmt.Println("   - Stddev / CV need multiple samples (n≥2)")
		fmt.Println("   - Stddev, CV, and outliers will be empty/zero")
		fmt.Println("   - Use 'make all-validate' (2s, 5 runs) for feature verification (~1 hour)")
		fmt.Println("   - Use 'make all' (5s, 50 runs) for publication quality (~7 hours)")
	} else if count < 5 {
		fmt.Println("NOTE: n<5 - minimal validation mode")
		fmt.Println("   - Summary statistics (stddev, CV, outliers) may be unreliable")
		fmt.Println("   - Use 'make all-validate' (2s, 5 runs) for better validation")
		fmt.Println("   - Use 'make all' (5s, 50 runs) for publication quality")
	} else if count < 30 {
		fmt.Println("Validation mode: n≥5 - sufficient for feature verification")
		fmt.Println("   - Summary statistics and CSV consistency checks work (stddev, CV, outliers, CIs)")
		fmt.Println("   - Results may have wider confidence intervals than publication quality")
		fmt.Println("   - For publication: use 'make all' (5s, 50 runs)")
	} else if count < 50 {
		fmt.Println("NOTE: Sample size < 50 - acceptable but 50+ recommended for publication")
	} else {
		fmt.Println("Using publication-quality sample size (50+ runs)")
	}
	fmt.Println("   Note: Protocol Flow benchmarks with 50+ participants are slow and may need longer benchtime")
	if count <= 5 {
		fmt.Printf("Estimated time: ~30-60 minutes (validation mode)\n")
	} else {
		fmt.Printf("Estimated time: %d-%d minutes\n", count/5, count/2)
	}
	fmt.Println("Progress will be shown every 10 seconds...")
	fmt.Println()

	// Run all benchmarks (classical + PQ together) with proper statistical sampling
	fmt.Println("Running all benchmarks with statistical sampling...")
	benchmarkResults := runBenchmarks(benchtime, count)
	results.Classical = benchmarkResults
	results.PQ = &benchmarkResults // Same output for both
	if benchmarkResults.Completed {
		fmt.Println("   [OK] Benchmarks completed")
	} else {
		fmt.Printf("   [WARN] Benchmarks failed: %s\n", benchmarkResults.Error)
	}
	fmt.Println()

	// Calculate summary
	results.TotalBenchmarks = countBenchmarks(results.Classical.Output)
	results.AllCompleted = results.Classical.Completed

	// Print summary
	fmt.Println("=== Benchmark Summary ===")
	fmt.Printf("Total Benchmarks: %d\n", results.TotalBenchmarks)
	if results.AllCompleted {
		fmt.Println("[OK] All benchmarks completed")
	} else {
		fmt.Println("[WARN] Some benchmarks failed or were skipped")
	}
	fmt.Println()
	fmt.Println("Next step: Run 'go run -tags generate_results ./scripts/generate-results' to process results into CSV")
	fmt.Println()

	// Save ONLY raw output (for processing)
	if err := os.MkdirAll(outputDir, 0755); err != nil {
		fmt.Fprintf(os.Stderr, "Error creating directory: %v\n", err)
		os.Exit(1)
	}
	rawPath := filepath.Join(outputDir, "all_benchmarks_raw.txt")
	if err := os.WriteFile(rawPath, []byte(results.Classical.Output), 0644); err != nil {
		fmt.Fprintf(os.Stderr, "Error saving raw output: %v\n", err)
		os.Exit(1)
	}

	// Save metadata file with benchmark parameters for scripts/generate-results
	metadataPath := filepath.Join(outputDir, "benchmark_metadata.txt")
	metadata := fmt.Sprintf("BENCHTIME=%s\nBENCHCOUNT=%d\n", benchtime, count)
	if err := os.WriteFile(metadataPath, []byte(metadata), 0644); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: Could not save metadata to %s: %v\n", metadataPath, err)
	} else {
		fmt.Printf("Benchmark metadata saved to: %s\n", metadataPath)
	}

	fmt.Printf("Raw benchmark output saved to: %s\n", rawPath)
	fmt.Println("Next step: Run 'go run -tags generate_results ./scripts/generate-results' to generate CSV files")
}

func runBenchmarks(benchtime string, count int) BenchmarkSuiteResults {
	// Run benchmark tests with proper statistical sampling
	args := []string{"test", "-bench=.", "-benchmem", "-benchtime=" + benchtime, "-count=" + strconv.Itoa(count), "./test/benchmark/..."}
	cmd := exec.Command("go", args...)

	// Propagate metadata env vars so scripts/generate-results can embed them later
	cmd.Env = append(os.Environ(),
		"BENCHTIME="+benchtime,
		"BENCHCOUNT="+strconv.Itoa(count),
		"BENCH_COMMAND="+strings.Join(append([]string{"go"}, args...), " "),
	)

	// Stream output in real-time to show progress
	cmd.Stderr = os.Stderr // Show errors immediately

	// Create pipe to capture output while showing progress
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return BenchmarkSuiteResults{
			Completed: false,
			Output:    "",
			Error:     err.Error(),
		}
	}

	// Start command
	if err := cmd.Start(); err != nil {
		return BenchmarkSuiteResults{
			Completed: false,
			Output:    "",
			Error:     err.Error(),
		}
	}

	// Read output and show progress
	startTime := time.Now()

	fmt.Println("  Progress: Running benchmarks...")
	fmt.Println("  (Showing progress every 10 seconds - this may take 10-30 minutes)")
	fmt.Println()

	// Start a goroutine to show periodic progress updates
	progressTicker := time.NewTicker(10 * time.Second)
	defer progressTicker.Stop()

	done := make(chan bool)

	go func() {
		for {
			select {
			case <-progressTicker.C:
				elapsed := time.Since(startTime)
				fmt.Printf("  [Progress] Still running... (elapsed: %v)\n", elapsed.Round(time.Second))
			case <-done:
				return
			}
		}
	}()

	// Read all output
	scanner := bufio.NewScanner(stdout)
	var outputBuilder strings.Builder

	for scanner.Scan() {
		line := scanner.Text()
		outputBuilder.WriteString(line)
		outputBuilder.WriteString("\n")
	}

	// Wait for command to finish
	cmd.Wait()

	// Stop progress ticker
	done <- true

	outputStr := outputBuilder.String()
	completed := cmd.ProcessState.ExitCode() == 0
	errorMsg := ""
	if !completed {
		errorMsg = fmt.Sprintf("exit code %d", cmd.ProcessState.ExitCode())
	}

	elapsed := time.Since(startTime)
	fmt.Printf("  [Complete] Finished in %v\n", elapsed.Round(time.Second))
	fmt.Println()

	return BenchmarkSuiteResults{
		Completed: completed,
		Output:    outputStr,
		Error:     errorMsg,
	}
}

func countBenchmarks(output string) int {
	// Count benchmark lines (lines starting with "Benchmark")
	count := 0
	lines := strings.Split(output, "\n")
	for _, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "Benchmark") {
			count++
		}
	}
	return count
}
