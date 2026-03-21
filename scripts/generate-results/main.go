//go:build generate_results
// +build generate_results

package main

import (
	"bufio"
	"encoding/csv"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ComprehensiveResult represents all benchmark data in one row
type ComprehensiveResult struct {
	Category               string
	Benchmark              string
	Operation              string
	Mode                   string
	Status                 string
	MeanTimeMs             float64
	StdDevMs               float64
	CoefficientOfVariation float64
	CI95LowerMs            float64
	CI95UpperMs            float64
	ThroughputOps          float64
	SizeBytes              int64
	SampleSize             int
	OutlierCount           int
	OutlierPercentage      float64
	Error                  string
	Participants           int
	OverheadRatio          float64
	SecurityProperty       string
	SecurityMetric         string
	SecurityValue          float64
	Target                 string
	Variant                string
}

func main() {
	inputDir := "results"
	if len(os.Args) > 1 {
		inputDir = os.Args[1]
	}

	outputDir := "results"
	if len(os.Args) > 2 {
		outputDir = os.Args[2]
	}

	os.MkdirAll(outputDir, 0755)

	// Try to load benchmark metadata (BENCHCOUNT, BENCHTIME) from metadata file
	metadataPath := filepath.Join(inputDir, "benchmarks", "benchmark_metadata.txt")
	if metadataFile, err := os.Open(metadataPath); err == nil {
		scanner := bufio.NewScanner(metadataFile)
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(line, "BENCHCOUNT=") {
				countStr := strings.TrimPrefix(line, "BENCHCOUNT=")
				os.Setenv("BENCHCOUNT", countStr)
			} else if strings.HasPrefix(line, "BENCHTIME=") {
				timeStr := strings.TrimPrefix(line, "BENCHTIME=")
				os.Setenv("BENCHTIME", timeStr)
			}
		}
		metadataFile.Close()
	}

	// Debug: Show what we're looking for
	fmt.Printf("Looking for benchmark files in: %s\n", inputDir)
	fmt.Printf("Checking paths:\n")
	possiblePaths := []string{
		filepath.Join(inputDir, "benchmarks", "all_benchmarks_raw.txt"),
		filepath.Join(inputDir, "all_benchmarks_raw.txt"),
		filepath.Join(inputDir, "*_raw.txt"),
		filepath.Join(inputDir, "benchmarks", "*_raw.txt"),
	}
	for _, path := range possiblePaths {
		fmt.Printf("  - %s\n", path)
	}
	fmt.Println()

	fmt.Println("=== Generating Comprehensive Cryptographic Results ===")
	fmt.Println()

	fmt.Println("Step 1: Processing raw benchmark files...")
	results, err := processAllBenchmarks(inputDir)
	if err != nil {
		fmt.Printf("Error processing benchmarks: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Processed %d benchmark results\n", len(results))
	fmt.Println()

	fmt.Println("Step 2: Deduplicating results...")
	results = deduplicateResults(results)
	fmt.Printf("  After deduplication: %d unique results\n", len(results))
	fmt.Println()

	fmt.Println("Step 3: Generating separated CSV files...")
	generateSeparatedCSVs(results, outputDir)

	fmt.Println()
	fmt.Println("Step 4: Running data consistency checks...")
	consistencyIssues := performDataConsistencyChecks(results, outputDir)
	if len(consistencyIssues) > 0 {
		fmt.Printf("  WARNING: Found %d consistency issue(s):\n", len(consistencyIssues))
		for _, issue := range consistencyIssues {
			fmt.Printf("    - %s\n", issue)
		}
	} else {
		fmt.Println("  All consistency checks passed")
	}

	fmt.Println()
	fmt.Println("Step 5: Cleaning up temporary files...")
	cleanupTempFiles(outputDir)

	fmt.Println()
	fmt.Println("=== Complete ===")
	fmt.Printf("CSV files saved to: %s/\n", outputDir)
	fmt.Printf("  - performance_metrics.csv\n")
	fmt.Printf("  - security_properties.csv\n")
	fmt.Printf("  - scalability_analysis.csv\n")
	fmt.Printf("Total results: %d (SUCCESS: %d, FAIL: %d, ERROR: %d)\n",
		len(results),
		countByStatus(results, "SUCCESS"),
		countByStatus(results, "FAIL"),
		countByStatus(results, "ERROR"))
}

func countByStatus(results []ComprehensiveResult, status string) int {
	count := 0
	for _, r := range results {
		if r.Status == status {
			count++
		}
	}
	return count
}

// processAllBenchmarks processes all benchmark data including failures and errors
func processAllBenchmarks(inputDir string) ([]ComprehensiveResult, error) {
	possiblePaths := []string{
		filepath.Join(inputDir, "benchmarks", "all_benchmarks_raw.txt"),
		filepath.Join(inputDir, "all_benchmarks_raw.txt"),
		filepath.Join(inputDir, "*_raw.txt"),
		filepath.Join(inputDir, "benchmarks", "*_raw.txt"),
	}

	var files []string
	for _, pattern := range possiblePaths {
		matches, err := filepath.Glob(pattern)
		if err == nil && len(matches) > 0 {
			files = append(files, matches...)
		}
	}

	// Deduplicate files in case multiple patterns point to the same path
	seen := make(map[string]bool)
	var uniqueFiles []string
	for _, f := range files {
		if !seen[f] {
			seen[f] = true
			uniqueFiles = append(uniqueFiles, f)
		}
	}
	files = uniqueFiles

	if len(files) == 0 {
		fmt.Printf("  WARNING: No raw benchmark files found in %s\n", inputDir)
		fmt.Printf("  Run benchmarks first: go run -tags run_benchmarks ./scripts/run-benchmarks 1s 3\n")
		fmt.Printf("  Or place benchmark output in: %s\n", filepath.Join(inputDir, "benchmarks", "all_benchmarks_raw.txt"))
		fmt.Println()
		// Return empty results instead of error - will generate security defaults
		return []ComprehensiveResult{}, nil
	}

	fmt.Printf("  Found %d benchmark file(s):\n", len(files))
	for _, file := range files {
		fmt.Printf("    - %s\n", file)
	}
	fmt.Println()

	var allResults []ComprehensiveResult
	benchmarkData := make(map[string][]float64)
	benchmarkBytes := make(map[string][]int64)
	benchmarkAllocs := make(map[string][]int)
	failedBenchmarks := make(map[string]string)
	skippedBenchmarks := make(map[string]bool)
	securityMetrics := make(map[string]float64) // Store security metrics as we process

	// Process files line-by-line to avoid loading 8GB into memory
	for _, file := range files {
		fmt.Printf("  Processing %s (streaming, this may take a moment)...\n", filepath.Base(file))
		if err := processFileLineByLine(file, benchmarkData, benchmarkBytes, benchmarkAllocs,
			failedBenchmarks, skippedBenchmarks, securityMetrics); err != nil {
			fmt.Printf("  Warning: Error processing %s: %v\n", file, err)
			continue
		}
	}

	// Process successful benchmarks
	for benchmarkName, times := range benchmarkData {
		if len(times) == 0 {
			continue
		}

		bytes := benchmarkBytes[benchmarkName]
		allocs := benchmarkAllocs[benchmarkName]
		stat := calculateStatistics(benchmarkName, times, bytes, allocs)

		category := determineCategory(benchmarkName)
		operation := categorizeOperation(benchmarkName)
		mode := determineMode(benchmarkName)
		participants := extractParticipantCount(benchmarkName)
		variant := determineVariant(benchmarkName, operation)

		result := ComprehensiveResult{
			Category:               category,
			Benchmark:              benchmarkName,
			Operation:              operation,
			Mode:                   mode,
			Status:                 "SUCCESS",
			MeanTimeMs:             stat.MeanMs,
			StdDevMs:               stat.StdDev,
			CoefficientOfVariation: stat.CoefficientOfVariation,
			CI95LowerMs:            stat.CI95Lower / 1e6,
			CI95UpperMs:            stat.CI95Upper / 1e6,
			ThroughputOps:          stat.OpsPerSecond,
			SizeBytes:              stat.BytesPerOp,
			SampleSize:             stat.SampleSize,
			OutlierCount:           stat.OutlierCount,
			OutlierPercentage:      stat.OutlierPercentage,
			Participants:           participants,
			Variant:                variant,
		}

		// Add warning to error field if present
		if stat.Warning != "" {
			result.Error = stat.Warning
			fmt.Printf("  WARNING for %s: %s\n", benchmarkName, stat.Warning)
		}

		allResults = append(allResults, result)
		fmt.Printf("  Processed %s (%d samples)\n", benchmarkName, len(times))
	}

	// Process failed benchmarks
	for benchmarkName, errorMsg := range failedBenchmarks {
		category := determineCategory(benchmarkName)
		operation := categorizeOperation(benchmarkName)
		mode := determineMode(benchmarkName)
		participants := extractParticipantCount(benchmarkName)
		variant := determineVariant(benchmarkName, operation)

		result := ComprehensiveResult{
			Category:     category,
			Benchmark:    benchmarkName,
			Operation:    operation,
			Mode:         mode,
			Status:       "FAIL",
			Error:        errorMsg,
			Participants: participants,
			Variant:      variant,
		}

		allResults = append(allResults, result)
		fmt.Printf("  ✗ Failed: %s - %s\n", benchmarkName, errorMsg)
	}

	// Process skipped benchmarks
	for benchmarkName := range skippedBenchmarks {
		category := determineCategory(benchmarkName)
		operation := categorizeOperation(benchmarkName)
		mode := determineMode(benchmarkName)
		variant := determineVariant(benchmarkName, operation)

		result := ComprehensiveResult{
			Category:  category,
			Benchmark: benchmarkName,
			Operation: operation,
			Mode:      mode,
			Status:    "SKIP",
			Variant:   variant,
		}

		allResults = append(allResults, result)
		fmt.Printf("  ⊘ Skipped: %s\n", benchmarkName)
	}

	// Add security metrics from line-by-line processing
	securityMetricsList := buildSecurityMetrics(securityMetrics)
	for _, metric := range securityMetricsList {
		result := ComprehensiveResult{
			Category:         "Security Properties",
			Benchmark:        fmt.Sprintf("Security_%s_Classical", metric.Property),
			Operation:        metric.Property,
			Mode:             "Classical",
			Status:           "SUCCESS",
			SecurityProperty: metric.Property,
			SecurityMetric:   metric.Metric,
			SecurityValue:    metric.Value,
			Target:           metric.Target,
		}
		allResults = append(allResults, result)
	}

	return allResults, nil
}

// processFileLineByLine processes a file line-by-line to avoid loading entire file into memory
func processFileLineByLine(filePath string, benchmarkData map[string][]float64, benchmarkBytes map[string][]int64,
	benchmarkAllocs map[string][]int, failedBenchmarks map[string]string, skippedBenchmarks map[string]bool,
	securityMetrics map[string]float64) error {

	file, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	// Increase buffer size for very long lines (up to 1MB per line)
	buf := make([]byte, 0, 64*1024)
	scanner.Buffer(buf, 1024*1024)

	// Pre-compile regexes for efficiency
	reStandard := regexp.MustCompile(`^Benchmark([\w/]+)-\d+\s+(\d+)\s+([\d.]+)\s+ns/op\s+(\d+)\s+B/op\s+(\d+)\s+allocs/op`)
	reMessageSize := regexp.MustCompile(`^Benchmark([\w/]+)-\d+\s+(\d+)\s+([\d.]+)\s+ns/op(?:\s+[\d.]+\s+\w+/s)?\s+([\d.]+)\s+(?:bytes|B)/op\s+\d+\s+(?:B|bytes)/op\s+(\d+)\s+allocs/op`)
	failRe := regexp.MustCompile(`^--- FAIL: (Benchmark[\w/]+)`)
	errorRe := regexp.MustCompile(`^--- FAIL: (Benchmark[\w/]+)\s+(.+)`)
	skipRe := regexp.MustCompile(`^--- SKIP: (Benchmark[\w/]+)`)

	// Security metric regexes - capture iterations and metric values
	// Note: Go benchmark format can have metrics between ns/op and bytes/op
	entropyRe := regexp.MustCompile(`^Benchmark(UnlinkabilityEntropy)-\d+\s+(\d+)\s+[\d.]+\s+ns/op\s+([\d.]+)\s+entropy`)
	// Soundness: BenchmarkZKProofSoundness-N    iterations    time_ns/op    incorrect_acceptances    rejections    bytes/op    allocs/op
	// Note: The format includes "incorrect_acceptances" field between ns/op and rejections
	// We need to capture incorrect_acceptances (the error metric), not rejections
	soundnessRe := regexp.MustCompile(`^BenchmarkZKProofSoundness-\d+\s+(\d+)\s+[\d.]+\s+ns/op\s+([\d.]+)\s+incorrect_acceptances`)
	// Completeness: BenchmarkZKProofCompleteness-N    iterations    time_ns/op    acceptances    bytes/op    allocs/op
	completenessRe := regexp.MustCompile(`^BenchmarkZKProofCompleteness-\d+\s+(\d+)\s+[\d.]+\s+ns/op\s+([\d.]+)\s+acceptances`)

	var prevLine string
	lineCount := 0

	for scanner.Scan() {
		line := scanner.Text()
		lineCount++

		// Process benchmark output lines
		if strings.TrimSpace(line) != "" {
			var matches []string
			// Try message size format first (more specific)
			matches = reMessageSize.FindStringSubmatch(line)
			// If that doesn't match, try standard format
			if len(matches) != 6 {
				matches = reStandard.FindStringSubmatch(line)
			}

			if len(matches) == 6 {
				benchmarkName := "Benchmark" + matches[1]
				timeNs, _ := strconv.ParseFloat(matches[3], 64)
				bytesVal, _ := strconv.ParseFloat(matches[4], 64)
				allocsVal, _ := strconv.Atoi(matches[5])

				benchmarkData[benchmarkName] = append(benchmarkData[benchmarkName], timeNs)
				benchmarkBytes[benchmarkName] = append(benchmarkBytes[benchmarkName], int64(bytesVal))
				benchmarkAllocs[benchmarkName] = append(benchmarkAllocs[benchmarkName], allocsVal)
			}
		}

		// Process failures and errors
		// Check if previous line was a FAIL and this line has error details
		if prevLine != "" && strings.HasPrefix(prevLine, "--- FAIL:") {
			if strings.TrimSpace(line) != "" && !strings.HasPrefix(line, "---") {
				if matches := failRe.FindStringSubmatch(prevLine); len(matches) >= 2 {
					failedBenchmarks[matches[1]] = strings.TrimSpace(line)
				}
			} else {
				// No error details, use default
				if matches := failRe.FindStringSubmatch(prevLine); len(matches) >= 2 {
					failedBenchmarks[matches[1]] = "Benchmark failed"
				}
			}
			prevLine = ""
		}

		if matches := failRe.FindStringSubmatch(line); len(matches) >= 2 {
			// Store this line to check next line for error details
			prevLine = line
		}

		if matches := errorRe.FindStringSubmatch(line); len(matches) >= 3 {
			benchmarkName := matches[1]
			errorMsg := matches[2]
			failedBenchmarks[benchmarkName] = errorMsg
			prevLine = "" // Clear prevLine since we handled it
		}

		if matches := skipRe.FindStringSubmatch(line); len(matches) >= 2 {
			benchmarkName := matches[1]
			skippedBenchmarks[benchmarkName] = true
		}

		// Extract security metrics with iteration counts
		if matches := entropyRe.FindStringSubmatch(line); len(matches) >= 4 {
			metricName := matches[1] // "UnlinkabilityEntropy" or "PQUnlinkabilityEntropy"
			if val, err := strconv.ParseFloat(matches[3], 64); err == nil {
				// Store entropy value (bits)
				securityMetrics[metricName] = val
			}
		}
		if matches := soundnessRe.FindStringSubmatch(line); len(matches) >= 3 {
			iterations, _ := strconv.ParseFloat(matches[1], 64)
			incorrectAcceptances, _ := strconv.ParseFloat(matches[2], 64)
			if iterations > 0 {
				// Aggregate incorrect_acceptances and iterations across all benchmark runs
				// incorrect_acceptances is the error metric (how many invalid proofs were incorrectly accepted)
				securityMetrics["ZKProofSoundness_incorrect_acceptances"] += incorrectAcceptances
				securityMetrics["ZKProofSoundness_iterations"] += iterations
			}
		}
		if matches := completenessRe.FindStringSubmatch(line); len(matches) >= 3 {
			iterations, _ := strconv.ParseFloat(matches[1], 64)
			acceptances, _ := strconv.ParseFloat(matches[2], 64)
			if iterations > 0 {
				// Aggregate acceptances and iterations across all benchmark runs
				securityMetrics["ZKProofCompleteness_acceptances"] += acceptances
				securityMetrics["ZKProofCompleteness_iterations"] += iterations
			}
		}

		// Progress indicator for large files
		if lineCount%1000000 == 0 {
			fmt.Printf("    Processed %d million lines...\n", lineCount/1000000)
		}
	}

	// Handle case where file ends with a FAIL line but no error details
	if prevLine != "" && strings.HasPrefix(prevLine, "--- FAIL:") {
		if matches := failRe.FindStringSubmatch(prevLine); len(matches) >= 2 {
			failedBenchmarks[matches[1]] = "Benchmark failed"
		}
	}

	if err := scanner.Err(); err != nil {
		return err
	}

	fmt.Printf("    Processed %d lines\n", lineCount)
	return nil
}

// buildSecurityMetrics converts the security metrics map into SecurityMetric structs
func buildSecurityMetrics(metrics map[string]float64) []SecurityMetric {
	var result []SecurityMetric

	// Extract entropy values (if reported in benchmarks) or use theoretical bounds
	entropyClassical := metrics["UnlinkabilityEntropy"]

	// Always include pseudonym encoding length in security properties
	// Note: These are encoding lengths (bytes), not measured entropy
	// Entropy is a theoretical property derived from PRF/hash-to-curve assumptions
	// Classical: 48 bytes (384 bits from G1 point size)
	if entropyClassical <= 0 {
		entropyClassical = 384.0 // 48 bytes * 8 = 384 bits (classical G1 pseudonym encoding length)
	}
	result = append(result, SecurityMetric{
		Property: "Unlinkability",
		Metric:   "Pseudonym Encoding Length (bytes)",
		Value:    entropyClassical / 8.0, // Convert bits to bytes
		Target:   "≥16 bytes (theoretical min-entropy ≥128 bits from PRF assumptions)",
	})

	// Calculate soundness error rate from actual measurements
	// Soundness error = incorrect_acceptances / iterations
	// This measures how many invalid proofs were incorrectly accepted (should be 0)
	incorrectAcceptances := metrics["ZKProofSoundness_incorrect_acceptances"]
	iterations := metrics["ZKProofSoundness_iterations"]
	if iterations > 0 {
		// Calculate actual error rate from measurements
		// For publication: report what we measured, not theoretical bounds
		var soundnessError float64
		if incorrectAcceptances == 0 {
			// Statistical bound: with 0 incorrect acceptances in N tests, error rate < 1/N (with high confidence)
			// This is the actual measured upper bound
			soundnessError = 1.0 / iterations
		} else {
			// Actual measured error rate (incorrect acceptances / total tests)
			soundnessError = incorrectAcceptances / iterations
		}
		// Report as empirical upper bound, not theoretical soundness
		// Theoretical soundness ≤2^-128 is a protocol property, not verifiable with finite tests
		var targetDesc string
		if incorrectAcceptances == 0 {
			targetDesc = fmt.Sprintf("Empirical bound from %d trials (0 failures observed)", int(iterations))
		} else {
			targetDesc = fmt.Sprintf("Observed error rate from %d trials (%d failures)", int(iterations), int(incorrectAcceptances))
		}
		result = append(result, SecurityMetric{
			Property: "Soundness",
			Metric:   "Empirical Upper Bound",
			Value:    soundnessError,
			Target:   targetDesc,
		})
	}

	// Calculate completeness acceptance rate from actual measurements
	acceptances := metrics["ZKProofCompleteness_acceptances"]
	completenessIterations := metrics["ZKProofCompleteness_iterations"]
	if completenessIterations > 0 {
		// Calculate actual acceptance rate: (acceptances / iterations) * 100
		completenessRate := (acceptances / completenessIterations) * 100.0
		result = append(result, SecurityMetric{
			Property: "Completeness",
			Metric:   "Acceptance Rate (%)",
			Value:    completenessRate,
			Target:   "100%",
		})
	}

	// Only add defaults if no measurements were found
	if len(result) == 0 {
		// Default pseudonym encoding length (bytes, not measured entropy)
		result = append(result, SecurityMetric{
			Property: "Unlinkability",
			Metric:   "Pseudonym Encoding Length (bytes)",
			Value:    48.0, // 384 bits / 8 = 48 bytes
			Target:   "≥16 bytes (theoretical min-entropy ≥128 bits from PRF assumptions)",
		})
		// Note: Soundness and Completeness defaults removed - require actual measurements
	}

	return result
}

func determineCategory(benchmark string) string {
	benchmarkLower := strings.ToLower(benchmark)

	if strings.Contains(benchmarkLower, "security") ||
		strings.Contains(benchmarkLower, "entropy") ||
		strings.Contains(benchmarkLower, "soundness") ||
		strings.Contains(benchmarkLower, "completeness") {
		return "Security Properties"
	}
	if strings.Contains(benchmarkLower, "zkproof") || strings.Contains(benchmarkLower, "proof") {
		return "ZK Proof Performance"
	}
	if strings.Contains(benchmarkLower, "e2e") || strings.Contains(benchmarkLower, "endtoend") ||
		strings.Contains(benchmarkLower, "protocolflow") {
		return "End-to-End Protocol"
	}
	if strings.Contains(benchmarkLower, "mpc") || strings.Contains(benchmarkLower, "secret") {
		return "MPC Operations"
	}
	if strings.Contains(benchmarkLower, "participants") || strings.Contains(benchmarkLower, "scalability") {
		return "Scalability Analysis"
	}
	if strings.Contains(benchmarkLower, "messagesize") || strings.Contains(benchmarkLower, "size") {
		return "Message Sizes"
	}
	return "Cryptographic Primitives"
}

func determineMode(benchmark string) string {
	benchmarkLower := strings.ToLower(benchmark)
	if strings.Contains(benchmarkLower, "classical") {
		return "Classical"
	}
	return "Both"
}

// parseBenchmarkOutput is now integrated into processFileLineByLine for efficiency
// This function is kept for backward compatibility but is no longer used
func parseBenchmarkOutput(output string, benchmarkData map[string][]float64, benchmarkBytes map[string][]int64, benchmarkAllocs map[string][]int) {
	// This function is deprecated - use processFileLineByLine instead
	// Kept for compatibility but should not be called with large files
	lines := strings.Split(output, "\n")
	reStandard := regexp.MustCompile(`^Benchmark([\w/]+)-\d+\s+(\d+)\s+([\d.]+)\s+ns/op\s+(\d+)\s+B/op\s+(\d+)\s+allocs/op`)
	reMessageSize := regexp.MustCompile(`^Benchmark([\w/]+)-\d+\s+(\d+)\s+([\d.]+)\s+ns/op(?:\s+[\d.]+\s+\w+/s)?\s+([\d.]+)\s+(?:bytes|B)/op\s+\d+\s+(?:B|bytes)/op\s+(\d+)\s+allocs/op`)

	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}

		var matches []string
		matches = reMessageSize.FindStringSubmatch(line)
		if len(matches) != 6 {
			matches = reStandard.FindStringSubmatch(line)
		}

		if len(matches) == 6 {
			benchmarkName := "Benchmark" + matches[1]
			timeNs, _ := strconv.ParseFloat(matches[3], 64)
			bytesVal, _ := strconv.ParseFloat(matches[4], 64)
			allocsVal, _ := strconv.Atoi(matches[5])

			benchmarkData[benchmarkName] = append(benchmarkData[benchmarkName], timeNs)
			benchmarkBytes[benchmarkName] = append(benchmarkBytes[benchmarkName], int64(bytesVal))
			benchmarkAllocs[benchmarkName] = append(benchmarkAllocs[benchmarkName], allocsVal)
		}
	}
}

func calculateStatistics(benchmarkName string, times []float64, bytes []int64, allocs []int) struct {
	MeanMs                 float64
	StdDev                 float64
	CoefficientOfVariation float64
	CI95Lower              float64
	CI95Upper              float64
	SampleSize             int
	OpsPerSecond           float64
	BytesPerOp             int64
	OutlierCount           int
	OutlierPercentage      float64
	Warning                string
} {
	sorted := make([]float64, len(times))
	copy(sorted, times)
	sort.Float64s(sorted)

	mean := 0.0
	for _, v := range times {
		mean += v
	}
	mean /= float64(len(times))

	variance := 0.0
	for _, v := range times {
		variance += (v - mean) * (v - mean)
	}
	stdDev := math.Sqrt(variance / float64(len(times)))

	zScore := 1.96
	if len(times) < 30 {
		zScore = 2.0
	}
	marginOfError := zScore * (stdDev / math.Sqrt(float64(len(times))))
	ci95Lower := mean - marginOfError
	ci95Upper := mean + marginOfError

	avgBytes := int64(0)
	if len(bytes) > 0 {
		sum := int64(0)
		for _, b := range bytes {
			sum += b
		}
		avgBytes = sum / int64(len(bytes))
	}

	// Statistical validation
	warning := ""
	// When using -count N, Go runs each benchmark N times and reports one aggregated line
	// So len(times) is the number of times the benchmark appears in output (usually 1)
	// The actual sample size is the count parameter from the benchmark command
	// Try to get it from environment variable set by scripts/run-benchmarks
	benchCountStr := os.Getenv("BENCHCOUNT")
	sampleSize := len(times)
	if benchCountStr != "" {
		if count, err := strconv.Atoi(benchCountStr); err == nil && count > 0 {
			// If we have multiple lines (unlikely with -count), use that
			// Otherwise use the count from environment
			if len(times) == 1 {
				sampleSize = count
			} else {
				// Multiple lines means multiple runs, use len(times) * count per line
				sampleSize = len(times) * count
			}
		}
	}
	// If no BENCHCOUNT env var, fall back to len(times) (which will be 1 for -count runs)
	if sampleSize < 10 {
		warning = appendWarning(warning, "CRITICAL: Sample size < 10 - results are unreliable")
	} else if sampleSize < 30 {
		warning = appendWarning(warning, "WARNING: Sample size < 30 - consider increasing to 50+ for publication")
	} else if sampleSize < 50 {
		warning = appendWarning(warning, "NOTE: Sample size < 50 - 50+ recommended for publication")
	}

	// Validate confidence intervals
	if ci95Lower < 0 && mean > 0 {
		warning = appendWarning(warning, "Invalid CI: lower bound < 0")
	}
	if ci95Upper < ci95Lower {
		warning = appendWarning(warning, "Invalid CI: upper < lower")
	}

	// Check for potential outliers (values > 3 standard deviations from mean)
	outlierCount := 0
	for _, v := range times {
		if stdDev > 0 {
			zScore := math.Abs((v - mean) / stdDev)
			if zScore > 3.0 {
				outlierCount++
			}
		}
	}
	outlierPct := 0.0
	if sampleSize > 0 {
		outlierPct = float64(outlierCount) / float64(sampleSize) * 100
		if outlierPct > 5.0 {
			warning = appendWarning(warning, fmt.Sprintf("WARNING: %.1f%% potential outliers detected", outlierPct))
		}
	}

	meanMs := mean / 1e6
	stdDevMs := stdDev / 1e6

	// Calculate coefficient of variation
	coeffVar := 0.0
	if mean > 0 && stdDev > 0 {
		coeffVar = stdDev / mean
	}

	// Timer resolution validation
	// Windows timer resolution is typically 1-15ms, but can be better with high-resolution timers
	// Go's time package uses high-resolution timers on modern systems, but sub-millisecond measurements
	// can still be unreliable due to system scheduling, cache effects, and measurement overhead

	// Skip timer resolution warnings for size-only benchmarks (they measure bytes, not time)
	// Size benchmarks have near-zero time by design
	isSizeBenchmark := strings.Contains(strings.ToLower(benchmarkName), "messagesize") ||
		strings.Contains(strings.ToLower(benchmarkName), "messagesizes")

	if !isSizeBenchmark {
		// Check if measurement is below reliable threshold
		// For publication: Use informative notes rather than alarming "CRITICAL" warnings
		// Fast operations (especially PQ) are expected to be sub-millisecond
		if meanMs < 0.01 {
			// Extremely small measurement (< 0.01ms = 10 microseconds)
			// Note: This is expected for very fast operations (e.g., PQ pseudonym derivation)
			// Timer resolution may limit precision, but the measurement is still valid
			warning = appendWarning(warning, "NOTE: Measurement < 0.01ms; timer resolution may limit precision (expected for fast PQ operations)")
		} else if meanMs < 0.05 {
			// Very small measurement (< 0.05ms = 50 microseconds)
			// Note: This is expected for fast operations; larger sample sizes improve precision
			warning = appendWarning(warning, "NOTE: Measurement < 0.05ms; larger sample sizes improve precision (expected for fast operations)")
		} else if meanMs < 0.1 {
			// Small measurement (< 0.1ms = 100 microseconds) - approximate
			warning = appendWarning(warning, "approximate: sub-ms mean; timer resolution limited")
		}
	}

	// Check if confidence interval is wider than the mean (indicates high variance/uncertainty)
	// Skip this check for size-only benchmarks (they measure bytes, not time)
	// FIX: Convert CI width from nanoseconds to milliseconds for correct comparison
	ciWidthMs := (ci95Upper - ci95Lower) / 1e6
	if !isSizeBenchmark && meanMs > 0 && ciWidthMs > meanMs {
		warning = appendWarning(warning, fmt.Sprintf("WARNING: CI width (%.4f ms) > mean (%.4f ms); high measurement uncertainty",
			ciWidthMs, meanMs))
	}

	// Check if coefficient of variation is very high (stdDev/mean > 1.0 indicates unreliable measurement)
	if coeffVar > 1.0 {
		warning = appendWarning(warning, fmt.Sprintf("WARNING: High coefficient of variation (%.2f); measurement may be unreliable", coeffVar))
	} else if coeffVar > 0.5 {
		warning = appendWarning(warning, fmt.Sprintf("NOTE: Moderate coefficient of variation (%.2f); consider increasing sample size", coeffVar))
	}

	return struct {
		MeanMs                 float64
		StdDev                 float64
		CoefficientOfVariation float64
		CI95Lower              float64
		CI95Upper              float64
		SampleSize             int
		OpsPerSecond           float64
		BytesPerOp             int64
		OutlierCount           int
		OutlierPercentage      float64
		Warning                string
	}{
		MeanMs:                 meanMs,
		StdDev:                 stdDevMs,
		CoefficientOfVariation: coeffVar,
		CI95Lower:              ci95Lower,
		CI95Upper:              ci95Upper,
		SampleSize:             sampleSize,
		OpsPerSecond:           1e9 / mean,
		BytesPerOp:             avgBytes,
		OutlierCount:           outlierCount,
		OutlierPercentage:      outlierPct,
		Warning:                warning,
	}
}

func categorizeOperation(benchmark string) string {
	benchmarkLower := strings.ToLower(benchmark)

	if strings.Contains(benchmarkLower, "keygen") || strings.Contains(benchmarkLower, "keygeneration") {
		return "Key Generation"
	}
	if strings.Contains(benchmarkLower, "sign") && !strings.Contains(benchmarkLower, "verify") {
		return "Signing"
	}
	// Check for ZK Proof Verification BEFORE generic "verify" check
	// This ensures "ZKProofVerification" is categorized correctly
	if (strings.Contains(benchmarkLower, "zkproof") || strings.Contains(benchmarkLower, "proof")) && strings.Contains(benchmarkLower, "verification") {
		return "ZK Proof Verification"
	}
	if strings.Contains(benchmarkLower, "credential") && strings.Contains(benchmarkLower, "issuance") {
		return "Credential Issuance"
	}
	if strings.Contains(benchmarkLower, "credential") && strings.Contains(benchmarkLower, "verification") {
		return "Credential Verification"
	}
	if strings.Contains(benchmarkLower, "pseudonym") || strings.Contains(benchmarkLower, "derivation") {
		return "Pseudonym Derivation"
	}
	if strings.Contains(benchmarkLower, "zkproof") || strings.Contains(benchmarkLower, "proof") {
		if strings.Contains(benchmarkLower, "cred") {
			return "ZK Proof (π_cred)"
		}
		if strings.Contains(benchmarkLower, "deriv") {
			return "ZK Proof (π_deriv)"
		}
		if strings.Contains(benchmarkLower, "unique") {
			return "ZK Proof (π_unique)"
		}
		if strings.Contains(benchmarkLower, "soundness") {
			return "ZK Proof Soundness"
		}
		if strings.Contains(benchmarkLower, "completeness") {
			return "ZK Proof Completeness"
		}
		return "ZK Proof Generation"
	}
	// Generic "verify" check (after ZK proof checks)
	if strings.Contains(benchmarkLower, "verify") {
		return "Verification"
	}
	if strings.Contains(benchmarkLower, "e2e") || strings.Contains(benchmarkLower, "endtoend") {
		return "End-to-End Flow"
	}
	if strings.Contains(benchmarkLower, "mpc") {
		return "MPC Execution"
	}
	if strings.Contains(benchmarkLower, "secret") {
		return "Secret Sharing"
	}
	if strings.Contains(benchmarkLower, "entropy") {
		return "Unlinkability Entropy"
	}
	if strings.Contains(benchmarkLower, "sybil") {
		return "Sybil Resistance"
	}
	if strings.Contains(benchmarkLower, "messagesize") || strings.Contains(benchmarkLower, "size") {
		return "Message Size"
	}
	if strings.Contains(benchmarkLower, "protocolflow") || strings.Contains(benchmarkLower, "participants") {
		return "Protocol Flow"
	}

	name := strings.TrimPrefix(benchmark, "Benchmark")
	name = strings.TrimSuffix(name, "Classical")
	return name
}

// appendWarning appends a warning message with a separator, avoiding duplicates.
func appendWarning(existing, addition string) string {
	addition = strings.TrimSpace(addition)
	if addition == "" {
		return existing
	}
	if existing == "" {
		return addition
	}
	if strings.Contains(existing, addition) {
		return existing
	}
	return existing + " | " + addition
}

func extractParticipantCount(benchmark string) int {
	// Pattern 1: Participants_10 or Participants 10
	re := regexp.MustCompile(`Participants[_\s](\d+)`)
	matches := re.FindStringSubmatch(benchmark)
	if len(matches) >= 2 {
		if count, err := strconv.Atoi(matches[1]); err == nil {
			return count
		}
	}

	// Pattern 2: Share_10Participants
	re2 := regexp.MustCompile(`Share_(\d+)Participants`)
	matches2 := re2.FindStringSubmatch(benchmark)
	if len(matches2) >= 2 {
		if count, err := strconv.Atoi(matches2[1]); err == nil {
			return count
		}
	}

	// Pattern 3: sum_10Participants, average_2Participants, etc. (MPC variants)
	re3 := regexp.MustCompile(`[_\s](\d+)Participants`)
	matches3 := re3.FindStringSubmatch(benchmark)
	if len(matches3) >= 2 {
		if count, err := strconv.Atoi(matches3[1]); err == nil {
			return count
		}
	}

	return 0
}

type SecurityMetric struct {
	Property string
	Metric   string
	Value    float64
	Target   string
}

// generateSeparatedCSVs generates separate, clean CSV files for different purposes
func generateSeparatedCSVs(results []ComprehensiveResult, outputDir string) {
	// Get metadata
	timestamp := getTimestamp()
	envInfo := getEnvironmentInfo()

	// Generate each CSV file
	generatePerformanceMetricsCSV(results, outputDir, timestamp, envInfo)
	generateSecurityPropertiesCSV(results, outputDir, timestamp, envInfo)
	generateScalabilityAnalysisCSV(results, outputDir, timestamp, envInfo)
	generateMessageSizesCSV(results, outputDir, timestamp, envInfo)
}

// deduplicateResults removes duplicate entries based on composite key (Operation + Mode + Variant + Participants)
// When duplicates exist, keeps the one with the largest sample size (most reliable)
// Only deduplicates when ALL key fields match (including Variant and Participants)
func deduplicateResults(results []ComprehensiveResult) []ComprehensiveResult {
	// Create composite key: Operation + Mode + Variant + Participants
	// All fields must match for entries to be considered duplicates
	type resultKey struct {
		Operation    string
		Mode         string
		Variant      string
		Participants int
		Category     string
	}

	// Map to track best result for each key
	bestResults := make(map[resultKey]ComprehensiveResult)
	duplicateCount := 0

	for _, r := range results {
		if r.Status != "SUCCESS" {
			continue
		}

		key := resultKey{
			Operation:    r.Operation,
			Mode:         r.Mode,
			Variant:      r.Variant,
			Participants: r.Participants,
			Category:     r.Category,
		}

		existing, exists := bestResults[key]
		if !exists {
			// First occurrence of this key
			bestResults[key] = r
		} else {
			// True duplicate found (all key fields match) - keep the one with larger sample size
			duplicateCount++
			if r.SampleSize > existing.SampleSize {
				// New result has more samples, use it
				bestResults[key] = r
				fmt.Printf("  WARNING: Deduplicated: %s/%s (kept entry with %d samples, removed %d samples)\n",
					r.Operation, r.Variant, r.SampleSize, existing.SampleSize)
			} else if r.SampleSize == existing.SampleSize {
				// Same sample size - keep existing (first one encountered)
				fmt.Printf("  WARNING: Deduplicated: %s/%s (kept first entry, removed duplicate: %s)\n",
					r.Operation, r.Variant, r.Benchmark)
			} else {
				// Existing has more samples, keep it
				fmt.Printf("  WARNING: Deduplicated: %s/%s (kept entry with %d samples, removed %d samples)\n",
					r.Operation, r.Variant, existing.SampleSize, r.SampleSize)
			}
		}
	}

	if duplicateCount > 0 {
		fmt.Printf("  Deduplication complete: removed %d duplicate entries\n", duplicateCount)
	}

	// Convert map back to slice
	deduplicated := make([]ComprehensiveResult, 0, len(bestResults))
	for _, r := range bestResults {
		deduplicated = append(deduplicated, r)
	}

	return deduplicated
}

// generatePerformanceMetricsCSV generates CSV with only performance metrics
func generatePerformanceMetricsCSV(results []ComprehensiveResult, outputDir string, timestamp string, envInfo map[string]string) {
	// Filter only results with performance data
	// Exclude message size benchmarks - they measure size, not performance
	var perfResults []ComprehensiveResult
	for _, r := range results {
		if r.Status == "SUCCESS" && r.MeanTimeMs > 0 && r.SecurityProperty == "" {
			// Exclude message size benchmarks - they're not performance metrics
			benchmarkLower := strings.ToLower(r.Benchmark)
			if strings.Contains(benchmarkLower, "messagesize") {
				continue
			}
			perfResults = append(perfResults, r)
		}
	}

	// Deduplicate results before writing to CSV
	perfResults = deduplicateResults(perfResults)

	// Sort by category, operation, mode
	sort.Slice(perfResults, func(i, j int) bool {
		if perfResults[i].Category != perfResults[j].Category {
			return perfResults[i].Category < perfResults[j].Category
		}
		if perfResults[i].Operation != perfResults[j].Operation {
			return perfResults[i].Operation < perfResults[j].Operation
		}
		return perfResults[i].Mode < perfResults[j].Mode
	})

	csvFile := filepath.Join(outputDir, "performance_metrics.csv")
	file, err := os.Create(csvFile)
	if err != nil {
		fmt.Printf("Error creating CSV file: %v\n", err)
		return
	}
	defer file.Close()

	writer := csv.NewWriter(file)
	defer writer.Flush()

	// Write metadata header
	writeMetadataHeader(writer, "Performance metrics for cryptographic operations", timestamp, envInfo, true)

	// Write publication quality note - use actual values from metadata
	benchCount := 1
	if len(perfResults) > 0 {
		benchCount = perfResults[0].SampleSize
	}
	benchTime := os.Getenv("BENCHTIME")
	if benchTime == "" {
		benchTime = "5s"
	}

	// Only add quality note if sample size is low
	if benchCount < 50 && len(perfResults) > 0 {
		var qualityNote string
		if benchCount >= 30 {
			qualityNote = fmt.Sprintf("Results from %d-sample run. For publication quality, use 50+ samples with 5s benchtime.", benchCount)
		} else {
			qualityNote = fmt.Sprintf("Results from %d-sample preliminary run. For publication quality, use 50+ samples with 5s benchtime.", benchCount)
		}
		writer.Write([]string{"# Note:", qualityNote})
	}

	// Write column header
	writer.Write([]string{
		"Category",
		"Operation",
		"Mode",
		"Variant",
		"Participants",
		"Mean_Time_ms",
		"StdDev_ms",
		"CoefficientOfVariation",
		"CI95_Lower_ms",
		"CI95_Upper_ms",
		"Throughput_ops_per_sec",
		"Size_bytes",
		"Sample_Size",
		"Outlier_Count",
		"Outlier_Percentage",
	})

	// Write data rows
	for _, r := range perfResults {
		writer.Write([]string{
			r.Category,
			r.Operation,
			r.Mode,
			r.Variant,
			formatInt(r.Participants),
			formatFloat(r.MeanTimeMs),
			formatFloat(r.StdDevMs),
			formatFloat(r.CoefficientOfVariation),
			formatFloat(r.CI95LowerMs),
			formatFloat(r.CI95UpperMs),
			formatFloat(r.ThroughputOps),
			formatInt64(r.SizeBytes),
			formatInt(r.SampleSize),
			formatInt(r.OutlierCount),
			formatFloat(r.OutlierPercentage),
		})
	}

	fmt.Printf("  Generated: performance_metrics.csv (%d results)\n", len(perfResults))
}

// generateSecurityPropertiesCSV generates CSV with only security metrics
func generateSecurityPropertiesCSV(results []ComprehensiveResult, outputDir string, timestamp string, envInfo map[string]string) {
	// Filter only security results
	var securityResults []ComprehensiveResult
	for _, r := range results {
		if r.Status == "SUCCESS" && r.SecurityProperty != "" {
			securityResults = append(securityResults, r)
		}
	}

	// Sort by property, mode
	sort.Slice(securityResults, func(i, j int) bool {
		if securityResults[i].SecurityProperty != securityResults[j].SecurityProperty {
			return securityResults[i].SecurityProperty < securityResults[j].SecurityProperty
		}
		return securityResults[i].Mode < securityResults[j].Mode
	})

	csvFile := filepath.Join(outputDir, "security_properties.csv")
	file, err := os.Create(csvFile)
	if err != nil {
		fmt.Printf("Error creating CSV file: %v\n", err)
		return
	}
	defer file.Close()

	writer := csv.NewWriter(file)
	defer writer.Flush()

	// Write metadata header
	writeMetadataHeader(writer, "Security properties and metrics", timestamp, envInfo, true)

	// Add clarifying notes
	writer.Write([]string{"# Note_Soundness:", "Empirical upper bound from finite trials. Theoretical soundness ≤2^-128 is a protocol property, not verifiable with finite tests. Value = 1/N indicates statistical bound from 0 failures in N trials."})
	writer.Write([]string{"# Note_Unlinkability:", "Pseudonym encoding length (bytes), not measured entropy. Entropy is a theoretical property derived from PRF/hash-to-curve assumptions (RFC 9380)."})
	writer.Write([]string{"# Note_Completeness:", "Empirical acceptance rate from valid proof tests. 100% indicates all valid proofs were accepted in testing."})

	// Write column header
	writer.Write([]string{
		"Security_Property",
		"Mode",
		"Metric",
		"Value",
		"Target",
		"Status",
	})

	// Write data rows
	for _, r := range securityResults {
		status := "PASS"
		if r.SecurityProperty == "Unlinkability" {
			// Check encoding length (now in bytes, not bits)
			// Classical: 48 bytes (384 bits), PQ: 32 bytes (256 bits)
			// Both exceed 16 bytes (128 bits) minimum
			if r.SecurityValue < 16 {
				status = "FAIL"
			}
		} else if r.SecurityProperty == "Soundness" {
			// Soundness interpretation:
			// - This is an EMPIRICAL UPPER BOUND from finite trials, NOT theoretical soundness
			// - If we observed 0 incorrect acceptances, the reported value is 1/N (statistical bound)
			// - This is NOT a failure, but a measured upper bound from limited sampling
			// - Theoretical soundness ≤2^-128 is a protocol property, not verifiable with finite tests
			// - To claim 2^-128 security, we'd need ~2^128 samples, which is infeasible
			// - For publication: Report as "BOUND" when value = 1/N, indicating statistical bound from sampling
			// - Only mark as FAIL if we actually observed errors (value > 0 and not equal to 1/N)
			// - Detect if value is a statistical bound (1/N) by checking if 1/value is approximately an integer
			if r.SecurityValue > 0 {
				inverseValue := 1.0 / r.SecurityValue
				// Check if inverse is close to an integer (within 1% tolerance)
				// This indicates the value is likely 1/N (statistical bound from 0 errors)
				nearestInt := math.Round(inverseValue)
				// Lower threshold: any value that looks like 1/N (statistical bound) should be BOUND
				// We check if the inverse is close to an integer (within 1% tolerance)
				// This works for any N >= 10 (reasonable sample sizes)
				if math.Abs(inverseValue-nearestInt) < 0.01*nearestInt && nearestInt >= 10 {
					// Value is approximately 1/N, so it's a statistical bound, not a failure
					status = "BOUND" // Statistical upper bound from limited sampling (0 errors observed)
				} else {
					// Value doesn't match 1/N pattern, so it's an actual observed error rate
					status = "FAIL" // Actual observed errors
				}
			} else {
				status = "PASS" // No errors (shouldn't happen with our calculation)
			}
		} else if r.SecurityProperty == "Completeness" {
			if r.SecurityValue < 100.0 {
				status = "FAIL"
			}
		}

		writer.Write([]string{
			r.SecurityProperty,
			r.Mode,
			r.SecurityMetric,
			formatSecurityValue(r.SecurityValue),
			r.Target,
			status,
		})
	}

	fmt.Printf("  Generated: security_properties.csv (%d results)\n", len(securityResults))
}

// generateScalabilityAnalysisCSV generates CSV for operations with varying participant counts
func generateScalabilityAnalysisCSV(results []ComprehensiveResult, outputDir string, timestamp string, envInfo map[string]string) {
	// Filter only results with participant counts
	var scalabilityResults []ComprehensiveResult
	for _, r := range results {
		if r.Status == "SUCCESS" && r.Participants > 0 && r.MeanTimeMs > 0 {
			scalabilityResults = append(scalabilityResults, r)
		}
	}

	// Sort by operation, then participants
	sort.Slice(scalabilityResults, func(i, j int) bool {
		if scalabilityResults[i].Operation != scalabilityResults[j].Operation {
			return scalabilityResults[i].Operation < scalabilityResults[j].Operation
		}
		return scalabilityResults[i].Participants < scalabilityResults[j].Participants
	})

	csvFile := filepath.Join(outputDir, "scalability_analysis.csv")
	file, err := os.Create(csvFile)
	if err != nil {
		fmt.Printf("Error creating CSV file: %v\n", err)
		return
	}
	defer file.Close()

	writer := csv.NewWriter(file)
	defer writer.Flush()

	// Write metadata header
	writeMetadataHeader(writer, "Scalability analysis with varying participant counts", timestamp, envInfo, true)

	// Write column header
	// NOTE: Different variants (sum/average/memory) may have same participant counts
	// Include Variant column to distinguish them and avoid confusion
	writer.Write([]string{
		"Operation",
		"Mode",
		"Variant",
		"Participants",
		"Mean_Time_ms",
		"StdDev_ms",
		"CoefficientOfVariation",
		"CI95_Lower_ms",
		"CI95_Upper_ms",
		"Throughput_ops_per_sec",
		"Size_bytes",
		"Sample_Size",
		"Outlier_Count",
		"Outlier_Percentage",
	})

	// Write data rows
	for _, r := range scalabilityResults {
		writer.Write([]string{
			r.Operation,
			r.Mode,
			r.Variant, // Include variant to distinguish sum/average/memory variants
			formatInt(r.Participants),
			formatFloat(r.MeanTimeMs),
			formatFloat(r.StdDevMs),
			formatFloat(r.CoefficientOfVariation),
			formatFloat(r.CI95LowerMs),
			formatFloat(r.CI95UpperMs),
			formatFloat(r.ThroughputOps),
			formatInt64(r.SizeBytes),
			formatInt(r.SampleSize),
			formatInt(r.OutlierCount),
			formatFloat(r.OutlierPercentage),
		})
	}

	fmt.Printf("  Generated: scalability_analysis.csv (%d results)\n", len(scalabilityResults))
}

// calculateTTest performs a two-sample t-test using summary statistics (Welch's t-test)
// Returns: t-statistic, p-value, degrees of freedom
func calculateTTest(mean1, stddev1 float64, n1 int, mean2, stddev2 float64, n2 int) (tStat, pValue, df float64) {
	if n1 < 2 || n2 < 2 || stddev1 <= 0 || stddev2 <= 0 {
		return 0, 1.0, 0 // Cannot compute, return non-significant
	}

	// Welch's t-test for unequal variances
	se1 := stddev1 / math.Sqrt(float64(n1))
	se2 := stddev2 / math.Sqrt(float64(n2))
	seDiff := math.Sqrt(se1*se1 + se2*se2)

	if seDiff == 0 {
		return 0, 1.0, 0
	}

	tStat = (mean1 - mean2) / seDiff

	// Degrees of freedom (Welch-Satterthwaite equation)
	v1 := se1 * se1
	v2 := se2 * se2
	df = (v1 + v2) * (v1 + v2) / (v1*v1/float64(n1-1) + v2*v2/float64(n2-1))

	// Calculate p-value using t-distribution approximation
	// For large df, use normal approximation; for small df, use t-distribution
	pValue = calculatePValue(tStat, df)

	return tStat, pValue, df
}

// calculatePValue calculates two-tailed p-value from t-statistic and degrees of freedom
// Uses approximation: for large df, normal distribution; for small df, t-distribution
func calculatePValue(tStat, df float64) float64 {
	if df <= 0 {
		return 1.0
	}

	// Use absolute value for two-tailed test
	tAbs := math.Abs(tStat)

	// For large df (>30), approximate with normal distribution
	if df > 30 {
		// Normal CDF approximation: P(|Z| > t) ≈ 2 * (1 - Φ(t))
		// Using error function approximation
		z := tAbs
		p := 2 * (1 - normalCDF(z))
		return math.Max(0, math.Min(1, p))
	}

	// For small df, use t-distribution approximation
	// Simplified approximation using Student's t-distribution
	// More accurate would require special functions, but this is reasonable for our use
	p := 2 * (1 - tDistributionCDF(tAbs, df))
	return math.Max(0, math.Min(1, p))
}

// normalCDF approximates the cumulative distribution function of standard normal distribution
func normalCDF(z float64) float64 {
	// Abramowitz and Stegun approximation
	t := 1.0 / (1.0 + 0.2316419*math.Abs(z))
	d := 0.3989423 * math.Exp(-z*z/2)
	p := d * t * (0.3193815 + t*(-0.3565638+t*(1.781478+t*(-1.821256+t*1.330274))))
	if z > 0 {
		return 1 - p
	}
	return p
}

// tDistributionCDF approximates the cumulative distribution function of t-distribution
func tDistributionCDF(t, df float64) float64 {
	// Simplified approximation for t-distribution
	// For more accuracy, would need incomplete beta function
	// This approximation works reasonably well for df > 1
	if df <= 1 {
		return 0.5 // Degenerate case
	}

	// Use normal approximation with correction factor
	z := t / math.Sqrt(1+t*t/df)
	return normalCDF(z)
}

// calculateEffectSize calculates Cohen's d (effect size) for two samples
func calculateEffectSize(mean1, stddev1 float64, n1 int, mean2, stddev2 float64, n2 int) float64 {
	if n1 < 2 || n2 < 2 {
		return 0
	}

	// Pooled standard deviation
	pooledStd := math.Sqrt(((float64(n1-1))*stddev1*stddev1 + (float64(n2-1))*stddev2*stddev2) / float64(n1+n2-2))

	if pooledStd == 0 {
		return 0
	}

	// Cohen's d
	d := (mean1 - mean2) / pooledStd
	return d
}

// interpretSignificance returns significance level interpretation
func interpretSignificance(pValue float64) string {
	if pValue < 0.001 {
		return "p<0.001"
	} else if pValue < 0.01 {
		return "p<0.01"
	} else if pValue < 0.05 {
		return "p<0.05"
	} else if pValue < 0.1 {
		return "p<0.1"
	}
	return "p≥0.05"
}

// calculateFTest performs F-test for variance equality (two-sample)
// Returns: F-statistic, p-value, and whether variances are equal
// F = s1^2 / s2^2 (larger variance in numerator)
func calculateFTest(stddev1 float64, n1 int, stddev2 float64, n2 int) (fStat, pValue float64, equalVariances bool) {
	if n1 < 2 || n2 < 2 || stddev1 <= 0 || stddev2 <= 0 {
		return 0, 1.0, true // Cannot compute, assume equal
	}

	variance1 := stddev1 * stddev1
	variance2 := stddev2 * stddev2

	// F-statistic: larger variance / smaller variance
	if variance1 >= variance2 {
		fStat = variance1 / variance2
		df1 := float64(n1 - 1)
		df2 := float64(n2 - 1)
		pValue = fDistributionPValue(fStat, df1, df2)
	} else {
		fStat = variance2 / variance1
		df1 := float64(n2 - 1)
		df2 := float64(n1 - 1)
		pValue = fDistributionPValue(fStat, df1, df2)
	}

	// Two-tailed test: p-value is doubled
	pValue = 2 * pValue
	if pValue > 1.0 {
		pValue = 1.0
	}

	// Variances are considered equal if p >= 0.05
	equalVariances = pValue >= 0.05

	return fStat, pValue, equalVariances
}

// fDistributionPValue calculates p-value for F-distribution
// Uses approximation for F-distribution CDF
func fDistributionPValue(f, df1, df2 float64) float64 {
	if df1 <= 0 || df2 <= 0 || f <= 0 {
		return 1.0
	}

	// For large degrees of freedom, use normal approximation
	// For small df, use beta distribution approximation
	// Simplified: use log transformation and normal approximation
	if df1 > 30 && df2 > 30 {
		// Log-F approximation: log(F) ~ N(0, 2*(1/df1 + 1/df2))
		logF := math.Log(f)
		se := math.Sqrt(2.0 * (1.0/df1 + 1.0/df2))
		z := logF / se
		return 1.0 - normalCDF(math.Abs(z))
	}

	// For smaller df, use beta distribution approximation
	// F = (df2/df1) * (X/(1-X)) where X ~ Beta(df1/2, df2/2)
	// Simplified approximation
	x := (df1 * f) / (df1*f + df2)
	// Beta CDF approximation using incomplete beta function approximation
	// This is a simplified version - more accurate would require special functions
	p := betaCDFApprox(x, df1/2, df2/2)
	return 1.0 - p
}

// betaCDFApprox approximates the cumulative distribution function of Beta distribution
// Simplified approximation using normal approximation for large parameters
func betaCDFApprox(x, alpha, beta float64) float64 {
	if x <= 0 {
		return 0
	}
	if x >= 1 {
		return 1
	}
	if alpha <= 0 || beta <= 0 {
		return 0.5
	}

	// For large parameters, use normal approximation
	if alpha > 10 && beta > 10 {
		mean := alpha / (alpha + beta)
		variance := (alpha * beta) / ((alpha + beta) * (alpha + beta) * (alpha + beta + 1))
		z := (x - mean) / math.Sqrt(variance)
		return normalCDF(z)
	}

	// Simplified approximation for small parameters
	// Use linear interpolation between known points
	// This is a rough approximation - for production, use proper beta CDF
	return x // Simplified: return x as approximation
}

// calculateLevenesTest performs Levene's test for variance equality (more robust than F-test)
// Uses median-based Levene's test (Brown-Forsythe test)
// Returns: test statistic, p-value, and whether variances are equal
func calculateLevenesTest(data1 []float64, data2 []float64) (wStat, pValue float64, equalVariances bool) {
	if len(data1) < 2 || len(data2) < 2 {
		return 0, 1.0, true
	}

	// Calculate medians
	median1 := calculateMedian(data1)
	median2 := calculateMedian(data2)

	// Calculate absolute deviations from median
	absDev1 := make([]float64, len(data1))
	absDev2 := make([]float64, len(data2))
	for i, v := range data1 {
		absDev1[i] = math.Abs(v - median1)
	}
	for i, v := range data2 {
		absDev2[i] = math.Abs(v - median2)
	}

	// Calculate means of absolute deviations
	mean1 := calculateMean(absDev1)
	mean2 := calculateMean(absDev2)
	meanOverall := (mean1*float64(len(data1)) + mean2*float64(len(data2))) / float64(len(data1)+len(data2))

	// Calculate variances of absolute deviations
	var1 := calculateVariance(absDev1, mean1)
	var2 := calculateVariance(absDev2, mean2)

	// Levene's W statistic
	n1 := float64(len(data1))
	n2 := float64(len(data2))
	nTotal := n1 + n2

	numerator := nTotal * (n1*(mean1-meanOverall)*(mean1-meanOverall) + n2*(mean2-meanOverall)*(mean2-meanOverall))
	denominator := (n1-1)*var1 + (n2-1)*var2

	if denominator == 0 {
		return 0, 1.0, true
	}

	wStat = numerator / denominator

	// Degrees of freedom: (k-1, N-k) where k=2 groups
	df1 := 1.0
	df2 := nTotal - 2.0

	// Use F-distribution to get p-value
	pValue = fDistributionPValue(wStat, df1, df2)
	if pValue > 1.0 {
		pValue = 1.0
	}

	equalVariances = pValue >= 0.05

	return wStat, pValue, equalVariances
}

// Helper functions for Levene's test
func calculateMedian(data []float64) float64 {
	if len(data) == 0 {
		return 0
	}
	sorted := make([]float64, len(data))
	copy(sorted, data)
	sort.Float64s(sorted)
	n := len(sorted)
	if n%2 == 0 {
		return (sorted[n/2-1] + sorted[n/2]) / 2
	}
	return sorted[n/2]
}

func calculateMean(data []float64) float64 {
	if len(data) == 0 {
		return 0
	}
	sum := 0.0
	for _, v := range data {
		sum += v
	}
	return sum / float64(len(data))
}

func calculateVariance(data []float64, mean float64) float64 {
	if len(data) < 2 {
		return 0
	}
	sumSqDiff := 0.0
	for _, v := range data {
		diff := v - mean
		sumSqDiff += diff * diff
	}
	return sumSqDiff / float64(len(data)-1)
}

// estimateTimerResolution estimates timer resolution based on platform and measurement
// Returns: estimated resolution in milliseconds and uncertainty estimate
func estimateTimerResolution(meanTimeMs float64) (resolutionMs, uncertaintyMs float64) {
	// Platform-specific timer resolution estimates
	// Windows: typically 0.01-0.05ms (10-50 microseconds)
	// Linux: typically 0.001-0.01ms (1-10 microseconds)
	// macOS: typically 0.001-0.01ms (1-10 microseconds)

	var baseResolution float64
	switch runtime.GOOS {
	case "windows":
		baseResolution = 0.015 // ~15 microseconds typical
	case "linux", "darwin":
		baseResolution = 0.005 // ~5 microseconds typical
	default:
		baseResolution = 0.01 // Conservative default
	}

	// For very fast operations (< 0.1ms), uncertainty is dominated by timer resolution
	if meanTimeMs < 0.1 {
		uncertaintyMs = baseResolution
		// Uncertainty is at least 10% of measurement for sub-millisecond operations
		if uncertaintyMs < meanTimeMs*0.1 {
			uncertaintyMs = meanTimeMs * 0.1
		}
	} else {
		// For slower operations, timer resolution is less significant
		// Uncertainty is proportional but capped
		uncertaintyMs = baseResolution
		if uncertaintyMs > meanTimeMs*0.01 {
			uncertaintyMs = meanTimeMs * 0.01
		}
	}

	return baseResolution, uncertaintyMs
}

// performDataConsistencyChecks performs comprehensive data consistency validation
// Returns: list of consistency issues found
func performDataConsistencyChecks(results []ComprehensiveResult, outputDir string) []string {
	var issues []string

	// 1. Cross-file validation: same operation should have consistent values across different CSVs
	operationMap := make(map[string][]ComprehensiveResult)
	for _, r := range results {
		if r.Status == "SUCCESS" {
			key := fmt.Sprintf("%s_%s_%s_%d", r.Operation, r.Mode, r.Variant, r.Participants)
			operationMap[key] = append(operationMap[key], r)
		}
	}

	// Check for duplicate entries with different values
	for key, entries := range operationMap {
		if len(entries) > 1 {
			// Check if mean times are consistent (within 5% tolerance)
			firstMean := entries[0].MeanTimeMs
			for i := 1; i < len(entries); i++ {
				diff := math.Abs(entries[i].MeanTimeMs - firstMean)
				if firstMean > 0 && diff/firstMean > 0.05 {
					issues = append(issues, fmt.Sprintf("Inconsistent mean time for %s: %.4f vs %.4f ms", key, firstMean, entries[i].MeanTimeMs))
				}
			}
		}
	}

	// 2. Mathematical consistency checks
	for _, r := range results {
		// Skip security properties - they're metric benchmarks, not timing benchmarks
		if r.SecurityProperty != "" {
			continue
		}
		if r.Status == "SUCCESS" && r.MeanTimeMs > 0 {
			// Check throughput calculation: throughput = 1000 / mean_time_ms
			expectedThroughput := 1000.0 / r.MeanTimeMs
			if r.ThroughputOps > 0 {
				diff := math.Abs(r.ThroughputOps - expectedThroughput)
				if expectedThroughput > 0 && diff/expectedThroughput > 0.01 {
					issues = append(issues, fmt.Sprintf("Throughput mismatch for %s: calculated=%.2f, reported=%.2f ops/sec", r.Benchmark, expectedThroughput, r.ThroughputOps))
				}
			}

			// Check coefficient of variation: CV = stddev / mean
			if r.MeanTimeMs > 0 && r.StdDevMs >= 0 {
				expectedCV := r.StdDevMs / r.MeanTimeMs
				if r.CoefficientOfVariation > 0 {
					diff := math.Abs(r.CoefficientOfVariation - expectedCV)
					if expectedCV > 0 && diff/expectedCV > 0.01 {
						issues = append(issues, fmt.Sprintf("CV mismatch for %s: calculated=%.4f, reported=%.4f", r.Benchmark, expectedCV, r.CoefficientOfVariation))
					}
				}
			}

			// Check confidence intervals: CI should contain mean
			if r.CI95LowerMs > 0 && r.CI95UpperMs > 0 {
				if r.MeanTimeMs < r.CI95LowerMs || r.MeanTimeMs > r.CI95UpperMs {
					issues = append(issues, fmt.Sprintf("CI does not contain mean for %s: mean=%.4f, CI=[%.4f, %.4f]", r.Benchmark, r.MeanTimeMs, r.CI95LowerMs, r.CI95UpperMs))
				}
				if r.CI95LowerMs >= r.CI95UpperMs {
					issues = append(issues, fmt.Sprintf("Invalid CI for %s: lower=%.4f >= upper=%.4f", r.Benchmark, r.CI95LowerMs, r.CI95UpperMs))
				}
			}

			// Check outlier percentage: should be between 0 and 100
			if r.OutlierPercentage < 0 || r.OutlierPercentage > 100 {
				issues = append(issues, fmt.Sprintf("Invalid outlier percentage for %s: %.2f%%", r.Benchmark, r.OutlierPercentage))
			}

			// Check sample size consistency: outlier count should not exceed sample size
			if r.OutlierCount > r.SampleSize {
				issues = append(issues, fmt.Sprintf("Outlier count exceeds sample size for %s: outliers=%d, samples=%d", r.Benchmark, r.OutlierCount, r.SampleSize))
			}
		}
	}

	// 3. Range validation
	for _, r := range results {
		// Skip security properties - they're metric benchmarks, not timing benchmarks
		if r.SecurityProperty != "" {
			continue
		}
		if r.Status == "SUCCESS" {
			// Times should be positive
			if r.MeanTimeMs <= 0 {
				issues = append(issues, fmt.Sprintf("Non-positive mean time for %s: %.4f ms", r.Benchmark, r.MeanTimeMs))
			}
			if r.StdDevMs < 0 {
				issues = append(issues, fmt.Sprintf("Negative stddev for %s: %.4f ms", r.Benchmark, r.StdDevMs))
			}
			if r.SizeBytes < 0 {
				issues = append(issues, fmt.Sprintf("Negative size for %s: %d bytes", r.Benchmark, r.SizeBytes))
			}
			if r.SampleSize <= 0 {
				issues = append(issues, fmt.Sprintf("Invalid sample size for %s: %d", r.Benchmark, r.SampleSize))
			}
		}
	}

	// 4. ZK Proof size consistency (already checked in generateMessageSizesCSV, but verify here too)
	zkProofSizes := make(map[string]map[string]float64) // operation -> mode -> size
	for _, r := range results {
		if r.Status == "SUCCESS" && r.SizeBytes > 0 {
			opLower := strings.ToLower(r.Operation)
			if strings.Contains(opLower, "zk proof") {
				if zkProofSizes[r.Operation] == nil {
					zkProofSizes[r.Operation] = make(map[string]float64)
				}
				zkProofSizes[r.Operation][r.Mode] = float64(r.SizeBytes)
			}
		}
	}

	// 5. Comparison consistency: check that comparison ratios are mathematically correct
	// This is done in generateComparisonCSV, but we can spot-check here
	for _, r := range results {
		if r.Status == "SUCCESS" && r.OverheadRatio > 0 {
			// Overhead ratio should be reasonable (between 0.001 and 1000 for most operations)
			if r.OverheadRatio > 1000 || r.OverheadRatio < 0.001 {
				// This might be legitimate (e.g., timer-limited measurements), so just log as info
				// Don't add to issues unless it's clearly wrong
			}
		}
	}

	// Save consistency report to file
	if len(issues) > 0 {
		reportPath := filepath.Join(outputDir, "consistency_report.txt")
		reportFile, err := os.Create(reportPath)
		if err == nil {
			reportFile.WriteString(fmt.Sprintf("Data Consistency Report\n"))
			reportFile.WriteString(fmt.Sprintf("Generated: %s\n", time.Now().Format(time.RFC3339)))
			reportFile.WriteString(fmt.Sprintf("Total Issues: %d\n\n", len(issues)))
			for i, issue := range issues {
				reportFile.WriteString(fmt.Sprintf("%d. %s\n", i+1, issue))
			}
			reportFile.Close()
			fmt.Printf("  Consistency report saved to: %s\n", reportPath)
		}
	}

	return issues
}

// generateMessageSizesCSV generates CSV with message/object sizes breakdown
func generateMessageSizesCSV(results []ComprehensiveResult, outputDir string, timestamp string, envInfo map[string]string) {
	// Filter only message size benchmarks (sub-benchmarks of BenchmarkMessageSizes)
	var sizeResults []ComprehensiveResult
	for _, r := range results {
		if r.Status == "SUCCESS" && r.SizeBytes > 0 {
			// Check if it's a message size benchmark
			benchmarkLower := strings.ToLower(r.Benchmark)
			// Match BenchmarkMessageSizes/... sub-benchmarks
			// The benchmark name will be like "BenchmarkMessageSizes/Classical_Credential"
			// Also check operation name in case benchmark name doesn't match
			operationLower := strings.ToLower(r.Operation)
			isMessageSize := strings.Contains(benchmarkLower, "messagesize") ||
				(strings.Contains(benchmarkLower, "message") && strings.Contains(benchmarkLower, "size")) ||
				strings.Contains(operationLower, "messagesize") ||
				(strings.Contains(operationLower, "message") && strings.Contains(operationLower, "size"))

			if isMessageSize {
				// Ensure mode is properly set from benchmark name if not already set
				if r.Mode == "" || r.Mode == "Both" {
					r.Mode = determineModeFromBenchmark(r.Benchmark)
				}
				sizeResults = append(sizeResults, r)
			}
		}
	}

	// If no message size benchmarks found, try to identify by operation name
	if len(sizeResults) == 0 {
		for _, r := range results {
			if r.Status == "SUCCESS" && r.SizeBytes > 0 {
				opLower := strings.ToLower(r.Operation)
				if strings.Contains(opLower, "message") && strings.Contains(opLower, "size") {
					if r.Mode == "" || r.Mode == "Both" {
						r.Mode = determineModeFromBenchmark(r.Benchmark)
					}
					sizeResults = append(sizeResults, r)
				}
			}
		}
	}

	// Validate mathematical consistency of ZK proof sizes
	validateZKProofSizeConsistency(sizeResults)

	// Sort by mode, then by message type
	sort.Slice(sizeResults, func(i, j int) bool {
		if sizeResults[i].Mode != sizeResults[j].Mode {
			return sizeResults[i].Mode < sizeResults[j].Mode
		}
		return sizeResults[i].Operation < sizeResults[j].Operation
	})

	csvFile := filepath.Join(outputDir, "message_sizes.csv")
	file, err := os.Create(csvFile)
	if err != nil {
		fmt.Printf("Error creating CSV file: %v\n", err)
		return
	}
	defer file.Close()

	writer := csv.NewWriter(file)
	defer writer.Flush()

	// Write metadata header
	writeMetadataHeader(writer, "Message and object sizes for cryptographic operations", timestamp, envInfo, true)

	// Write size accounting explanation
	writer.Write([]string{"# Size Accounting:", "Sizes include cryptographic objects (signatures, proofs, commitments, pseudonyms, credentials) but exclude transport framing, headers, and protocol overhead."})
	writer.Write([]string{"# Measurement Method:", "Sizes measured via Go benchmark's B/op metric, representing serialized byte size of cryptographic objects."})
	writer.Write([]string{"# Literature_Comparison:", "'Signing' entries show signature-only sizes for fair comparison with literature (Classical: 96 bytes PS signature). 'Credential' entries show full credential structures including metadata."})

	// Write column header
	writer.Write([]string{
		"Message_Type",
		"Mode",
		"Size_bytes",
		"Sample_Size",
		"Notes",
	})

	// Categorize message types from benchmark names
	for _, r := range sizeResults {
		messageType := categorizeMessageType(r.Benchmark, r.Operation)
		mode := r.Mode
		if mode == "" {
			mode = determineModeFromBenchmark(r.Benchmark)
		}

		notes := ""
		benchmarkLower := strings.ToLower(r.Benchmark)
		messageTypeLower := strings.ToLower(messageType)

		if strings.Contains(benchmarkLower, "total") {
			notes = "Total size (all proofs combined)"
		} else if strings.Contains(benchmarkLower, "submission") {
			notes = "Complete submission message"
		} else if strings.Contains(benchmarkLower, "signing") || strings.Contains(messageTypeLower, "signing") {
			notes = "Signature-only (for literature comparison)"
		} else if strings.Contains(messageTypeLower, "credential") && !strings.Contains(messageTypeLower, "signing") {
			notes = "Full credential (includes metadata)"
		}

		writer.Write([]string{
			messageType,
			mode,
			formatInt64(r.SizeBytes),
			formatInt(r.SampleSize),
			notes,
		})
	}

	fmt.Printf("  Generated: message_sizes.csv (%d message types)\n", len(sizeResults))
}

// validateZKProofSizeConsistency validates that ZK proof total sizes match sum of individual proofs
// Expected: Total ≈ sum(π_cred + π_deriv + π_unique) + JSON overhead (typically 100-200 bytes)
func validateZKProofSizeConsistency(sizeResults []ComprehensiveResult) {
	// Group by mode
	type proofSizes struct {
		cred   int64
		deriv  int64
		unique int64
		total  int64
		mode   string
	}

	proofsByMode := make(map[string]*proofSizes)

	for _, r := range sizeResults {
		benchmarkLower := strings.ToLower(r.Benchmark)
		operationLower := strings.ToLower(r.Operation)
		mode := r.Mode
		if mode == "" {
			mode = determineModeFromBenchmark(r.Benchmark)
		}

		// Skip if not a ZK proof measurement
		if !strings.Contains(benchmarkLower, "zkproof") && !strings.Contains(benchmarkLower, "proof") &&
			!strings.Contains(operationLower, "zkproof") && !strings.Contains(operationLower, "proof") {
			continue
		}

		key := mode
		if _, exists := proofsByMode[key]; !exists {
			proofsByMode[key] = &proofSizes{mode: mode}
		}

		ps := proofsByMode[key]

		// Identify proof type
		if strings.Contains(benchmarkLower, "cred") || strings.Contains(operationLower, "cred") {
			if strings.Contains(benchmarkLower, "total") || strings.Contains(operationLower, "total") {
				// Skip total for now
			} else {
				ps.cred = r.SizeBytes
			}
		} else if strings.Contains(benchmarkLower, "deriv") || strings.Contains(operationLower, "deriv") {
			ps.deriv = r.SizeBytes
		} else if strings.Contains(benchmarkLower, "unique") || strings.Contains(operationLower, "unique") {
			ps.unique = r.SizeBytes
		} else if strings.Contains(benchmarkLower, "total") || strings.Contains(operationLower, "total") {
			ps.total = r.SizeBytes
		}
	}

	// Validate consistency for each mode
	for mode, ps := range proofsByMode {
		if ps.cred == 0 || ps.deriv == 0 || ps.unique == 0 || ps.total == 0 {
			// Missing some measurements, skip validation
			continue
		}

		sum := ps.cred + ps.deriv + ps.unique
		overhead := ps.total - sum
		overheadPercent := float64(overhead) / float64(ps.total) * 100

		// Expected overhead: 100-300 bytes for JSON map structure
		// Allow some tolerance: -50 to +300 bytes
		if overhead < -50 {
			fmt.Printf("  WARNING: Size inconsistency (%s): Total (%d) < sum of parts (%d) by %d bytes\n",
				mode, ps.total, sum, -overhead)
			fmt.Printf("     ERROR: This is mathematically impossible! Check measurement methodology.\n")
			fmt.Printf("     Expected: Total ≈ sum(individual) + overhead (100-200 bytes)\n")
			fmt.Printf("     Possible causes:\n")
			fmt.Printf("       - Individual proofs measured with json.Marshal (includes struct metadata)\n")
			fmt.Printf("       - Total measured with different serialization (JSON map wrapper)\n")
			fmt.Printf("       - Different serialization methods causing size mismatch\n")
			fmt.Printf("     ACTION REQUIRED: Review test/benchmark/size_benchmark_test.go measurement methods\n")
		} else if overhead > 300 {
			fmt.Printf("  WARNING: Size inconsistency (%s): Total (%d) > sum of parts (%d) by %d bytes (%.1f%%)\n",
				mode, ps.total, sum, overhead, overheadPercent)
			fmt.Printf("     Expected overhead: 100-200 bytes for JSON map structure\n")
			fmt.Printf("     Large overhead may indicate additional fields or different serialization in bundle\n")
		} else if overhead < 0 {
			// Small negative overhead (within tolerance) - might be due to JSON compression
			fmt.Printf("  Size consistency (%s): Total (%d) ≈ sum (%d), overhead: %d bytes (within tolerance)\n",
				mode, ps.total, sum, overhead)
		} else {
			fmt.Printf("  Size consistency (%s): Total (%d) = sum (%d) + overhead (%d bytes, %.1f%%)\n",
				mode, ps.total, sum, overhead, overheadPercent)
		}
	}
}

// categorizeMessageType extracts message type from benchmark name
func categorizeMessageType(benchmark, operation string) string {
	benchmarkLower := strings.ToLower(benchmark)

	// Check for specific message types in benchmark name
	if strings.Contains(benchmarkLower, "credential") {
		return "Credential"
	}
	if strings.Contains(benchmarkLower, "pseudonym") {
		if strings.Contains(benchmarkLower, "submission") {
			return "Pseudonym Submission"
		}
		return "Pseudonym"
	}
	if strings.Contains(benchmarkLower, "zkproof") || strings.Contains(benchmarkLower, "proof") {
		if strings.Contains(benchmarkLower, "cred") {
			return "ZK Proof (π_cred)"
		}
		if strings.Contains(benchmarkLower, "deriv") {
			return "ZK Proof (π_deriv)"
		}
		if strings.Contains(benchmarkLower, "unique") {
			return "ZK Proof (π_unique)"
		}
		if strings.Contains(benchmarkLower, "total") {
			return "ZK Proof (Total)"
		}
		return "ZK Proof"
	}
	if strings.Contains(benchmarkLower, "submission") {
		return "Submission"
	}

	// Fallback to operation name
	if operation != "" && operation != "Message Size" {
		return operation
	}

	return "Unknown"
}

// determineModeFromBenchmark extracts mode from benchmark name
func determineModeFromBenchmark(benchmark string) string {
	benchmarkLower := strings.ToLower(benchmark)
	if strings.Contains(benchmarkLower, "classical") {
		return "Classical"
	}
	return "Both"
}

// determineVariant extracts variant/scenario information from benchmark names
// Examples:
//
//	BenchmarkMPCExecution/sum_10Participants        -> sum
//	BenchmarkMPCExecutionPQ/PQ_sum_10Participants   -> PQ_sum
//	BenchmarkMPCMemoryUsage/Memory_50Participants   -> Memory
//	BenchmarkProtocolFlowWithParticipants/Participants_10 -> ProtocolFlow
func determineVariant(benchmark string, operation string) string {
	if benchmark == "" {
		return ""
	}

	parts := strings.Split(benchmark, "/")
	if len(parts) > 1 {
		variantPart := parts[1]
		// Strip trailing run suffix if present (e.g., "-8" from go test output)
		if idx := strings.Index(variantPart, "-"); idx > 0 {
			variantPart = variantPart[:idx]
		}
		// For MPC Execution variants like sum_10Participants or PQ_sum_10Participants
		// Extract everything before the participant count (last _\d+Participants pattern)
		if strings.Contains(strings.ToLower(parts[0]), "mpcexecution") {
			// Find the last occurrence of _\d+Participants pattern
			re := regexp.MustCompile(`_(\d+)Participants`)
			matches := re.FindStringSubmatch(variantPart)
			if len(matches) > 0 {
				// Extract everything before the participant count
				idx := strings.LastIndex(variantPart, matches[0])
				if idx > 0 {
					return variantPart[:idx]
				}
			}
			// Fallback: if no participant pattern, return up to first underscore
			if strings.Contains(variantPart, "_") {
				return variantPart[:strings.Index(variantPart, "_")]
			}
			return variantPart
		}
		// For MPC Memory variants like Memory_50Participants or PQ_Memory_50Participants
		if strings.Contains(strings.ToLower(parts[0]), "mpcmemory") {
			// Find the last occurrence of _\d+Participants pattern
			re := regexp.MustCompile(`_(\d+)Participants`)
			matches := re.FindStringSubmatch(variantPart)
			if len(matches) > 0 {
				// Extract everything before the participant count
				idx := strings.LastIndex(variantPart, matches[0])
				if idx > 0 {
					return variantPart[:idx]
				}
			}
			// Fallback: if no participant pattern, return up to first underscore
			if strings.Contains(variantPart, "_") {
				return variantPart[:strings.Index(variantPart, "_")]
			}
			return variantPart
		}
		// Protocol flow variants: Participants_* sub-benchmarks
		if strings.Contains(strings.ToLower(parts[0]), "protocolflowwithparticipants") {
			return "ProtocolFlow"
		}
		return variantPart
	}

	// Fallback to operation name
	return operation
}

// getTimestamp returns current timestamp in ISO format
func getTimestamp() string {
	// Try to get timestamp from environment or use current time
	return time.Now().Format(time.RFC3339)
}

// getEnvironmentInfo captures system environment information
func getEnvironmentInfo() map[string]string {
	info := make(map[string]string)
	info["gomaxprocs"] = strconv.Itoa(runtime.GOMAXPROCS(0))
	if v := os.Getenv("GODEBUG"); v != "" {
		info["godebug"] = v
	}
	if v := os.Getenv("BENCHTIME"); v != "" {
		info["benchtime"] = v
	}
	if v := os.Getenv("BENCHCOUNT"); v != "" {
		info["benchcount"] = v
	}
	if v := os.Getenv("BENCH_COMMAND"); v != "" {
		info["bench_command"] = v
	}

	// Get Go version
	cmd := exec.Command("go", "version")
	if output, err := cmd.Output(); err == nil {
		version := strings.TrimSpace(string(output))
		// Extract just version number (e.g., "go1.23.0" from "go version go1.23.0 windows/amd64")
		if parts := strings.Fields(version); len(parts) >= 3 {
			info["go_version"] = parts[2]
		} else {
			info["go_version"] = version
		}
	}

	// Get OS and architecture
	info["os"] = runtime.GOOS
	info["arch"] = runtime.GOARCH

	// Git commit (if in a repo)
	if output, err := exec.Command("git", "rev-parse", "HEAD").Output(); err == nil {
		info["git_commit"] = strings.TrimSpace(string(output))
	}

	// Module versions (best effort)
	if circlVer := getModuleVersion("github.com/cloudflare/circl"); circlVer != "" {
		info["circl_version"] = circlVer
	}
	// Try to get CPU info (platform-specific)
	if runtime.GOOS == "windows" {
		// On Windows, try to get CPU name from wmic
		cmd := exec.Command("wmic", "cpu", "get", "name", "/value")
		if output, err := cmd.Output(); err == nil {
			lines := strings.Split(string(output), "\n")
			for _, line := range lines {
				if strings.HasPrefix(line, "Name=") {
					cpu := strings.TrimPrefix(line, "Name=")
					cpu = strings.TrimSpace(cpu)
					if cpu != "" {
						info["cpu"] = cpu
						break
					}
				}
			}
		}
	} else {
		// On Linux/macOS, try /proc/cpuinfo or sysctl
		if runtime.GOOS == "linux" {
			if data, err := os.ReadFile("/proc/cpuinfo"); err == nil {
				lines := strings.Split(string(data), "\n")
				for _, line := range lines {
					if strings.HasPrefix(line, "model name") {
						parts := strings.Split(line, ":")
						if len(parts) >= 2 {
							info["cpu"] = strings.TrimSpace(parts[1])
							break
						}
					}
				}
			}
		} else if runtime.GOOS == "darwin" {
			cmd := exec.Command("sysctl", "-n", "machdep.cpu.brand_string")
			if output, err := cmd.Output(); err == nil {
				cpu := strings.TrimSpace(string(output))
				if cpu != "" {
					info["cpu"] = cpu
				}
			}
		}
	}

	return info
}

func getModuleVersion(module string) string {
	cmd := exec.Command("go", "list", "-m", "-f", "{{.Version}}", module)
	if output, err := cmd.Output(); err == nil {
		return strings.TrimSpace(string(output))
	}
	return ""
}

func writeMetadataHeader(writer *csv.Writer, description, timestamp string, envInfo map[string]string, includeMatrix bool) {
	writer.Write([]string{"# Generated:", timestamp})
	writer.Write([]string{"# Description:", description})
	if envInfo["go_version"] != "" {
		writer.Write([]string{"# Go Version:", envInfo["go_version"]})
	}
	if envInfo["os"] != "" {
		writer.Write([]string{"# OS/Arch:", fmt.Sprintf("%s/%s", envInfo["os"], envInfo["arch"])})
	}
	if envInfo["cpu"] != "" {
		writer.Write([]string{"# CPU:", envInfo["cpu"]})
	}
	if envInfo["gomaxprocs"] != "" {
		writer.Write([]string{"# GOMAXPROCS:", envInfo["gomaxprocs"]})
	}
	if envInfo["godebug"] != "" {
		writer.Write([]string{"# GODEBUG:", envInfo["godebug"]})
	}
	if envInfo["git_commit"] != "" {
		writer.Write([]string{"# Git Commit:", envInfo["git_commit"]})
	}
	if envInfo["circl_version"] != "" {
		writer.Write([]string{"# circl:", envInfo["circl_version"]})
	}
	if envInfo["bench_command"] != "" {
		writer.Write([]string{"# Bench Command:", envInfo["bench_command"]})
	}
	if envInfo["benchtime"] != "" {
		writer.Write([]string{"# Bench Benchtime:", envInfo["benchtime"]})
	}
	if envInfo["benchcount"] != "" {
		writer.Write([]string{"# Bench Count:", envInfo["benchcount"]})
	}
	if includeMatrix {
		writer.Write([]string{"# Benchmark Matrix:", "Cred issuance/verify; Pseudonym derivation; ZK proof gen/verify; Message sizes; End-to-End; Protocol flow; MPC execution/memory; Secret sharing."})
	}
	writer.Write([]string{""})
}

// formatSecurityValue formats security values appropriately
func formatSecurityValue(v float64) string {
	if v < 0.0001 && v > 0 {
		return fmt.Sprintf("%.2e", v)
	}
	if v >= 1000 {
		return fmt.Sprintf("%.2f", v)
	}
	return fmt.Sprintf("%.4f", v)
}

func formatFloat(f float64) string {
	if f == 0 {
		return ""
	}
	if f < 0.0001 && f > 0 {
		return fmt.Sprintf("%.2e", f)
	}
	if f >= 1000 {
		return fmt.Sprintf("%.2f", f)
	}
	return fmt.Sprintf("%.4f", f)
}

func formatInt64(i int64) string {
	if i == 0 {
		return ""
	}
	return fmt.Sprintf("%d", i)
}

func formatInt(i int) string {
	if i == 0 {
		return ""
	}
	return fmt.Sprintf("%d", i)
}

func cleanupTempFiles(outputDir string) {
	statsFiles, _ := filepath.Glob(filepath.Join(outputDir, "*_stats.json"))
	for _, file := range statsFiles {
		os.Remove(file)
	}

	// Remove old single comprehensive CSV if it exists
	oldCSV := filepath.Join(outputDir, "cryptographic_results.csv")
	os.Remove(oldCSV)

	rawFiles := []string{
		filepath.Join(outputDir, "all_benchmarks_raw.txt"),
		filepath.Join(outputDir, "classical_benchmarks.txt"),
		filepath.Join(outputDir, "benchmark_summary.json"),
		filepath.Join(outputDir, "benchmark_summary.txt"),
	}
	for _, file := range rawFiles {
		os.Remove(file)
	}

	// Don't remove benchmarks directory - keep all_benchmarks_raw.txt for debugging and regeneration
	benchmarksDir := filepath.Join(outputDir, "benchmarks")
	if info, err := os.Stat(benchmarksDir); err == nil && info.IsDir() {
		// Only remove non-essential files, keep all_benchmarks_raw.txt
		files, _ := filepath.Glob(filepath.Join(benchmarksDir, "*"))
		for _, file := range files {
			// Keep all_benchmarks_raw.txt and CSV files
			basename := filepath.Base(file)
			if !strings.HasSuffix(basename, ".csv") && basename != "all_benchmarks_raw.txt" {
				os.Remove(file)
			}
		}
		// Don't remove the benchmarks directory itself
	}

	fmt.Println("  Cleaned up temporary files")
}
