//go:build check_prereqs
// +build check_prereqs

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type PrereqCheck struct {
	GoVersion   string   `json:"go_version"`
	GoVersionOK bool     `json:"go_version_ok"`
	AllOK       bool     `json:"all_ok"`
	Errors      []string `json:"errors,omitempty"`
	Warnings    []string `json:"warnings,omitempty"`
	Info        []string `json:"info,omitempty"`
}

func main() {
	check := &PrereqCheck{
		Errors:   []string{},
		Warnings: []string{},
		Info:     []string{},
	}

	fmt.Println("=== Checking UMPC Prerequisites ===")
	fmt.Println()

	// Check Go version
	fmt.Println("1. Checking Go installation...")
	goVersion, err := checkGoVersion()
	if err != nil {
		check.Errors = append(check.Errors, fmt.Sprintf("Go not found: %v", err))
		fmt.Printf("   [FAIL] Go not found: %v\n", err)
	} else {
		check.GoVersion = goVersion
		check.GoVersionOK = isGoVersionOK(goVersion)
		if check.GoVersionOK {
			fmt.Printf("   [OK] Go version: %s\n", goVersion)
		} else {
			check.Warnings = append(check.Warnings, fmt.Sprintf("Go version %s may be too old (requires 1.23+)", goVersion))
			fmt.Printf("   [WARN] Go version: %s (requires 1.23+)\n", goVersion)
		}
	}
	fmt.Println()

	// Report PQ cryptography implementation
	fmt.Println("2. Checking post-quantum cryptography support...")
	fmt.Println("   [OK] Using pure Go ML-DSA implementation (github.com/KarpelesLab/mldsa)")
	check.Info = append(check.Info, "PQ mode: pure Go ML-DSA (no external deps)")
	fmt.Println()

	// Check Go modules
	fmt.Println("3. Checking Go modules...")
	modulesOK, modulesInfo := checkGoModules()
	if modulesOK {
		fmt.Printf("   [OK] Go modules: %s\n", modulesInfo)
		check.Info = append(check.Info, fmt.Sprintf("Go modules: %s", modulesInfo))
	} else {
		check.Warnings = append(check.Warnings, fmt.Sprintf("Go modules: %s", modulesInfo))
		fmt.Printf("   [WARN] Go modules: %s\n", modulesInfo)
		fmt.Println("   [INFO] Run 'go mod download' to ensure all dependencies are available")
	}
	fmt.Println()

	// Check test directories
	fmt.Println("4. Checking test structure...")
	testDirsOK, testDirsInfo := checkTestDirectories()
	if testDirsOK {
		fmt.Printf("   [OK] Test directories: %s\n", testDirsInfo)
		check.Info = append(check.Info, fmt.Sprintf("Test structure: %s", testDirsInfo))
	} else {
		check.Warnings = append(check.Warnings, fmt.Sprintf("Test directories: %s", testDirsInfo))
		fmt.Printf("   [WARN] Test directories: %s\n", testDirsInfo)
	}
	fmt.Println()

	// Determine overall status
	check.AllOK = check.GoVersionOK && len(check.Errors) == 0

	// Print summary
	fmt.Println("=== Summary ===")
	if check.AllOK {
		fmt.Println("[OK] All required prerequisites are met")
		fmt.Println("[OK] Post-quantum mode available (pure Go ML-DSA)")
		if len(check.Warnings) > 0 {
			fmt.Println("[WARN] Some optional prerequisites may be missing")
		}
	} else {
		fmt.Println("[FAIL] Some required prerequisites are missing")
		for _, err := range check.Errors {
			fmt.Printf("  - %s\n", err)
		}
	}
	if len(check.Warnings) > 0 {
		fmt.Println("\n[WARN] Warnings:")
		for _, warn := range check.Warnings {
			fmt.Printf("  - %s\n", warn)
		}
	}
	fmt.Println()

	// Save results
	var outputDir string
	if len(os.Args) > 1 {
		outputDir = os.Args[1]
		// If base directory provided, add timestamp
		if !strings.Contains(outputDir, "_") || len(outputDir) < 10 {
			timestamp := time.Now().Format("2006-01-02_15-04-05")
			outputDir = filepath.Join(outputDir, timestamp)
		}
	} else {
		// Create timestamped directory if not provided
		timestamp := time.Now().Format("2006-01-02_15-04-05")
		outputDir = filepath.Join("results", "check", timestamp)
	}

	if err := saveResults(outputDir, check); err != nil {
		fmt.Printf("Error saving results: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Results saved to: %s\n", outputDir)
}

func checkGoVersion() (string, error) {
	cmd := exec.Command("go", "version")
	output, err := cmd.Output()
	if err != nil {
		return "", err
	}
	version := strings.TrimSpace(string(output))
	// Extract version number (e.g., "go version go1.23.0" -> "go1.23.0")
	parts := strings.Fields(version)
	if len(parts) >= 3 {
		return parts[2], nil
	}
	return version, nil
}

func isGoVersionOK(version string) bool {
	// Check if version is 1.23 or higher
	if strings.HasPrefix(version, "go1.") {
		versionNum := strings.TrimPrefix(version, "go1.")
		// Simple check: if it starts with 23 or higher
		if len(versionNum) >= 2 {
			major := versionNum[:2]
			return major >= "23"
		}
	}
	return false
}

func checkGoModules() (bool, string) {
	// Check if go.mod exists
	if _, err := os.Stat("go.mod"); os.IsNotExist(err) {
		return false, "go.mod not found"
	}

	// Try to verify modules
	cmd := exec.Command("go", "mod", "verify")
	err := cmd.Run()
	if err != nil {
		return false, "modules not verified (run 'go mod download')"
	}

	// Count dependencies
	cmd = exec.Command("go", "list", "-m", "all")
	output, err := cmd.Output()
	if err != nil {
		return true, "modules available (verification skipped)"
	}

	lines := strings.Split(strings.TrimSpace(string(output)), "\n")
	count := len(lines)
	return true, fmt.Sprintf("verified (%d dependencies)", count)
}

func checkTestDirectories() (bool, string) {
	requiredDirs := []string{
		"test/unit",
		"test/integration",
		"test/benchmark",
	}

	missing := []string{}
	for _, dir := range requiredDirs {
		if _, err := os.Stat(dir); os.IsNotExist(err) {
			missing = append(missing, dir)
		}
	}

	if len(missing) > 0 {
		return false, fmt.Sprintf("missing directories: %s", strings.Join(missing, ", "))
	}

	// Count test files
	testFiles := 0
	testDirs := []string{"test/unit", "test/integration"}
	for _, dir := range testDirs {
		entries, readErr := os.ReadDir(dir)
		if readErr == nil {
			for _, entry := range entries {
				if strings.HasSuffix(entry.Name(), "_test.go") {
					testFiles++
				}
			}
		}
	}

	return true, fmt.Sprintf("all directories present (%d test files)", testFiles)
}

func saveResults(outputDir string, check *PrereqCheck) error {
	if err := os.MkdirAll(outputDir, 0755); err != nil {
		return err
	}

	// Save JSON
	jsonPath := filepath.Join(outputDir, "installation_check.json")
	jsonData, err := json.MarshalIndent(check, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(jsonPath, jsonData, 0644); err != nil {
		return err
	}

	// Save text summary
	txtPath := filepath.Join(outputDir, "installation_check.txt")
	var txt strings.Builder
	txt.WriteString("=== UMPC Prerequisites Check ===\n\n")
	txt.WriteString(fmt.Sprintf("Go Version: %s", check.GoVersion))
	if check.GoVersionOK {
		txt.WriteString(" [OK]\n")
	} else {
		txt.WriteString(" [WARN]\n")
	}

	txt.WriteString("Post-Quantum: Pure Go ML-DSA [OK]\n")

	txt.WriteString(fmt.Sprintf("\nOverall Status: "))
	if check.AllOK {
		txt.WriteString("[OK]\n")
	} else {
		txt.WriteString("[FAIL]\n")
	}

	if len(check.Info) > 0 {
		txt.WriteString("\nInformation:\n")
		for _, info := range check.Info {
			txt.WriteString(fmt.Sprintf("  - %s\n", info))
		}
	}

	if len(check.Errors) > 0 {
		txt.WriteString("\nErrors:\n")
		for _, err := range check.Errors {
			txt.WriteString(fmt.Sprintf("  - %s\n", err))
		}
	}
	if len(check.Warnings) > 0 {
		txt.WriteString("\nWarnings:\n")
		for _, warn := range check.Warnings {
			txt.WriteString(fmt.Sprintf("  - %s\n", warn))
		}
	}

	return os.WriteFile(txtPath, []byte(txt.String()), 0644)
}
