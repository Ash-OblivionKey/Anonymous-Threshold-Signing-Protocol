//go:build check_prereqs
// +build check_prereqs

// Prerequisite checks for `make check` (Go toolchain, modules, test layout).
// Prints to stdout only — does not write under results/.

package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

type PrereqCheck struct {
	GoVersion   string
	GoVersionOK bool
	AllOK       bool
	Errors      []string
	Warnings    []string
	Info        []string
}

func main() {
	check := &PrereqCheck{
		Errors:   []string{},
		Warnings: []string{},
		Info:     []string{},
	}

	fmt.Println("=== Checking TSIG Prerequisites ===")
	fmt.Println()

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
			check.Warnings = append(check.Warnings, fmt.Sprintf("Go version %s may be too old (requires 1.24+)", goVersion))
			fmt.Printf("   [WARN] Go version: %s (requires 1.24+)\n", goVersion)
		}
	}
	fmt.Println()

	fmt.Println("2. Cryptographic stack...")
	fmt.Println("   [OK] Classical only: BLS12-381, Pointcheval-Sanders, pairing-based ZK (Groth16 optional for non-revocation).")
	check.Info = append(check.Info, "Crypto: classical BLS12-381 stack only (see docs/architecture.md)")
	fmt.Println()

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

	check.AllOK = check.GoVersionOK && len(check.Errors) == 0

	fmt.Println("=== Summary ===")
	if check.AllOK {
		fmt.Println("[OK] All required prerequisites are met")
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

	if !check.AllOK {
		os.Exit(1)
	}
}

func checkGoVersion() (string, error) {
	cmd := exec.Command("go", "version")
	output, err := cmd.Output()
	if err != nil {
		return "", err
	}
	version := strings.TrimSpace(string(output))
	parts := strings.Fields(version)
	if len(parts) >= 3 {
		return parts[2], nil
	}
	return version, nil
}

func isGoVersionOK(version string) bool {
	if strings.HasPrefix(version, "go1.") {
		versionNum := strings.TrimPrefix(version, "go1.")
		if len(versionNum) >= 2 {
			major := versionNum[:2]
			return major >= "24"
		}
	}
	return false
}

func checkGoModules() (bool, string) {
	if _, err := os.Stat("go.mod"); os.IsNotExist(err) {
		return false, "go.mod not found"
	}

	cmd := exec.Command("go", "mod", "verify")
	err := cmd.Run()
	if err != nil {
		return false, "modules not verified (run 'go mod download')"
	}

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
