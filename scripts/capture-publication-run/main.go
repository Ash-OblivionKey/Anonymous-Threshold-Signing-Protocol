//go:build capture_publication_run
// +build capture_publication_run

// TSIG: captures publication evaluation runs: full stdout/stderr per step under results/<run_timestamp>/
// plus publication_matrix.csv and combined_benchmarks_raw.txt for CSV tooling.
//
// Usage (from repo root):
//
//	go run -tags capture_publication_run ./scripts/capture-publication-run
//	go run -tags capture_publication_run ./scripts/capture-publication-run -skip C-2,C-3
//	go run -tags capture_publication_run ./scripts/capture-publication-run -out /path/to/base

package main

import (
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

type envRecord struct {
	TimestampUTC string `json:"timestamp_utc"`
	Commit       string `json:"git_commit"`
	GoVersion    string `json:"go_version"`
	GOOS         string `json:"goos"`
	GOARCH       string `json:"goarch"`
	NumCPU       int    `json:"num_cpu"`
}

type matrixRow struct {
	ID       string
	Title    string
	Command  string
	ExitCode int
	Duration time.Duration
	LogFile  string
	Status   string
}

func main() {
	outBase := flag.String("out", "results", "base directory; a timestamped subdir is created here (default: results/<UTC-timestamp>/)")
	skipStr := flag.String("skip", "", "comma-separated step IDs to skip (e.g. C-2,C-3)")
	updateRepoBench := flag.Bool("update-repo-benchmarks", false, "copy combined_benchmarks_raw.txt to results/benchmarks/all_benchmarks_raw.txt for make results")
	flag.Parse()

	skip := parseSkipSet(*skipStr)

	ts := time.Now().UTC().Format("2006-01-02_15-04-05")
	runDir := filepath.Join(*outBase, ts)
	logsDir := filepath.Join(runDir, "logs")
	if err := os.MkdirAll(logsDir, 0755); err != nil {
		fmt.Fprintf(os.Stderr, "mkdir: %v\n", err)
		os.Exit(1)
	}

	repoRoot, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "cwd: %v\n", err)
		os.Exit(1)
	}

	env := buildEnvRecord()
	if b, err := json.MarshalIndent(env, "", "  "); err == nil {
		_ = os.WriteFile(filepath.Join(runDir, "environment.json"), b, 0644)
	}

	steps := publicationSteps()
	var rows []matrixRow
	var benchLogPaths []string

	fmt.Printf("Publication capture → %s\n\n", runDir)

	for _, st := range steps {
		if skip[st.ID] {
			rows = append(rows, matrixRow{
				ID: st.ID, Title: st.Title, Command: st.CommandDisplay(),
				ExitCode: -1, LogFile: "", Status: "SKIP",
			})
			fmt.Printf("[%s] SKIP\n", st.ID)
			continue
		}

		if st.ProseOnly {
			msg := st.ProseNote + "\n"
			lp := filepath.Join(logsDir, st.LogName+".txt")
			_ = os.WriteFile(lp, []byte(msg), 0644)
			rows = append(rows, matrixRow{
				ID: st.ID, Title: st.Title, Command: "(prose — see log)",
				ExitCode: 0, Duration: 0, LogFile: relToRepo(repoRoot, lp), Status: "NA",
			})
			fmt.Printf("[%s] NA (prose) → %s\n", st.ID, lp)
			continue
		}

		cmdLine := st.GoArgs()
		logPath := filepath.Join(logsDir, st.LogName+".txt")
		start := time.Now()
		exitCode, combined := runCmd(repoRoot, cmdLine)
		dur := time.Since(start)

		if err := os.WriteFile(logPath, combined, 0644); err != nil {
			fmt.Fprintf(os.Stderr, "write log: %v\n", err)
			os.Exit(1)
		}

		status := "PASS"
		if exitCode != 0 {
			status = "FAIL"
		}
		rows = append(rows, matrixRow{
			ID:       st.ID,
			Title:    st.Title,
			Command:  strings.Join(shellQuoteCmd(cmdLine), " "),
			ExitCode: exitCode,
			Duration: dur,
			LogFile:  relToRepo(repoRoot, logPath),
			Status:   status,
		})

		if st.IsBench {
			benchLogPaths = append(benchLogPaths, logPath)
		}

		fmt.Printf("[%s] %s (exit %d, %s) → %s\n", st.ID, status, exitCode, dur.Round(time.Millisecond), logPath)
		// Mirror a short line to console so runs are not silent failures only.
		if exitCode != 0 {
			tail := combined
			if len(tail) > 400 {
				tail = tail[len(tail)-400:]
			}
			fmt.Printf("    --- tail ---\n%s\n", string(tail))
		}
	}

	if err := writeMatrixCSV(runDir, rows); err != nil {
		fmt.Fprintf(os.Stderr, "csv: %v\n", err)
		os.Exit(1)
	}

	combinedPath := filepath.Join(runDir, "combined_benchmarks_raw.txt")
	if err := combineBenchLogs(combinedPath, benchLogPaths); err != nil {
		fmt.Fprintf(os.Stderr, "combine benches: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("\nWrote %s\n", filepath.Join(runDir, "publication_matrix.csv"))
	fmt.Printf("Wrote %s\n", combinedPath)

	if *updateRepoBench {
		dst := filepath.Join("results", "benchmarks", "all_benchmarks_raw.txt")
		if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
			fmt.Fprintf(os.Stderr, "mkdir benchmarks: %v\n", err)
			os.Exit(1)
		}
		b, err := os.ReadFile(combinedPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read combined: %v\n", err)
			os.Exit(1)
		}
		if err := os.WriteFile(dst, b, 0644); err != nil {
			fmt.Fprintf(os.Stderr, "write %s: %v\n", dst, err)
			os.Exit(1)
		}
		fmt.Printf("Updated %s — run: make results\n", dst)
	} else {
		fmt.Println("Tip: copy combined_benchmarks_raw.txt to results/benchmarks/all_benchmarks_raw.txt, then `make results` for performance_metrics.csv etc.")
	}

	readme := fmt.Sprintf(`Publication run: %s
Root: %s

Files:
  environment.json              — git commit, Go version, GOOS/GOARCH
  publication_matrix.csv        — one row per checklist step (P-1…C-3)
  combined_benchmarks_raw.txt   — concatenation of E-1…E-5 logs for scripts/generate-results
  logs/*.txt                    — full stdout/stderr per step (source of truth)

Use publication_matrix.csv with the log files as your evaluation record.
`, ts, runDir)
	_ = os.WriteFile(filepath.Join(runDir, "README.txt"), []byte(readme), 0644)
}

type stepDef struct {
	ID          string
	Title       string
	LogName     string
	ProseOnly   bool
	ProseNote   string
	IsBench     bool
	GoArgs func() []string
}

func (s stepDef) CommandDisplay() string {
	if s.GoArgs != nil {
		return strings.Join(shellQuoteCmd(s.GoArgs()), " ")
	}
	return ""
}

func publicationSteps() []stepDef {
	benchCount := os.Getenv("PUBLICATION_BENCHCOUNT")
	if benchCount == "" {
		benchCount = "5"
	}
	benchTime := os.Getenv("PUBLICATION_BENCHTIME")
	if benchTime == "" {
		benchTime = "3s"
	}

	return []stepDef{
		{
			ID: "P-1", Title: "Admission — revoked credential rejected", LogName: "01_p1_revoked_admission",
			GoArgs: func() []string {
				return []string{"go", "test", "./test/integration",
					"-run", "TestAdmissionRejectsRevokedCredential",
					"-v", "-count=1"}
			},
		},
		{
			ID: "P-2", Title: "Revocation list updates", LogName: "02_p2_revocation_updates",
			GoArgs: func() []string {
				return []string{"go", "test", "./test/integration",
					"-run", "TestRevocationListUpdates|TestMultipleRevocationScenarios",
					"-v", "-count=1"}
			},
		},
		{
			ID: "P-3", Title: "Prose — honest scope / limitations", LogName: "03_p3_prose_scope",
			ProseOnly: true,
			ProseNote: "No automated command. Source of truth: docs/architecture.md (TSIG: admission plus FROST).\n",
		},
		{
			ID: "E-1", Title: "Identity microbenchmarks", LogName: "04_e1_identity_bench",
			IsBench: true,
			GoArgs: func() []string {
				return []string{"go", "test", "./test/benchmark",
					"-bench", "BenchmarkCredentialIssuanceClassical|BenchmarkCredentialVerificationClassical|BenchmarkPseudonymDerivationClassical|BenchmarkZKProofGenerationClassical|BenchmarkZKProofVerificationClassical|BenchmarkEndToEndFlowClassical",
					"-benchmem", "-count=" + benchCount, "-benchtime=" + benchTime}
			},
		},
		{
			ID: "E-2", Title: "Admission scaling (pseudonym submission path)", LogName: "05_e2_scaling_bench",
			IsBench: true,
			GoArgs: func() []string {
				return []string{"go", "test", "./test/benchmark",
					"-bench", "BenchmarkProtocolFlowWithParticipants",
					"-benchmem", "-count=" + benchCount, "-benchtime=" + benchTime}
			},
		},
		{
			ID: "E-3", Title: "Security / unlinkability microbenchmarks", LogName: "06_e3_security_bench",
			IsBench: true,
			GoArgs: func() []string {
				return []string{"go", "test", "./test/benchmark",
					"-bench", "BenchmarkUnlinkabilityEntropy|BenchmarkSybilResistance|BenchmarkZKProofSoundness",
					"-benchmem", "-count=" + benchCount, "-benchtime=" + benchTime}
			},
		},
		{
			ID: "E-4", Title: "Message sizes", LogName: "07_e4_message_sizes",
			IsBench: true,
			GoArgs: func() []string {
				return []string{"go", "test", "./test/benchmark",
					"-bench", "BenchmarkMessageSizes",
					"-benchmem", "-count=" + benchCount}
			},
		},
		{
			ID: "E-5", Title: "ZK proof completeness / soundness stress", LogName: "08_e5_zkproof_stress",
			IsBench: true,
			GoArgs: func() []string {
				return []string{"go", "test", "./test/benchmark",
					"-bench", "BenchmarkZKProofCompleteness|BenchmarkZKProofSoundness",
					"-benchmem", "-benchtime=20x", "-count=" + benchCount}
			},
		},
		{
			ID: "C-1", Title: "Integration — distribution, handlers, revocation", LogName: "09_c1_integration_core",
			GoArgs: func() []string {
				return []string{"go", "test", "./test/integration",
					"-run", "TestDistribute|TestHandle|TestAdmission|TestRevocation",
					"-count=1", "-timeout=0"}
			},
		},
		{
			ID: "C-2", Title: "Full tree go test ./...", LogName: "10_c2_full_tree",
			GoArgs: func() []string {
				return []string{"go", "test", "./...", "-count=1", "-timeout=0"}
			},
		},
		{
			ID: "C-3", Title: "Handlers — register all + invalid message", LogName: "11_c3_handlers_smoke",
			GoArgs: func() []string {
				return []string{"go", "test", "./test/integration",
					"-run", "TestRegisterAllHandlers|TestHandleInvalidMessage",
					"-v", "-count=1", "-timeout=0"}
			},
		},
	}
}

func parseSkipSet(s string) map[string]bool {
	m := make(map[string]bool)
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(strings.ToUpper(p))
		if p != "" {
			m[p] = true
		}
	}
	return m
}

func buildEnvRecord() envRecord {
	e := envRecord{
		TimestampUTC: time.Now().UTC().Format(time.RFC3339),
		GOOS:         runtime.GOOS,
		GOARCH:       runtime.GOARCH,
		NumCPU:       runtime.NumCPU(),
	}
	if out, err := exec.Command("git", "rev-parse", "HEAD").Output(); err == nil {
		e.Commit = strings.TrimSpace(string(out))
	}
	if out, err := exec.Command("go", "version").Output(); err == nil {
		e.GoVersion = strings.TrimSpace(string(out))
	}
	return e
}

func runCmd(dir string, argv []string) (exitCode int, combined []byte) {
	c := exec.Command(argv[0], argv[1:]...)
	c.Dir = dir
	c.Env = os.Environ()
	out, err := c.CombinedOutput()
	if err != nil {
		if x, ok := err.(*exec.ExitError); ok {
			return x.ExitCode(), out
		}
		return 1, append(out, []byte("\n"+err.Error())...)
	}
	return 0, out
}

func combineBenchLogs(dst string, paths []string) error {
	var b strings.Builder
	for _, p := range paths {
		b.WriteString("\n# --- begin ")
		b.WriteString(filepath.Base(p))
		b.WriteString(" ---\n")
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		b.Write(raw)
		if len(raw) > 0 && raw[len(raw)-1] != '\n' {
			b.WriteByte('\n')
		}
	}
	return os.WriteFile(dst, []byte(b.String()), 0644)
}

func writeMatrixCSV(runDir string, rows []matrixRow) error {
	f, err := os.Create(filepath.Join(runDir, "publication_matrix.csv"))
	if err != nil {
		return err
	}
	defer f.Close()
	w := csv.NewWriter(f)
	_ = w.Write([]string{"id", "title", "command", "exit_code", "duration_ms", "log_file", "status"})
	for _, r := range rows {
		exitStr := fmt.Sprintf("%d", r.ExitCode)
		if r.Status == "SKIP" {
			exitStr = ""
		}
		durMs := ""
		if r.Duration > 0 {
			durMs = fmt.Sprintf("%d", r.Duration.Milliseconds())
		}
		_ = w.Write([]string{
			r.ID, r.Title, r.Command, exitStr, durMs, r.LogFile, r.Status,
		})
	}
	w.Flush()
	return w.Error()
}

func relToRepo(repoRoot, p string) string {
	absPath, err := filepath.Abs(p)
	if err != nil {
		absPath = p
	}
	root, err := filepath.Abs(repoRoot)
	if err != nil {
		root = repoRoot
	}
	rel, err := filepath.Rel(root, absPath)
	if err != nil {
		return filepath.ToSlash(absPath)
	}
	return filepath.ToSlash(rel)
}

func shellQuoteCmd(argv []string) []string {
	out := make([]string, len(argv))
	for i, a := range argv {
		if strings.ContainsAny(a, " \t\n\"") {
			out[i] = `"` + strings.ReplaceAll(a, `"`, `\"`) + `"`
		} else {
			out[i] = a
		}
	}
	return out
}
