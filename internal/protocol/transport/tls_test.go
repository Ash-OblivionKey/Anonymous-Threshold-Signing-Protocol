package transport

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidateServerTLSFiles(t *testing.T) {
	t.Run("missing files", func(t *testing.T) {
		if err := ValidateServerTLSFiles("", ""); err == nil {
			t.Fatal("expected error")
		}
		if err := ValidateServerTLSFiles("/nonexistent/cert.pem", "/nonexistent/key.pem"); err == nil {
			t.Fatal("expected error")
		}
	})
	t.Run("existing files", func(t *testing.T) {
		dir := t.TempDir()
		cert := filepath.Join(dir, "c.pem")
		key := filepath.Join(dir, "k.pem")
		if err := os.WriteFile(cert, []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(key, []byte("y"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := ValidateServerTLSFiles(cert, key); err != nil {
			t.Fatal(err)
		}
	})
}

func TestLoadClientTLSConfig(t *testing.T) {
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	// Invalid PEM
	if err := os.WriteFile(ca, []byte("not a cert"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadClientTLSConfig(ca, false); err == nil {
		t.Fatal("expected parse error for bad PEM")
	}
	cfg, err := LoadClientTLSConfig("", true)
	if err != nil || !cfg.InsecureSkipVerify {
		t.Fatalf("insecure: %+v", err)
	}
	cfg2, err := LoadClientTLSConfig("", false)
	if err != nil || cfg2.InsecureSkipVerify {
		t.Fatalf("default client: %+v", cfg2)
	}
}
