//go:build !no_zk_snark && !windows
// +build !no_zk_snark,!windows

package zkproof

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// loadOrInitGroth16KeysInDir uses a POSIX advisory flock on .setup.lock so the lock
// is released when the process exits (SIGKILL/OOM). That avoids orphaned O_EXCL lock
// files that forced other processes to wait for mtime-based stale detection (~25 min).
// Called by both the runtime path (via loadOrInitGroth16KeysClassical) and
// MaterializeGroth16KeysToDir so that all callers share the same flock discipline.
func loadOrInitGroth16KeysInDir(dir string) (nonRevocationKeys, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nonRevocationKeys{}, err
	}

	if keys, err := tryLoadGroth16Keys(dir); err == nil {
		return keys, nil
	}

	lockPath := filepath.Join(dir, ".setup.lock")
	f, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		return nonRevocationKeys{}, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX); err != nil {
		_ = f.Close()
		return nonRevocationKeys{}, fmt.Errorf("groth16 setup flock: %w", err)
	}
	defer func() {
		_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
		_ = f.Close()
		// Best-effort: lock file is only an inode for flock; remove so the cache dir stays tidy.
		_ = os.Remove(lockPath)
	}()

	if keys, err := tryLoadGroth16Keys(dir); err == nil {
		return keys, nil
	}

	return compileAndPersistGroth16KeysIfNeeded(dir)
}

func loadOrInitGroth16KeysClassical() (nonRevocationKeys, error) {
	return loadOrInitGroth16KeysInDir(groth16KeysDir())
}
