//go:build !no_zk_snark && windows
// +build !no_zk_snark,windows

package zkproof

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"
)

// groth16LockHeartbeat: the setup holder refreshes the lock file mtime this
// often so waiters know the process is still alive (compile+setup can take hours
// on slow disks; mtime would otherwise look "stale" while work is still running).
const groth16LockHeartbeat = 4 * time.Minute

// groth16SetupStaleLockAge: if the lock file mtime is older than this, the
// holder is assumed dead (no heartbeat). Must be > groth16LockHeartbeat.
const groth16SetupStaleLockAge = 25 * time.Minute

// groth16WaitMax is how long a waiter waits for another process to finish
// writing keys. Must exceed worst-case compile+setup on slow machines (WSL + /mnt/c).
const groth16WaitMax = 3 * time.Hour

// errGroth16StaleLockRemoved is returned when a stale lock was deleted so the
// caller can retry loadOrInitGroth16KeysClassical and race to create a new lock.
var errGroth16StaleLockRemoved = errors.New("groth16 stale setup lock removed, retry")

// waitForGroth16Keys polls for completed Groth16 artifacts written by a
// concurrent setup process. It stops early in two cases:
//  1. The keys become available (normal case).
//  2. The .setup.lock file disappears or becomes stale (setup process crashed).
func waitForGroth16Keys(dir string, timeout time.Duration) (nonRevocationKeys, error) {
	lockPath := filepath.Join(dir, ".setup.lock")
	deadline := time.Now().Add(timeout)
	lastLog := time.Now()
	log.Printf("tsig: waiting for Groth16 proving keys under %s (another process may be running first-time setup)...", dir)
	for time.Now().Before(deadline) {
		if time.Since(lastLog) >= 60*time.Second {
			log.Printf("tsig: still waiting for Groth16 keys under %s ...", dir)
			lastLog = time.Now()
		}
		if keys, err := tryLoadGroth16Keys(dir); err == nil {
			return keys, nil
		}
		info, err := os.Stat(lockPath)
		if errors.Is(err, os.ErrNotExist) {
			if keys, err := tryLoadGroth16Keys(dir); err == nil {
				return keys, nil
			}
			return nonRevocationKeys{}, fmt.Errorf(
				"groth16 setup lock was removed but valid keys are still not readable under %s (setup may have failed or been interrupted)",
				dir,
			)
		}
		if err == nil && time.Since(info.ModTime()) > groth16SetupStaleLockAge {
			_ = os.Remove(lockPath)
			return nonRevocationKeys{}, fmt.Errorf(
				"%w: groth16 setup lock at %s is stale (>%s old)",
				errGroth16StaleLockRemoved, lockPath, groth16SetupStaleLockAge,
			)
		}
		time.Sleep(100 * time.Millisecond)
	}
	return nonRevocationKeys{}, fmt.Errorf("timeout waiting for Groth16 keys under %s", dir)
}

// loadOrInitGroth16KeysInDir loads CRS from disk or runs compile+setup once per machine.
// Windows uses O_EXCL + polling (no flock on the lock fd in the same portable way).
// Called by both the runtime path (via loadOrInitGroth16KeysClassical) and
// MaterializeGroth16KeysToDir so that all callers share the same locking discipline.
func loadOrInitGroth16KeysInDir(dir string) (nonRevocationKeys, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nonRevocationKeys{}, err
	}

	for {
		if keys, err := tryLoadGroth16Keys(dir); err == nil {
			return keys, nil
		}

		lockPath := filepath.Join(dir, ".setup.lock")
		lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				keys, werr := waitForGroth16Keys(dir, groth16WaitMax)
				if werr != nil {
					if errors.Is(werr, errGroth16StaleLockRemoved) {
						continue
					}
					return nonRevocationKeys{}, werr
				}
				return keys, nil
			}
			return nonRevocationKeys{}, err
		}
		_ = lf.Close()
		return runExclusiveGroth16Setup(dir, lockPath)
	}
}

func loadOrInitGroth16KeysClassical() (nonRevocationKeys, error) {
	return loadOrInitGroth16KeysInDir(groth16KeysDir())
}

func runExclusiveGroth16Setup(dir, lockPath string) (nonRevocationKeys, error) {
	defer func() { _ = os.Remove(lockPath) }()

	_ = os.Chtimes(lockPath, time.Now(), time.Now())
	stopHB := make(chan struct{})
	go func() {
		t := time.NewTicker(groth16LockHeartbeat)
		defer t.Stop()
		for {
			select {
			case <-stopHB:
				return
			case <-t.C:
				_ = os.Chtimes(lockPath, time.Now(), time.Now())
			}
		}
	}()
	defer close(stopHB)

	return compileAndPersistGroth16KeysIfNeeded(dir)
}
