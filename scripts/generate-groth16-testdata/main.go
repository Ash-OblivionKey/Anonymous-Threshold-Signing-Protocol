//go:build !no_zk_snark
// +build !no_zk_snark

// Writes test/testdata/groth16_nonrevocation/ so make test avoids compile+trusted setup.
//
//	go run ./scripts/generate-groth16-testdata
//
// Run from the repository root; requires substantial RAM (same as first-time Groth16 setup).
package main

import (
	"log"
	"os"
	"path/filepath"

	"tsig/internal/identity/zkproof"
)

func main() {
	log.SetPrefix("tsig: generate-groth16-testdata: ")
	log.SetFlags(0)

	wd, err := os.Getwd()
	if err != nil {
		log.Fatal(err)
	}
	out := filepath.Join(wd, "test", "testdata", "groth16_nonrevocation")
	if err := os.MkdirAll(out, 0700); err != nil {
		log.Fatal(err)
	}
	log.Printf("writing Groth16 artifacts to %s ...", out)
	if err := zkproof.MaterializeGroth16KeysToDir(out); err != nil {
		log.Fatal(err)
	}
	log.Printf("done (%s)", out)
}
