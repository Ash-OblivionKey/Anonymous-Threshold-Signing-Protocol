package main

import (
	"fmt"
	"math"
	"time"

	"tsig/internal/crypto/classical"
	"tsig/internal/protocol/tsig"
)

func meanStdMs(ns []int64) (float64, float64) {
	if len(ns) == 0 {
		return 0, 0
	}
	var sum int64
	for _, v := range ns {
		sum += v
	}
	mean := float64(sum) / float64(len(ns)) / 1e6
	if len(ns) < 2 {
		return mean, 0
	}
	var sq float64
	for _, v := range ns {
		d := float64(v)/1e6 - mean
		sq += d * d
	}
	return mean, math.Sqrt(sq / float64(len(ns)-1))
}

func measureIssue(samples int) {
	attr := []byte("tsig-eval")
	epoch := "2026-12"
	pp, issuer, err := tsig.Setup(attr, epoch)
	if err != nil {
		panic(err)
	}
	keyNs := make([]int64, 0, samples)
	issueNs := make([]int64, 0, samples)
	verNs := make([]int64, 0, samples)
	pidNs := make([]int64, 0, samples)
	for i := 0; i < samples; i++ {
		start := time.Now()
		if _, err := classical.GeneratePSKeyPair2(); err != nil {
			panic(err)
		}
		keyNs = append(keyNs, time.Since(start).Nanoseconds())

		start = time.Now()
		cred, _, err := tsig.Issue(pp, issuer)
		if err != nil {
			panic(err)
		}
		issueNs = append(issueNs, time.Since(start).Nanoseconds())

		start = time.Now()
		if !classical.PSVerify2(cred.Sigma, issuer, cred.K, cred.M2) {
			panic("verify failed")
		}
		verNs = append(verNs, time.Since(start).Nanoseconds())

		start = time.Now()
		h, err := classical.HashToG1([]byte(fmt.Sprintf("pid-%d", i)), []byte(tsig.DSTPid))
		if err != nil {
			panic(err)
		}
		_ = classical.ScalarMult(cred.K, h)
		pidNs = append(pidNs, time.Since(start).Nanoseconds())
	}
	printMeanStd := func(name string, ns []int64) {
		mean, std := meanStdMs(ns)
		fmt.Printf("%s_ms=%.4f\n", name, mean)
		fmt.Printf("%s_ms_std=%.4f\n", name, std)
	}
	printMeanStd("keygen", keyNs)
	printMeanStd("issue", issueNs)
	printMeanStd("cred_verify", verNs)
	printMeanStd("pseudonym", pidNs)
}
