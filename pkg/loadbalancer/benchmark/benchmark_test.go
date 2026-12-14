// This file was not reviewed by a human before submission
// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package benchmark_test

import (
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/loadbalancer/benchmark"
	"github.com/cilium/cilium/pkg/time"
)

// TestBenchmark validates that RunBenchmark() compiles and works, but only
// does one iteration and thus this is not a benchmark itself.
// run "go run ./cmd" for a proper benchmark run.
func TestBenchmark(t *testing.T) {
	t.Run("reject mixed policies", func(t *testing.T) {
		require.PanicsWithValue(t, "CLRP and CCLRP workloads cannot be combined", func() {
			benchmark.RunBenchmark(benchmark.Config{ServiceMatcherLRPs: 1, ClusterwideServiceMatcherLRPs: 1})
		})
	})
	// Keep these functional tests from waiting for the production batching interval.
	t.Run("without ServiceMatcher LRP", func(t *testing.T) {
		benchmark.RunBenchmark(benchmark.Config{
			Services:            1,
			EndpointsPerService: 2,
			Iterations:          1,
			ReflectorWaitTime:   10 * time.Millisecond,
			LogLevel:            slog.LevelError,
			Validate:            true,
		})
	})

	t.Run("one ServiceMatcher LRP among services", func(t *testing.T) {
		benchmark.RunBenchmark(benchmark.Config{
			Services:                  3,
			EndpointsPerService:       2,
			Iterations:                1,
			ServiceMatcherLRPs:        1,
			LRPBackends:               1,
			UnmatchedLRPNamespacePods: 2,
			ReflectorWaitTime:         10 * time.Millisecond,
			LogLevel:                  slog.LevelError,
			Validate:                  true,
		})
	})

	t.Run("with ServiceMatcher LRP in shared namespace", func(t *testing.T) {
		benchmark.RunBenchmark(benchmark.Config{
			Services:                         2,
			EndpointsPerService:              2,
			Iterations:                       1,
			ServiceMatcherLRPs:               2,
			LRPBackends:                      2,
			UnmatchedLRPNamespacePods:        1,
			ServiceMatcherLRPSharedNamespace: true,
			ReflectorWaitTime:                10 * time.Millisecond,
			LogLevel:                         slog.LevelError,
			Validate:                         true,
		})
	})

	t.Run("comparable ServiceMatcher LRP", func(t *testing.T) {
		benchmark.RunBenchmark(benchmark.Config{
			Services: 3, EndpointsPerService: 2, Iterations: 2,
			ServiceMatcherLRPs: 2, LRPBackends: 2, UnmatchedLRPNamespacePods: 1,
			ServiceMatcherLRPSharedNamespace: true, LRPComparable: true,
			ReflectorWaitTime: 10 * time.Millisecond, LogLevel: slog.LevelError, Validate: true,
		})
	})

	t.Run("clusterwide ServiceMatcher", func(t *testing.T) {
		benchmark.RunBenchmark(benchmark.Config{
			Services: 3, EndpointsPerService: 2, Iterations: 2,
			ClusterwideServiceMatcherLRPs: 2, ClusterwideLRPBackends: 2, ClusterwideUnmatchedPods: 1,
			ClusterwideSharedNamespace: true,
			ReflectorWaitTime:          10 * time.Millisecond, LogLevel: slog.LevelError, Validate: true,
		})
	})

	t.Run("clusterwide ServiceMatcher separate namespaces", func(t *testing.T) {
		benchmark.RunBenchmark(benchmark.Config{
			Services: 3, EndpointsPerService: 2, Iterations: 2,
			ClusterwideServiceMatcherLRPs: 2, ClusterwideLRPBackends: 2, ClusterwideUnmatchedPods: 1,
			ReflectorWaitTime: 10 * time.Millisecond, LogLevel: slog.LevelError, Validate: true,
		})
	})
}
