// This file was not reviewed by a human before submission
// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package redirectpolicy

import (
	"context"
	"fmt"
	"net/netip"
	"testing"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/hivetest"
	"github.com/cilium/statedb"
	"github.com/stretchr/testify/require"

	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/datapath/tables"
	"github.com/cilium/cilium/pkg/hive"
	slim_corev1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	k8sTables "github.com/cilium/cilium/pkg/k8s/tables"
	"github.com/cilium/cilium/pkg/kpr"
	lb "github.com/cilium/cilium/pkg/loadbalancer"
	"github.com/cilium/cilium/pkg/loadbalancer/writer"
	"github.com/cilium/cilium/pkg/node"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/source"
)

// Benchmark policy compilation with Pods outside the backend namespace. The
// full scan starts with a prebuilt Pod slice and therefore excludes the cost
// of copying all tables in the former controller.
func BenchmarkClusterwidePolicyCompilation(b *testing.B) {
	for _, podCount := range []int{100, 1000, 5000} {
		b.Run(fmt.Sprintf("pods=%d", podCount), func(b *testing.B) {
			var db *statedb.DB
			var w *writer.Writer
			h := hive.New(lb.ConfigCell, node.LocalNodeStoreTestCell, writer.Cell,
				cell.Provide(
					func() cmtypes.ClusterInfo { return cmtypes.ClusterInfo{} },
					func() *option.DaemonConfig { return &option.DaemonConfig{} },
					tables.NewNodeAddressTable, statedb.RWTable[tables.NodeAddress].ToTable,
					source.NewSources, func() kpr.KPRConfig { return kpr.KPRConfig{} },
				),
				cell.Invoke(func(database *statedb.DB, writer *writer.Writer) { db, w = database, writer }),
			)
			log := hivetest.Logger(b)
			require.NoError(b, h.Start(log, context.Background()))
			b.Cleanup(func() { require.NoError(b, h.Stop(log, context.Background())) })
			policies, err := NewCCLRPTable(db)
			require.NoError(b, err)
			lrps, err := NewLRPTable(db)
			require.NoError(b, err)
			skip, err := newDesiredSkipLBTable(db)
			require.NoError(b, err)
			pods, err := k8sTables.NewPodTable(db)
			require.NoError(b, err)
			address := netip.MustParseAddr("169.254.169.254")
			policy := &ClusterwideLocalRedirectPolicy{
				Name: "metadata", BackendNamespace: "backends", AddressMatcher: &address,
				Ports: []clusterwideLocalRedirectPort{{Port: 80, TargetPort: 8080, Protocol: lb.TCP}},
			}
			var podList []k8sTables.LocalPod
			txn := db.WriteTxn(policies, pods)
			_, _, err = policies.Insert(txn, policy)
			require.NoError(b, err)
			for i := 0; i < podCount; i++ {
				pod := k8sTables.LocalPod{Pod: &slim_corev1.Pod{ObjectMeta: slim_metav1.ObjectMeta{Name: fmt.Sprintf("pod-%05d", i), Namespace: "unrelated"}}}
				podList = append(podList, pod)
				_, _, err = pods.Insert(txn, pod)
				require.NoError(b, err)
			}
			txn.Commit()
			c := newCCLRPController(cclrpControllerParams{Policies: policies, LRPs: lrps, SkipLB: skip, Pods: pods, Writer: w, NetNSCookieSupport: func() bool { return true }})
			b.Run("full_scan", func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					c.compile([]*ClusterwideLocalRedirectPolicy{policy}, nil, podList, nil, nil, true)
				}
			})
			b.Run("indexed_watch", func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					txn := w.WriteTxn(skip, lrps)
					c.compileWatched(txn, policy, true)
					txn.Abort()
				}
			})
		})
	}
}
