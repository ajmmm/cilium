// This file was not reviewed by a human before submission
// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package redirectpolicy

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/hivetest"
	"github.com/cilium/statedb"
	"github.com/stretchr/testify/require"

	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/datapath/tables"
	"github.com/cilium/cilium/pkg/hive"
	k8sTables "github.com/cilium/cilium/pkg/k8s/tables"
	"github.com/cilium/cilium/pkg/kpr"
	lb "github.com/cilium/cilium/pkg/loadbalancer"
	"github.com/cilium/cilium/pkg/loadbalancer/writer"
	"github.com/cilium/cilium/pkg/node"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/source"
)

func TestClusterwideControllerBecomesIdle(t *testing.T) {
	var db *statedb.DB
	var w *writer.Writer
	h := hive.New(
		lb.ConfigCell, node.LocalNodeStoreTestCell, writer.Cell,
		cell.Provide(
			func() cmtypes.ClusterInfo { return cmtypes.ClusterInfo{} },
			func() *option.DaemonConfig { return &option.DaemonConfig{} },
			tables.NewNodeAddressTable,
			statedb.RWTable[tables.NodeAddress].ToTable,
			source.NewSources,
			func() kpr.KPRConfig { return kpr.KPRConfig{} },
		),
		cell.Invoke(func(database *statedb.DB, writer *writer.Writer) { db, w = database, writer }),
	)
	log := hivetest.Logger(t)
	require.NoError(t, h.Start(log, context.Background()))
	t.Cleanup(func() { require.NoError(t, h.Stop(log, context.Background())) })

	policies, err := NewCCLRPTable(db)
	require.NoError(t, err)
	lrps, err := NewLRPTable(db)
	require.NoError(t, err)
	states, err := NewCCLRPStateTable(db)
	require.NoError(t, err)
	skip, err := newDesiredSkipLBTable(db)
	require.NoError(t, err)
	pods, err := k8sTables.NewPodTable(db)
	require.NoError(t, err)
	address := netip.MustParseAddr("169.254.169.254")
	wtxn := db.WriteTxn(policies)
	_, _, err = policies.Insert(wtxn, &ClusterwideLocalRedirectPolicy{
		Name: "metadata", AddressMatcher: &address,
		Ports: []clusterwideLocalRedirectPort{{Port: 80, TargetPort: 8080, Protocol: lb.TCP}},
	})
	require.NoError(t, err)
	wtxn.Commit()

	var passes atomic.Int64
	c := newCCLRPController(cclrpControllerParams{
		Log: log, DB: db, Policies: policies, LRPs: lrps, States: states, SkipLB: skip, Pods: pods, Writer: w,
		Metrics:            newClusterwideLRPMetrics(),
		NetNSCookieSupport: func() bool { passes.Add(1); return true },
	})
	health, _ := cell.NewSimpleHealth()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = c.run(ctx, health) }()
	t.Cleanup(func() { cancel(); <-done })

	require.Eventually(t, func() bool {
		initialized, _ := states.Initialized(db.ReadTxn())
		return initialized && passes.Load() > 0
	}, 2*time.Second, 10*time.Millisecond)
	// Let any events from the initial reconciliation settle, then check that
	// repeated compile calls stop even while the policy remains present.
	time.Sleep(400 * time.Millisecond)
	before := passes.Load()
	time.Sleep(400 * time.Millisecond)
	require.Equal(t, before, passes.Load(), "controller continued reconciling without input changes")

	// SkipLB changes must wake the controller without causing a lasting loop.
	wtxn = db.WriteTxn(skip)
	_, _, err = skip.Insert(wtxn, newDesiredSkipLB("test/endpoint"))
	require.NoError(t, err)
	wtxn.Commit()
	require.Eventually(t, func() bool { return passes.Load() > before }, 2*time.Second, 10*time.Millisecond)
	time.Sleep(400 * time.Millisecond)
	before = passes.Load()
	time.Sleep(400 * time.Millisecond)
	require.Equal(t, before, passes.Load(), "controller continued reconciling after SkipLB settled")
}
