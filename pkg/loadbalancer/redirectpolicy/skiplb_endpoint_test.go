// This file was not reviewed by a human before submission
// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package redirectpolicy

import (
	"context"
	"net/netip"
	"testing"

	"github.com/cilium/statedb"
	"github.com/cilium/statedb/reconciler"
	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/endpoint"
	"github.com/cilium/cilium/pkg/loadbalancer"
	lbmaps "github.com/cilium/cilium/pkg/loadbalancer/maps"
)

func TestSkipLBEndpointCreatedAfterDesiredState(t *testing.T) {
	db := statedb.New()
	table, err := newDesiredSkipLBTable(db)
	require.NoError(t, err)

	frontend := loadbalancer.NewL3n4Addr(loadbalancer.UDP, types.MustParseAddrCluster("10.96.0.10"), 53, loadbalancer.ScopeExternal)
	desired := newDesiredSkipLB("test/dns")
	desired.SkipRedirectForFrontends["lrp/test/dns"] = []loadbalancer.L3n4Addr{frontend}

	wtxn := db.WriteTxn(table)
	_, _, err = table.Insert(wtxn, desired)
	require.NoError(t, err)
	wtxn.Commit()

	(&skiplbEndpointSubscriber{db: db, desiredSkipLB: table}).EndpointCreated(&endpoint.Endpoint{
		K8sNamespace: "test",
		K8sPodName:   "dns",
		NetNsCookie:  12345,
	})

	row, _, found := table.Get(db.ReadTxn(), desiredSkipLBPodIndex.Query("test/dns"))
	require.True(t, found)
	require.NotNil(t, row.NetnsCookie)
	require.Equal(t, uint64(12345), *row.NetnsCookie)
	require.Equal(t, reconciler.StatusKindPending, row.Status.Kind)
	require.Equal(t, []loadbalancer.L3n4Addr{frontend}, row.SkipRedirectForFrontends["lrp/test/dns"])

	m := newRestoreSkipLBMap()
	require.NoError(t, (&skiplbOps{m: m}).Update(context.Background(), db.ReadTxn(), 0, row.clone()))
	require.Contains(t, m.ipv4, lbmaps.SkipLB4Key{
		NetnsCookie: 12345,
		Address:     netip.MustParseAddr("10.96.0.10").As4(),
		Port:        53,
		Protocol:    17,
	})
}

func TestSkipLBEndpointCreatedWithoutDesiredState(t *testing.T) {
	db := statedb.New()
	table, err := newDesiredSkipLBTable(db)
	require.NoError(t, err)

	(&skiplbEndpointSubscriber{db: db, desiredSkipLB: table}).EndpointCreated(&endpoint.Endpoint{
		K8sNamespace: "test",
		K8sPodName:   "dns",
		NetNsCookie:  12345,
	})

	row, _, found := table.Get(db.ReadTxn(), desiredSkipLBPodIndex.Query("test/dns"))
	require.True(t, found)
	require.NotNil(t, row.NetnsCookie)
	require.Equal(t, uint64(12345), *row.NetnsCookie)
	require.Equal(t, reconciler.StatusKindUnset, row.Status.Kind)
	require.Empty(t, row.SkipRedirectForFrontends)
}
